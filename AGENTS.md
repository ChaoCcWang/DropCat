# AGENTS.md

本文件给在本仓库工作的自动化代理/协作者使用。仓库文档以中文为主。

## 基本约定

- 本仓库可能是普通 checkout，也可能是 git worktree。无论哪种形式，所有命令都在当前仓库根目录执行；如果当前目录是 worktree，不要切换到其他 checkout/worktree。
- macOS 打包统一使用 `apps/macos/Makefile`（Developer ID 签名），不要自行拼 `codesign` / `hdiutil` 命令。
- 不要提交密钥、`history.key.dpapi`、`identity.dpapi`、用户数据库或构建产物。
- 本地数据库设计：`history.sqlite` 为 SQLCipher 加密的聊天历史；`devices.sqlite` 为明文配对/设备数据。重置历史只删除 `history.sqlite` 与密钥，不得删除 `devices.sqlite`、设备身份或磁盘文件。

## 测试命令

```bash
cargo test --manifest-path crates/dropcat-storage/Cargo.toml
cargo test --manifest-path crates/dropcat-core/Cargo.toml
cargo test --manifest-path apps/windows/src-tauri/Cargo.toml
make -C apps/macos test
```

macOS 上如果 `xcode-select -p` 指向 CommandLineTools，`xcodebuild` 会报 “requires Xcode”。使用已安装的 Xcode：

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer make -C apps/macos test
```

## 本地交叉编译

本机支持本地交叉编译，不需要依赖 CI 才能验证构建。macOS universal 与 Windows 便携版均已在本地验证；Windows 默认 vendored OpenSSL 路径需要 `nmake`，推荐使用下面的预编译 OpenSSL 路径绕过。

### macOS universal（arm64 + x86_64）

本机可直接交叉构建两种架构。Homebrew 的 Rust 可能没有 x86_64 标准库，使用 rustup 工具链：

```bash
PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$PATH" \
  DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  make -C apps/macos release
```

要求 rustup 工具链已安装 `x86_64-apple-darwin`：

```bash
rustup target add x86_64-apple-darwin
```

产物位于 `apps/macos/.build/Build/Products/Release/DropCat.app`；可用 `lipo -archs` 确认包含 `arm64 x86_64`。

### Windows 便携版（在 macOS 上交叉编译）

本机支持用 `cargo-xwin` 交叉编译 Windows 便携版。SQLCipher 默认走 vendored OpenSSL（与 CI 一致），该路径在 Windows 目标下需要 `nmake`；macOS 本地没有 `nmake` 时，使用下面的“预编译 OpenSSL”路径绕过。

#### 推荐：预编译 OpenSSL（本地无 nmake）

先构建 Windows x64 静态 OpenSSL（zig 会复用 cargo-xwin 下载的 MSVC CRT/SDK）：

```bash
cargo fetch --manifest-path crates/dropcat-storage/Cargo.toml   # 确保 openssl-src 源码存在
rustup target add x86_64-pc-windows-msvc
sh scripts/build-windows-openssl-zig.sh /tmp/dropcat-openssl-win64
```

然后构建应用：

```bash
export PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$HOME/.cargo/bin:$PATH"
export OPENSSL_DIR=/tmp/dropcat-openssl-win64
export OPENSSL_LIB_DIR=/tmp/dropcat-openssl-win64/lib64
export OPENSSL_INCLUDE_DIR=/tmp/dropcat-openssl-win64/include
export CFLAGS="-DSQLCIPHER_OMIT_LOG"
cd apps/windows
npm ci
npx tauri build --runner cargo-xwin \
  --target x86_64-pc-windows-msvc \
  --no-bundle -- --locked \
  --no-default-features \
  --features prebuilt-sqlcipher-openssl,custom-protocol
```

- SQLCipher 仍静态编入，OpenSSL 也是静态链接，无需随包分发 `libcrypto` DLL。
- `prebuilt-sqlcipher-openssl` 只用于本地交叉编译；发布/CI 不传 `--no-default-features`，仍使用 vendored OpenSSL。
- 如果脚本提示找不到 cargo-xwin 缓存，先运行一次 `cargo xwin check --target x86_64-pc-windows-msvc`。

#### CI 一致路径（需要 nmake）

如果 `PATH` 中有 Windows `nmake`，可以直接走 vendored OpenSSL：

```bash
cd apps/windows
npm ci
CFLAGS="-DSQLCIPHER_OMIT_LOG" CONFIGURE_INSIST=1 npx tauri build --runner cargo-xwin \
  --target x86_64-pc-windows-msvc \
  --no-bundle -- --locked
```

说明：

- **不要**直接 `cargo xwin build`；必须走 `npx tauri build`，否则缺少 Tauri `custom-protocol` 特性，产物页面无法加载。
- vendored OpenSSL 在 macOS 上需要 `CONFIGURE_INSIST=1` 绕过 Perl 路径检查，并需要 `nmake` 在 `PATH` 中。
- `CFLAGS="-DSQLCIPHER_OMIT_LOG"` 必须保留：Windows GUI 进程没有可用 stderr，SQLCipher 默认日志路径可能递归并导致 0xc00000fd 栈溢出。
- 产物：`apps/windows/src-tauri/target/x86_64-pc-windows-msvc/release/DropCat.exe`，需与 `WebView2Loader.dll` 一起分发。

## 真实旧库迁移演练

仓库不提交真实用户数据库。需要演练时，用变更前代码生成一个 `user_version=6` 明文单库，再让新代码迁移：

```bash
# 在变更前代码的 checkout 中生成 fixture（示例）
cargo run --example legacy_fixture -- /tmp/dropcat-legacy-fixture/history.sqlite

# 存储层演练（测试读取 DROPCAT_LEGACY_FIXTURE）
DROPCAT_LEGACY_FIXTURE=/tmp/dropcat-legacy-fixture/history.sqlite \
  cargo test --manifest-path crates/dropcat-storage/Cargo.toml \
  real_legacy_fixture_rehearsal -- --ignored
```

macOS `DatabaseKeyTests.testRealLegacyFixtureMigration` 与 Windows
`state::tests::real_legacy_fixture_rehearsal` 会在 `DROPCAT_LEGACY_FIXTURE`
（或默认 `/tmp/dropcat-legacy-fixture/history.sqlite`）存在时自动执行，否则跳过。

## 发布/CI

- macOS 与 Windows 的正式安装包由 `.github/workflows/macos-release.yml` / `windows-release.yml` 构建。
- CI 会确认 vendored OpenSSL 依赖树包含 `openssl-src`；Windows runner 不安装 NASM，`openssl-src` 自动使用 `no-asm` 回退。
- 归档 OpenSpec 变更前运行 `openspec validate <change> --strict`。
