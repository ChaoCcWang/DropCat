# 打包与发布（Windows / macOS）

面向本仓库维护者：怎样在本地打 Win/mac 包、怎样通过 GitHub Actions 出正式包，以及版本号、签名、公证和常见故障。

## 1. 版本号与发布方式

同一版本号出现在这些位置，本地打包前必须一起改：

| 位置 | 作用 |
|---|---|
| `apps/macos/project.yml` 的 `CFBundleShortVersionString` / `CFBundleVersion` | macOS 包内版本与构建号 |
| `apps/macos/Makefile` 的 `APP_VERSION` | macOS 产物文件名、pkg 版本 |
| `apps/windows/src-tauri/tauri.conf.json` 的 `version` | Windows 安装器与程序版本 |
| `apps/windows/package.json` 的 `version` | 前端工程版本（便于对照） |

发布以 **Git tag** 为准：push `v*` tag 会同时触发 macOS 与 Windows 两条流水线，版本号从 tag 去掉 `v` 得到；macOS 流水线用 `PlistBuddy` 写回 Info.plist，Windows 流水线把 tag 版本写回 `tauri.conf.json`。本地包不会自动同步，需要手动改上表。

发布形态：

- **本地包**：用于调试和验收，macOS 用 `make package`，Windows 用 `tauri build` / 交叉编译便携版。
- **流水线包**：正式发布，推 tag 后由 GitHub Actions 产出并上传 Release。

## 2. macOS 本地打包

### 前置条件

- Xcode（含 macOS SDK）。本机若 `xcode-select` 指向 CommandLineTools，需要显式使用：
  ```bash
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
  ```
- `xcodegen`：`brew install xcodegen`
- Rust 工具链与两个目标：
  ```bash
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  ```
- 签名证书已导入当前钥匙串：Developer ID Application（App）与 Developer ID Installer（pkg）。身份名见 `apps/macos/Makefile` 的 `SIGN_IDENTITY` / `INSTALLER_SIGN_IDENTITY`，可用 `security find-identity -v -p basic` 核对。

### 命令

```bash
cd apps/macos

make test          # 单元测试（需要 Xcode；默认 xcode-select 为 CLT 时加 DEVELOPER_DIR）
make release       # Universal（arm64 + x86_64）Release 构建，并重生成完整 10 档 AppIcon.icns
make package       # 打包 zip + dmg + pkg，并生成 SHA256SUMS.txt
```

也可以单独打包某个形态，`release` 会被自动执行：

```bash
make package-zip
make package-dmg
make package-pkg
```

产物在 `apps/macos/dist/`：

```
抛猫-<version>-macOS-universal.zip
抛猫-<version>-macOS-universal.dmg
抛猫-<version>-macOS-universal.pkg
SHA256SUMS.txt
```

### 签名、公证与安装行为

- App 使用 `codesign --options runtime --timestamp` 签名（Hardened Runtime）；pkg 用 `productsign` 签名。
- 本地打包**不做公证**。在别人的 Mac 上首次打开可能被 Gatekeeper 拦截；正式包由流水线用 `notarytool` 公证并 staple。
- pkg 的 postinstall 以 root 运行：清理 quarantine、刷新图标缓存、`killall Dock`，然后以当前图形登录用户身份 `pkill DropCat` 并 `open -a /Applications/DropCat.app`，实现安装后强制重启。诊断日志在 `/tmp/dropcat-postinstall.log`。
- pkg 关闭了 `BundleIsRelocatable`，始终覆盖安装到 `/Applications/DropCat.app`。

## 3. Windows 本地打包

### 方式 A：在 Windows 机器上出 NSIS 安装器（最接近流水线）

前置：Node 22、Rust stable + `x86_64-pc-windows-msvc`、WebView2 Runtime、NSIS（Tauri CLI 会自动调用）。

```powershell
cd apps/windows
npm ci
npm test
npx tauri build --ci --target x86_64-pc-windows-msvc --bundles nsis -- --locked
```

产物：`apps/windows/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/*-setup.exe`。

安装器行为（见 `src-tauri/tauri.conf.json` 与 `installer.nsh`）：

- `installMode: perMachine`：安装时弹 UAC，装到 `Program Files\抛猫`。
- 安装前 `taskkill /F /IM DropCat.exe /T`，避免旧进程占用文件。
- 安装完成写入 Windows Defender 防火墙入站规则：`DropCat TCP`（程序级，监听端口可能回退到随机端口）与 `DropCat mDNS`（UDP 5353），`profile=any`；卸载时删除。
- 安装完成后的启动由 NSIS 模板自带的「运行抛猫」完成，以普通用户身份启动，不再额外 `Exec`。
- 程序内置单实例互斥量，重复启动只会唤起已有窗口。

### 方式 B：在 macOS 上交叉编译便携版

Homebrew 的 Rust 不带 Windows 目标，必须让 rustup 工具链优先于 `/opt/homebrew/bin`：

```bash
export PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$HOME/.cargo/bin:$PATH"
rustup target add x86_64-pc-windows-msvc

cd apps/windows
npm ci
npx tauri build --runner cargo-xwin \
  --target x86_64-pc-windows-msvc \
  --no-bundle -- --locked
```

产物为 `src-tauri/target/x86_64-pc-windows-msvc/release/DropCat.exe`。绿色版目录结构：

```
DropCat-<version>-Windows-x64-portable/
  DropCat.exe
  WebView2Loader.dll
  README.txt
```

压缩为 `DropCat-<version>-Windows-x64-portable.zip`，可在旁边生成 `SHA256SUMS-Windows-x64-portable.txt`。`apps/windows/dist-portable/` 当前未纳入 git。

注意事项：

- 不要用 `cargo xwin build --release` 直接出 exe：缺少 Tauri 的 `custom-protocol` 特性，页面会显示「无法访问此页面」。必须走 `npx tauri build`。
- 在 macOS 上交叉打 NSIS 安装器需要 `makensis`（`brew install makensis`），且不等同于 Windows 原生构建；正式安装器以 Windows 流水线为准。
- 便携版没有代码签名，SmartScreen 会提示「未知发布者」；首次启动防火墙提示需要允许专用网络。

### 方式 C：Windows 虚拟机（Parallels / VMware Fusion / UTM）

没有独立 Windows 机器时，虚拟机可以用来出 NSIS 安装器、跑 Windows 前端/后端测试，以及反复验证安装、防火墙规则和单实例行为。

- 宿主机是 Apple Silicon（当前开发机为 M4）时只能装 **Windows 11 ARM64**。两条路：
  1. 只在本机验收：直接构建 ARM64 安装器（`--target aarch64-pc-windows-msvc`），不能分发给 x64 用户；
  2. 需要和 CI 一致的 x64 产物：在 ARM64 Windows 上交叉构建 x64，先 `rustup target add x86_64-pc-windows-msvc`，并安装 Visual Studio Build Tools 的「使用 C++ 的桌面开发」工作负载（含 MSVC v143 x64/x86 生成工具），再执行：
     ```powershell
     cd apps/windows
     npm ci
     npx tauri build --ci --target x86_64-pc-windows-msvc --bundles nsis -- --locked
     ```
     可行，但编译明显慢于原生 x64；产物与流水线一致（未签名）。
- 虚拟机内前置：Windows 11、Node 22、Rust stable、Visual Studio Build Tools（C++ 桌面开发）、WebView2 Runtime。
- 网络模式决定能测什么：
  - **桥接**：虚拟机和 Mac 在同一局域网，可验证 mDNS 发现、直连、防火墙规则和配对流程；
  - **NAT / 共享网络**：正好复现「Windows 在路由器外侧」的跨网段场景，此时 Windows→Mac 直连不可达是预期行为，需要端口转发或走中继。
  - 虚拟网卡切换会改变 Windows 的网络配置文件（专用/公用）和防火墙提示，测试时留意。
- 建议在装包前打快照，用来反复验证：旧进程占用 47890 导致随机端口、覆盖安装、防火墙规则新增/删除、单实例唤起已有窗口。
- 局限：虚拟机不能替代真实网络验收（跨 NAT、企业 Wi-Fi、AP 隔离、不同路由器）。正式产物仍以 GitHub Actions 的 `windows-latest` 为准。

## 4. GitHub Actions 流水线

工作流：`.github/workflows/macos-release.yml`、`.github/workflows/windows-release.yml`。

### 触发方式

- push tag `v*`：两条流水线同时跑，自动创建/更新 GitHub Release（预发布版本号含 `-` 时标记 prerelease）。
- 手动 `workflow_dispatch`：
  - macOS：`version`（留空读 Info.plist）、`build_number`（留空用 run number）、`arch`（universal / arm64）、`create_release`。
  - Windows：`version`（留空读 `tauri.conf.json`）、`create_release`。

两条流水线都用原生 `git clone` 检出：仓库是 SHA-256 Git 对象格式，`actions/checkout` 默认初始化的 SHA-1 仓库拉不到 64 位 SHA，不要替换。

### macOS 流水线

1. 解析版本/构建号/架构，universal 时 Rust 目标为 `aarch64-apple-darwin,x86_64-apple-darwin`。
2. 跑 `cargo test`（dropcat-core）、xcodegen、部分 XCTest。
3. Release 构建 universal App，重新生成完整 `AppIcon.icns`、本地化 `InfoPlist.strings`，写回版本号与构建号。
4. 可选导入签名证书（见 Secrets）；未配置时用 ad-hoc 签名。
5. 打包 zip / dmg / pkg；配置了公证 Secrets 时对 dmg 与已签名 pkg 执行 `notarytool` + `stapler`。
6. 生成 `SHA256SUMS.txt` 与 `latest.json`。**`latest.json` 是 App 内更新的静态清单**（`releases/latest/download/latest.json`），包含每个资产的 SHA-256。
7. 上传 artifact（保留 30 天）；tag 触发时发布 Release。

### Windows 流水线

1. 解析版本，`setup-node`（Node 22）、Rust + `x86_64-pc-windows-msvc`。
2. 跑 storage / core 测试、前端 `npm test`、Tauri 后端测试。
3. 把 tag 版本写回 `tauri.conf.json`，执行 `npx tauri build --ci --bundles nsis`。
4. 收集 `*-setup.exe`，重命名为 `DropCat-<version>-Windows-x64-setup.exe`，生成 `SHA256SUMS-Windows-x64.txt`。
5. 上传 artifact；tag 触发时发布 Release。与 macOS 并发发布同一 tag 时先尝试 `gh release upload --clobber`，避免互相覆盖 `SHA256SUMS.txt` / `latest.json`。

### Secrets（macOS 签名与公证，可选）

| Secret | 用途 |
|---|---|
| `APPLE_CERTIFICATE_BASE64` | Developer ID Application 证书（.p12 base64） |
| `APPLE_CERTIFICATE_PASSWORD` | .p12 密码 |
| `APPLE_SIGN_IDENTITY` | 如 `Developer ID Application: ...` |
| `APPLE_INSTALLER_SIGN_IDENTITY` | Developer ID Installer 身份（可留空自动探测） |
| `APPLE_ID` | 公证用 Apple ID |
| `APPLE_APP_SPECIFIC_PASSWORD` | App 专用密码 |
| `APPLE_TEAM_ID` | Team ID |

未配置证书时 macOS 流水线仍能出包（ad-hoc 签名、不公证），但只能本机使用。Windows 当前没有代码签名。

## 5. 发布步骤清单

1. 改版本号（第 1 节的四处），本地跑测试：
   ```bash
   cargo test --locked --manifest-path crates/dropcat-core/Cargo.toml
   cargo test --locked --manifest-path crates/dropcat-storage/Cargo.toml
   cargo test --locked --manifest-path crates/dropcat-relay-proto/Cargo.toml
   cargo test --locked --manifest-path crates/dropcat-relay/Cargo.toml
   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer make -C apps/macos test
   npm --prefix apps/windows test
   ```
2. 提交并推送 `develop`。
3. 打 tag 并推送：
   ```bash
   git tag -a v0.1.8 -m "DropCat v0.1.8"
   git push origin v0.1.8
   ```
4. 在 Actions 页面确认两条流水线成功，检查 Release 资产：macOS 的 zip/dmg/pkg + `SHA256SUMS.txt` + `latest.json`，Windows 的 setup.exe + `SHA256SUMS-Windows-x64.txt`。
5. 安装验收：macOS pkg 安装后应自动重启；Windows 安装器应结束旧进程、写入防火墙规则，安装完成后手动勾选「运行抛猫」。

## 6. 常见问题

- **`xcodebuild` 报 `requires Xcode`**：当前 `xcode-select` 指向 CommandLineTools，前面加 `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`。
- **`hdiutil create` 长时间无输出**：本地 dmg 偶发卡住。终止后执行 `make package-zip package-pkg`，dmg 再单独重试。
- **Windows 交叉编译报 `can't find crate for core/std`**：用的是 Homebrew rust。按第 3 节方式把 rustup 工具链放到 PATH 最前。
- **交叉构建的 exe 打开空白/「无法访问此页面」**：缺少 `custom-protocol`，必须用 `npx tauri build`，不能直接 `cargo xwin build`。
- **校验 NSIS hooks 语法**：`brew install makensis`，把 `installer.nsh` 引入一个最小 `.nsi` 编译通过即可（`NSIS_HOOK_PREINSTALL/POSTINSTALL/PREUNINSTALL`）。
- **旧版按用户安装升级**：`installMode: perMachine` 不会自动接管 `%LOCALAPPDATA%\抛猫` 的旧版，先手动卸载旧版，避免两套程序并存（单实例互斥量会拦住第二个进程，但旧文件仍在）。
- **安装后局域网仍连不上**：Windows 上确认防火墙里存在 `DropCat TCP` / `DropCat mDNS` 规则、网络配置文件不是「公用」；确认监听端口是 47890 而不是随机端口（随机端口说明有旧实例占用了 47890）。
- **Release 资产缺失**：检查 tag 是否推到了远端（`git ls-remote --tags origin`），以及两条 workflow 是否因并发发布 Release 冲突失败。
