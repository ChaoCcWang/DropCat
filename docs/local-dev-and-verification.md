# 本地快速开发与验证指南

日常开发与界面调试**不需要**每次执行 `make -C apps/macos package`（双架构 Release + Developer ID 签名 + DMG/PKG/ZIP 约 2–3 分钟）或完整 Windows `tauri build`。按改动层选择对应路径，可将单次验证压缩到 **0.2 秒 – 15 秒**。

---

## 1. 分层验证速查

| 改动范围 | 推荐命令 | 典型耗时 | 说明 |
| :--- | :--- | :---: | :--- |
| **Web / Windows 前端**（`apps/windows/src/*`） | `npm --prefix apps/windows test && npm --prefix apps/windows run build` | ~0.5s | 跑完 Node DOM 单测并刷新 `apps/windows/dist`；配合下方 `build:watch` 可免重启刷新浏览器。 |
| **macOS 客户端窗口 + Web 模式联动** | `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer make -C apps/macos run-dev` | ~4–15s | 增量编译单架构 `arm64` Debug 包并以隔离目录启动**完整 macOS 原生窗口**，自动开启 Web 服务并打印一次性 `#bootstrap=` 链接。 |
| **仅重启 macOS 开发实例（未改 Swift/Rust）** | `make -C apps/macos run-dev SKIP_BUILD=1` | ~1s | 直接启动已编译好的 Debug 包。 |
| **macOS 单类 XCTest** | `xcodebuild ... -only-testing:DropCatTests/<ClassName> test` | ~3–5s | 跳过耗时的双端配对集成测试（全量 `make test` 约 50–60s）。 |
| **Rust 单个 Crate** | `cargo test --manifest-path crates/<crate>/Cargo.toml [filter]` | ~2–6s | 仅编译并测试改动 crate（如 `dropcat-web`、`dropcat-storage`、`dropcat-core`）。 |
| **Windows 后端单测（macOS 本机）** | `cargo test --manifest-path apps/windows/src-tauri/Cargo.toml` | ~3–8s | 在 macOS 原生跑完 Tauri 宿主后端测试，无需交叉链接。 |
| **Windows 交叉编译检查（macOS 本机）** | `npm --prefix apps/windows run check:windows` | 十余秒 | 跑前端单测 + Vite 构建 + `x86_64-pc-windows-msvc` 的 `cargo check`，不出 Release EXE。 |
| **Windows 实机界面热更新** | `cd apps/windows && npm run tauri dev` | 毫秒级 HMR | 改前端实时热重载，不打 EXE/NSIS 安装包。 |

---

## 2. macOS 客户端快速验证（与生产包隔离共存）

已安装的 `/Applications/DropCat.app` 使用生产数据目录 `~/Library/Application Support/DropCat/`、生产 Login Keychain 及 `com.dropcat.desktop` 单实例互斥；开发包若高出生产包 schema 版本（如 `v13` vs `v12`），直接打开真实库会导致旧版正式包报 `VersionUnsupported`。

### 2.1 一键隔离启动（推荐）

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  make -C apps/macos run-dev
```

常用参数（可组合）：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `OPEN_BROWSER=1` | `0` | 启动后自动用默认浏览器打开一次性 `#bootstrap=` 链接 |
| `SKIP_BUILD=1` | `0` | 跳过 `xcodebuild`，直接拉起上次编译的 Debug 包（~1s） |
| `DEV_DATA_DIR=...` | `/tmp/dropcat-dev` | 指定隔离数据目录（清空该目录即可重置全新状态） |
| `DEV_WEB_PORT=...` | `47891` | 指定隔离实例的 Web 回环端口 |
| `DEV_WEB_STATIC_DIR=...` | `apps/windows/dist` | 指定 Web 前端静态资源目录（支持前端免重启热刷新） |

### 2.2 隔离环境变量与安全边界

仅当设置 `DROPCAT_DATA_DIR`（非空）时，macOS 客户端进入开发隔离模式：

| 环境变量 | 生效条件 | 行为 |
| :--- | :--- | :--- |
| `DROPCAT_DATA_DIR` | 任意非空路径 | 数据目录切到该路径；数据库密钥存 `<dir>/.dev-history.key`（`0600`）；设备身份密钥存 `<dir>/.dev-identity.key`（`0600`，内存 `SecKey`，**不碰生产钥匙串**）；日志写 `<dir>/dropcat.log`；跳过单实例互斥与系统权限引导，可与 `/Applications/DropCat.app` 并行运行。 |
| `DROPCAT_WEB_AUTO_START` | 需同时设置 `DROPCAT_DATA_DIR` | 设为 `1` 时启动后自动启用 Web 模式。 |
| `DROPCAT_WEB_PORT` | 需同时设置 `DROPCAT_DATA_DIR` 与 `DROPCAT_WEB_AUTO_START=1` | 覆盖 Web 回环监听端口。 |
| `DROPCAT_WEB_STATIC_DIR` | 需同时设置 `DROPCAT_DATA_DIR` | 优先从指定目录提供 Web 静态资源（需存在 `index.html`），而非 `.app/Contents/Resources/web-ui`。 |
| `DROPCAT_WEB_BOOTSTRAP_FILE` | 需同时设置 `DROPCAT_DATA_DIR` | Web 启动后将一次性 `#bootstrap=` URL 写入该路径（`0600`），便于脚本或 CLI 自动化打开。 |

> 未设置 `DROPCAT_DATA_DIR` 的生产运行完全忽略上述变量，仍严格使用真实 Application Support、Keychain 与包内 `Contents/Resources/web-ui`。

### 2.3 高频调 SwiftUI 界面（Xcode `⌘R`）

只改 `apps/macos/DropCat/RootView.swift` 等 Swift 文件时，可用 Xcode 直接增量编译运行（约 2–4 秒）：

1. 若 `project.yml` 有变化，先执行一次 `make -C apps/macos generate`。
2. 用 Xcode 打开 `apps/macos/DropCat.xcodeproj`。
3. 在 `Scheme → Run → Arguments → Environment Variables` 中添加：
   - `DROPCAT_DATA_DIR=/tmp/dropcat-dev`
4. 直接按 `⌘R` 启动调试，支持断点与 View Hierarchy 检查，且不影响生产 DropCat。

### 2.4 单类 / 单用例 XCTest

```bash
# 例：只跑窗口布局与界面单测（约 3–5 秒）
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project apps/macos/DropCat.xcodeproj \
  -scheme DropCat -configuration Debug \
  -derivedDataPath apps/macos/.build \
  -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO \
  -only-testing:DropCatTests/WindowLayoutTests \
  test
```

全量 macOS 测试（合并前执行）：

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer make -C apps/macos test
```

---

## 3. Web 模式前端 0.2s 免重启热刷新

`crates/dropcat-web` 每次请求都直接从磁盘读取静态文件，`index.html` 带 `Cache-Control: no-store`，Vite 构建产物带内容哈希。配合 `DROPCAT_WEB_STATIC_DIR`，改 Web 前端完全不用重启 macOS 客户端：

```bash
# 终端 1：常驻运行隔离 macOS 实例（自动指向 apps/windows/dist）
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  make -C apps/macos run-dev OPEN_BROWSER=1

# 终端 2：监听前端源码，保存后 ~0.2s 自动重建 dist/
npm --prefix apps/windows run build:watch
```

修改 `apps/windows/src/{main.js,web-host.js,style.css}` 并保存后，直接刷新浏览器标签页（复用现有 `HttpOnly` 会话 Cookie，无需重新 `#bootstrap=`）即可看到新界面。

### 使用 `orca` CLI 自动化验证 Web 端

```bash
# 1. 打开一次性启动链接
TAB_ID=$(orca tab create --url "$(tr -d '\r\n' < /tmp/dropcat-dev/bootstrap-url.txt)" --json | jq -r '.result.browserPageId')

# 2. 查看无障碍树与截图
orca snapshot --page "$TAB_ID"
orca screenshot --page "$TAB_ID" --format png --json

# 3. 交互与状态校验
orca click --page "$TAB_ID" --element e4
orca eval --page "$TAB_ID" --expression "JSON.stringify({ href: location.href, title: document.title })"

# 4. 验证完关闭标签
orca tab close --page "$TAB_ID"
```

Mac 处于解锁亮屏状态时，也可以用 `orca computer get-app-state --app 抛猫` / `orca computer click` 自动化验证 macOS 原生 SwiftUI 窗口与弹窗。

---

## 4. Windows 客户端快速验证

### 4.1 Windows 本机（实时 HMR）

```bash
cd apps/windows
npm ci
npm run tauri dev
```

`apps/windows/src-tauri/tauri.conf.json` 已配置 `devUrl: http://127.0.0.1:1420`，前端改动即时热更新，Rust 改动仅做增量 Debug 重编，不打包 NSIS/Release EXE。

### 4.2 macOS 本机快速验证 Windows 代码

```bash
# 1. 前端交互与 Web 模式单测（~0.3s）
npm --prefix apps/windows test

# 2. Windows Tauri 后端逻辑单测（~3–8s）
cargo test --manifest-path apps/windows/src-tauri/Cargo.toml

# 3. Windows 目标交叉编译静态检查（十余秒，不生成 EXE）
npm --prefix apps/windows run check:windows
```

---

## 5. Rust 核心与存储层快速验证

```bash
# 存储层与 schema 迁移
cargo test --manifest-path crates/dropcat-storage/Cargo.toml

# 动态 Web 模块（鉴权、DNS Rebinding/CSWSH、懒订阅、自签 WSS、动态改端口）
cargo test --manifest-path crates/dropcat-web/Cargo.toml

# 共享核心（协议、状态机、ChangeHub、RuntimeController）
cargo test --manifest-path crates/dropcat-core/Cargo.toml

# 按用例名过滤（秒级）
cargo test --manifest-path crates/dropcat-web/Cargo.toml self_signed
```

---

## 6. 何时才需要完整打包

仅在以下场景需要跑完整发行构建（详见根目录 `AGENTS.md`）：

- 准备发版或安装到 `/Applications/DropCat.app`；
- 验证真实 **Developer ID 签名 / Hardened Runtime / Keychain ACL / Bonjour 本地网络权限**；
- 产出 `arm64 + x86_64` universal 发行包（DMG / PKG / ZIP）或 Windows 便携版 `DropCat.exe`。

```bash
# macOS universal 完整签名打包（产物位于 apps/macos/dist/）
PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$PATH" \
  DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  make -C apps/macos package
```
