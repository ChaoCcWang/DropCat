# DropCat Homebrew 分发与 macOS 权限 / 共存架构设计方案

> 本文档配套 `docs/web-mode-design.md`，聚焦 macOS 下通过 Homebrew 分发 **默认无界面 Runtime Core + Web（Formula）** 与 **可选桌面应用（Cask）** 的打包形态、macOS 安全/网络权限边界、双形态共存防冲突机制及自动化发版方案。

---

## 1. 分发定位与 Homebrew 形态选择

### 1.1 用户安装体验目标
遵循 Homebrew 原生「**Formula = CLI/后台服务，Cask = GUI 桌面应用**」约定，使默认安装即获得无界面 Runtime Core + CLI + Web 模式，显式指定桌面参数才安装原生 macOS App：

| 用户意图 | 安装命令 | Homebrew 类型 | 安装产物 | 默认交互方式 |
| :--- | :--- | :--- | :--- | :--- |
| **默认安装（Core + CLI + Web）** | `brew install <owner>/dropcat/dropcat` | **Formula** | `dropcatd`（无界面 Runtime Core，内置动态 Web 模块）、`dropcat`（CLI）、共享前端静态产物 `web-ui/` | `brew services start dropcat`（用户态 LaunchAgent）+ `dropcat web open` 唤起浏览器 |
| **显式安装桌面客户端** | `brew install --cask <owner>/dropcat/dropcat` | **Cask** | `DropCat.app`（SwiftUI 桌面应用，仍支持应用内开关 Web 模式） | Spotlight / `/Applications/DropCat.app` 启动 |

> **为什么不使用 Formula options（如 `--with-desktop`）？**
> Homebrew 官方已废弃 Formula 的自定义 `--with-*` 选项，且 Formula 不能安装 `/Applications/*.app`。使用同名 **Formula + Cask** 是 Homebrew 生态最标准、零歧义的区分方式（`brew install dropcat` 默认选 Formula；`brew install --cask dropcat` 显式选桌面端）。

### 1.2 托管演进路线
1. **阶段 A（推荐首发）：自有 Tap（`github.com/<owner>/homebrew-dropcat`）**
   - 仓内同时维护 `Formula/dropcat.rb` 与 `Casks/dropcat.rb`。
   - **核心优势**：自有 Tap 允许 Formula 直接下载 **经 Apple Developer ID 签名与公证（Notarized）的预编译 universal 二进制 tarball**，解决 macOS Keychain ACL 与本地网络权限对签名一致性的硬性要求（见第 3 节）。
   - 发版由 GitHub Actions 自动提交 PR / commit 更新版本与 SHA256，无需人工等待上游审核。
2. **阶段 B（成熟后可选）：提交官方 `homebrew-cask` / `homebrew-core`**
   - Cask (`DropCat.app`) 可直接向 `homebrew-cask` 提交。
   - **注意 `homebrew-core` 约束**：`homebrew-core` 强制要求从源码编译且不允许分发自带 Developer ID 签名的二进制，会导致本机源码编译出的 `dropcatd` 无官方签名，无法静默共享现有 `DropCat.app` 的 Keychain 密钥（见 3.1 节）。因此除非接受“源码构建版使用独立钥匙串条目/首次手动授权”，否则 **Core + Web Formula 长期以自有 Tap 作为首选官方渠道**。

---

## 2. Formula 产物布局与 `brew services` 生命周期

### 2.1 目录与运行时数据布局
Formula 与 Cask **共用同一用户数据目录**，确保用户从 Core+Web 切到桌面端或反向切换时，设备配对记录与加密聊天历史无缝延续：

| 路径 | 归属 | 说明 |
| :--- | :--- | :--- |
| `$(brew --prefix)/opt/dropcat/bin/dropcat` | Formula | CLI 客户端（控制本地 `dropcatd`、配对、发消息、启停/打开 Web） |
| `$(brew --prefix)/opt/dropcat/bin/dropcatd`（或 `libexec/DropCatRuntime.app/Contents/MacOS/dropcatd`） | Formula | 无界面 Runtime Core（内置动态 `crates/dropcat-web` 模块） |
| `$(brew --prefix)/opt/dropcat/share/dropcat/web-ui/` | Formula | 由 `apps/windows` 构建出的共享 Web 前端静态产物 |
| `~/Library/Application Support/DropCat/` | 共享用户数据 | 与现有 macOS 端一致（`apps/macos/DropCat/CoreBridge.swift:3533-3545`）：`history.sqlite`、`devices.sqlite`、身份元数据、贴纸库、媒体缓存、`web-tls/` |
| `~/Library/Application Support/DropCat/run/runtime.sock` | 共享运行态 | 当前用户权限 `0600` 的 Unix Domain Socket（CLI、桌面 UI 与 `dropcatd` 间本地 IPC） |
| `~/Library/Application Support/DropCat/run/runtime.lock` | 共享运行态 | `flock` 单实例排他锁文件（含运行中实例 PID、形态 `daemon\|desktop`、IPC 路径与协议版本） |
| `$(brew --prefix)/var/log/dropcat.log` | Formula 服务日志 | `brew services` 标准输出/错误重定向路径 |

### 2.2 `brew services`（用户态 LaunchAgent）约束
- Formula 定义 `service` 块，由 `brew services start dropcat` 注册为**当前登录用户的 LaunchAgent**（`~/Library/LaunchAgents/homebrew.mxcl.dropcat.plist`）：
  - `keep_alive true`（异常退出自动拉起；正常停止不拉起）；
  - `process_type :background`；
  - 传入 `--data-dir` 与 `--web-ui-dir`，默认在用户登录会话内运行。
- **严禁以 `sudo brew services start`（root LaunchDaemon）运行**：root 守护进程不在当前用户图形会话内，既无法读取当前用户的 Login Keychain 解密 `history.sqlite` 与长期私钥，也会在 `~/Library/Application Support/DropCat/` 下产生权限错乱文件。`dropcatd` 启动时检测到 `geteuid() == 0` 应明确报错退出并提示改用普通用户启动。
- **Web 模块默认策略（呼应动态加载设计）**：
  - `brew install` 后的 `dropcatd` 支持两种启动语义（建议默认在 Formula 配置中默认启用 `web_enabled = true` 或在 `dropcat web open` 时按需懒启动 Web 服务）：
    - 未有浏览器连接时，遵循 `docs/web-mode-design.md` 第 2.2 节四态约束：**0 连接不订阅业务事件，零消息转发开销**；
    - 用户执行 `dropcat web open` 时，若 Web 模块尚未开启可自动启动到配置的固定端口（默认 `127.0.0.1:47891`），申请一次性 `#bootstrap=` 启动码并调用 `open` 唤起系统默认浏览器。

---

## 3. macOS 权限、签名与原生能力边界

在 macOS（尤其是 macOS 15 Sequoia 及以上）上，裸 CLI/Daemon 二进制与 `.app` Bundle 在系统权限模型上有显著差异。以下三项是必须提前在架构层解决的硬约束。

### 3.1 Keychain 设备身份与历史库密钥兼容

#### 现有代码基线
- **设备长期 P-256 私钥**（`apps/macos/DropCat/DeviceIdentityStore.swift:48, 120-158`）：
  - 存放在 macOS Login Keychain（`kSecClassKey`、`kSecAttrApplicationTag = "com.dropcat.desktop.identity.p256"`），当前默认 `preferSecureEnclave = false`（软件 Keychain）。
  - 缺失或拒绝访问时，严禁静默重建新身份（返回 `.keyUnavailable`）。
- **SQLCipher 历史库 32 字节密钥**（`apps/macos/DropCat/DatabaseKeyStore.swift:38-39, 74-90`）：
  - 存放在 Login Keychain（`kSecClassGenericPassword`、`service = "com.dropcat.desktop.history"`、`account = "database-key.v1"`、`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`）。
- **当前限制**：两项 Keychain 记录目前**未设置 `kSecUseDataProtectionKeychain` / `kSecAttrAccessGroup`**，因此遵循经典文件型 Login Keychain 的 **ACL（Access Control List）模型**——哪个可执行文件能免弹窗读取，取决于创建条目时写入的 **代码签名 Designated Requirement（Team ID + Identifier）**。

#### 风险与解决策略
| 场景 | 风险表现 | 解决方案 |
| :--- | :--- | :--- |
| **同一用户先装了 `DropCat.app`，后装 Homebrew `dropcatd`（或反之）** | 若 `dropcatd` 无签名或签名身份/Team ID 与 `DropCat.app` 不同，读取 Keychain 会触发反复系统密码弹窗，后台无界面进程甚至直接返回 `errSecInteractionNotAllowed` / `errSecAuthFailed`。 | 1. **统一 Developer ID 签名**：自有 Tap 分发的 `dropcatd` 与 `DropCat.app` 使用同一个 Apple Developer ID (`83UAUWR23C`) 与 Hardened Runtime 签名。<br>2. **统一 Data Protection Keychain 共享访问组（推荐长期方案）**：在后续带签名配置下，为 `DropCat.app` 与签名后的 `dropcatd` 配置同一 `keychain-access-groups`（`<TEAM_ID>.com.dropcat.shared`），升级迁移时将旧 Login Keychain 密钥平滑迁入共享组（保留旧条目只读回退直至验证通过）。<br>3. **过渡期兼容**：未迁入共享组前，若两套不同 Identifier 的签名程序先后访问旧 Login Keychain 条目，用户在首次切换时在钥匙串弹窗点击一次「始终允许」，`dropcatd` 文档与 CLI 需给出清晰中文指引；若处于非交互后台报错，CLI `dropcat doctor` 明确诊断为「钥匙串访问未授权」。 |
| **本地源码无签名构建（开发态 / `homebrew-core` 源码编译）** | 每次重新编译代码哈希变化都会导致 Keychain ACL 失效。 | 开发态支持通过环境变量或独立 profile 隔离测试目录与密钥；正式面向用户始终分发自有 Tap 的签名预编译包。 |

### 3.2 macOS 15+ 本地网络权限（Local Network）与 Bonjour
- **现状**：`DropCat.app` 通过 `apps/macos/project.yml:37-40` 声明 `NSLocalNetworkUsageDescription` 与 `NSBonjourServices`（`_dropcat._tcp`、`_dropcat-awdl._tcp`），系统据此弹窗授权并允许局域网探测/Bonjour 发现。
- **裸二进制风险**：没有 `Info.plist` 的裸 Mach-O 二进制在 macOS 15+ 上作为 LaunchAgent 后台运行时，可能无法正确展示应用名称与本地网络权限描述，甚至在系统重启后被静默拒绝局域网连接/mDNS 广播。
- **解决方案（推荐按 B 落地，A 作为最小兜底）**：
  - **方案 A（嵌入 `__TEXT,__info_plist`）**：编译 `dropcatd` 时通过链接器参数 `-sectcreate __TEXT __info_plist ...` 将包含 `CFBundleIdentifier`（如 `com.dropcat.runtime`）、`NSLocalNetworkUsageDescription`、`NSBonjourServices` 的精简 `Info.plist` 嵌入 Mach-O 二进制并做 Developer ID 签名。
  - **方案 B（推荐：轻量无界面 Bundle `DropCatRuntime.app`）**：在 Formula `libexec/` 内放置一个 `LSUIElement = true` / `LSBackgroundOnly = true` 的轻量签名 Bundle（`DropCatRuntime.app`，无 Dock 图标、无菜单栏窗口），内置完整 `Info.plist`、entitlements 与 `dropcatd` 主程序；`bin/dropcatd` 软链或拉起其内部可执行文件，`brew services` 直接启动该 Bundle 内二进制。该形态在 macOS 15+「系统设置 → 隐私与安全性 → 本地网络」与「登录项」中拥有清晰可识别的应用身份与稳定权限记录。

### 3.3 AWDL 点对点加速在 Formula 下的能力分层
- **现状**：macOS 的 AWDL 发现、点对点连接与字节桥接目前由 Swift `Network.framework` 实现（`apps/macos/DropCat/AwdlTransportController.swift`、`AwdlByteBridge.swift`、`LanDiscoveryBrowser.swift`），遵循项目传输优先级 `AWDL > LAN > IPv6Direct > 设备中继 > Relay`。
- **Formula 实现策略**：
  - **不强行用纯 Rust 重写 macOS 私有/Apple 专属的 AWDL 发现与 `NWListener`/`NWConnection` 协议栈**（高维护风险且容易在 macOS 小版本变更中失效）。
  - 在三期（Runtime Core 抽离）构建 macOS 版 `dropcatd` 时，采用 **Rust 核心静态库 (`libdropcat_core.a` + `dropcat-web`) + 轻量 Swift macOS 宿主壳（无 SwiftUI/AppKit UI 依赖，仅链接 `Security` + `Network`）** 编译出 macOS 专用 `dropcatd`：
    - 复用现有 `DeviceIdentityStore.swift`、`DatabaseKeyStore.swift`、`LanDiscoveryBrowser.swift`、`AwdlTransportController.swift`、`AwdlByteBridge.swift`；
    - 保持 **Formula 与桌面版完全一致的传输优先级（含 AWDL 与 Bonjour）和零重复实现**；
    - Linux/Windows 后台 `dropcatd` 则直接由纯 Rust 入口编译，走各自平台的 `IdentityProvider` / `DiscoveryProvider`。

---

## 4. Formula 与 Cask 共存、单实例锁与 IPC 拓扑

同一台 Mac 上用户完全可能先装桌面版（Cask），后来又装了 CLI/Core（Formula），或反过来。如果两套进程同时直接打开 `history.sqlite` / `devices.sqlite` 或争抢 `47890`（P2P）/ `47891`（Web）端口，会导致数据库锁争用、连接被踢下线、未读状态错乱。

### 4.1 现状缺口
现有 `apps/macos/DropCat/DropCatApp.swift:746-760` 的 `terminateIfDuplicateInstanceRunning()` 仅通过 `NSRunningApplication.runningApplications(withBundleIdentifier:)` 防止**两个 GUI `DropCat.app` 重复启动**，**无法感知后台运行的 `dropcatd` 进程**。

### 4.2 单核心独占原则（Single Runtime Core per User）
任意时刻，同一用户的数据目录下**有且仅有 1 个进程持有真实 Runtime Core**（独占 SQLite、Keychain 签名会话、P2P 监听端口与 Web 服务句柄）。

```mermaid
flowchart TD
    Start["进程启动: dropcatd 或 DropCat.app"] --> Lock{"尝试获取\nruntime.lock (flock)"}
    Lock -->|"获取成功"| Owner["成为当前用户的唯一 Runtime Core 宿主\n打开 DB/Keychain + 监听 P2P + 开放 runtime.sock IPC\n(按需加载动态 Web 模块)"]
    Lock -->|"锁已被持有"| Probe{"探测 runtime.sock\n握手校验 UID 与协议版本"}
    Probe -->|"IPC 健康且当前是 DropCat.app"| Attach["DropCat.app 进入【薄 UI 附属模式】\n不再打开 DB/监听 P2P\n直接通过 runtime.sock 复用后台 dropcatd"]
    Probe -->|"IPC 健康且当前是 dropcatd"| Already["dropcatd 检测到已有宿主运行\n若对方是同形态则直接退出;\n若对方是桌面内嵌宿主则提示冲突或等待接管"]
    Probe -->|"IPC 失联/僵死"| Recover["验证锁文件 PID 存活状态\n清理残留 socket 并重试抢锁"]
```

### 4.3 四种典型共存场景行为定义

| 场景 | 期望行为 |
| :--- | :--- |
| **1. 仅装 Formula（Core + Web）** | `brew services start dropcat` 启动 `dropcatd`，独占 `runtime.lock` 与 `runtime.sock`；`dropcat` CLI 与浏览器通过 `dropcatd` 交互。 |
| **2. 仅装 Cask（桌面端）** | `DropCat.app` 启动时抢到 `runtime.lock`，进程内运行 Runtime Core（并同样暴露 `runtime.sock`，若用户另装了 CLI 也可直接连上桌面端内嵌核心）。 |
| **3. Formula 服务运行中 + 打开 Cask 桌面端** | `DropCat.app` 发现 `runtime.lock` 被健康的 `dropcatd` 持有，自动以**薄客户端模式**连接 `runtime.sock`：桌面 UI、CLI、浏览器标签三端实时共享同一份连接、未读状态与配对会话；关闭桌面窗口或退出 `DropCat.app` **不会停止后台 `dropcatd` 与 Web 服务**。 |
| **4. 先打开了 Cask 桌面端 + 后执行 `brew services start dropcat`** | 为避免 LaunchAgent 与桌面端来回争抢，约定两种清晰策略之一（推荐 ①）：<br>① `dropcatd` 检测到桌面端持有锁且 `runtime.sock` 正常时，输出明确诊断日志并进入**等待/退出**（CLI `dropcat status` 显示“当前由桌面客户端托管运行”），用户退出桌面端后 `brew services` 自动接管成为后台常驻核心；<br>② 进阶（三期完成后）：桌面端在检测到系统已安装 `brew services` 托管的 `dropcatd` 时，启动前先引导或交由 `dropcatd` 接管，自身始终做薄客户端。 |

### 4.4 本地 IPC 安全边界
- Socket 文件位于 `~/Library/Application Support/DropCat/run/runtime.sock`，父目录权限 `0700`，Socket 文件权限 `0600`。
- 服务端接受每个本地连接时通过 `LOCAL_PEERCRED` / `getpeereid` 强校验对端有效用户 ID（`euid == geteuid()`），拒绝同机其他系统用户连接。
- 复用与 WebSocket 一致的 `v=1` JSON-RPC 命令集与 `ChangeHub` 懒订阅机制：无桌面 UI / CLI / Web 订阅时同样保持零空转转发。

---

## 5. 签名、公证与 CI 自动发布流水线

现有 `.github/workflows/macos-release.yml` 已完整具备 Apple Developer ID 导入、`codesign --options runtime --timestamp` 签名与校验能力。引入 Homebrew 分发后，在同一发版标签 `vX.Y.Z` 下产出两套产物并自动更新 Tap：

1. **产物 1（现有，供 Cask）**：`抛猫-X.Y.Z-macOS-universal.dmg`（或 `.zip`），Developer ID 签名 + Apple 公证（`notarytool`）+ `stapler`。
2. **产物 2（新增，供 Formula）**：`dropcat-runtime-X.Y.Z-macos-universal.tar.gz`（含签名且公证的 `DropCatRuntime.app` / `dropcatd`、`dropcat` CLI、`web-ui/` 静态产物）+ `SHA256SUMS.txt`。
3. **自动更新 `homebrew-dropcat` Tap**：
   - Release job 上传 GitHub Release 资产后，自动计算两份产物的 SHA256；
   - 更新 `homebrew-dropcat` 仓库中的 `Formula/dropcat.rb` 与 `Casks/dropcat.rb` 并提交。
4. **卸载边界**：
   - `brew uninstall dropcat` / `brew uninstall --cask dropcat` 仅移除程序与服务注册，**绝不删除 `~/Library/Application Support/DropCat/` 中的用户数据库或 Keychain 身份**；
   - Cask 的 `zap` 区块仅在用户显式执行 `brew uninstall --cask --zap dropcat` 时才清理配置与日志，且提示备份历史。

---

## 6. 全仓库改动点清单（Homebrew 与共存专项）

> 本清单仅列出在 `docs/web-mode-design.md` 一期改造基础上，落地 Homebrew Formula/Cask 分发与 macOS 权限/共存所需的增量改动点。

| 模块 / 文件 | 改动职责 |
| :--- | :--- |
| 新增 `crates/dropcat-daemon`（及 macOS Swift 轻量无界面壳 `apps/macos/DropCatRuntime/`） | 实现无界面 Runtime Core 进程 `dropcatd`：管理 `runtime.lock`（`flock`）、`0600` UDS IPC（含 `getpeereid` 校验）、动态挂载 `crates/dropcat-web`；macOS 目标复用 `DeviceIdentityStore`、`DatabaseKeyStore`、`LanDiscoveryBrowser`、`AwdlTransportController` 并打包为签名无界面 Bundle `DropCatRuntime.app`。 |
| 新增 `crates/dropcat-cli` | 提供 `dropcat` CLI：`status`、`doctor`（诊断 Keychain/本地网络/端口/锁冲突）、`web start\|stop\|status\|open\|config\|revoke`、`pair`、`devices`、`send` 等子命令，通过 `runtime.sock` 与当前唯一 Runtime Core 交互。 |
| `apps/macos/DropCat/DeviceIdentityStore.swift` & `DatabaseKeyStore.swift` | 规划统一 Developer ID 签名与 Data Protection Keychain 共享访问组迁移路径，保障 `dropcatd` 与 `DropCat.app` 无缝共享同一设备身份与历史库加密密钥；明确 Keychain 不可访问时的 CLI/桌面诊断错误码。 |
| `apps/macos/DropCat/DropCatApp.swift` & `CoreBridge.swift` | 升级 `terminateIfDuplicateInstanceRunning()`（`:746`）：启动时先探测 `runtime.lock` 与 `runtime.sock`；若本地 `dropcatd` 已运行，则进入薄 UI 附属模式通过 IPC 连接而非重复打开数据库或争抢端口；内嵌运行时同样暴露 `runtime.sock` 供 CLI 接入。 |
| `apps/macos/project.yml` & `apps/macos/Makefile` | 新增 `DropCatRuntime` 目标（universal `arm64 + x86_64`，`LSBackgroundOnly = true`，声明 `NSLocalNetworkUsageDescription` 与 `NSBonjourServices`）与 `package-runtime` 打包目标（输出 `dropcat-runtime-X.Y.Z-macos-universal.tar.gz`）。 |
| `.github/workflows/macos-release.yml` | 增加 `dropcatd` + `dropcat` CLI + `web-ui` 的签名、公证、tarball 打包步骤，以及自动更新 `homebrew-dropcat` Tap 中 `Formula/dropcat.rb` 与 `Casks/dropcat.rb` 的发版步骤。 |
| 新建独立仓库 `homebrew-dropcat` | 维护 `Formula/dropcat.rb`（含 `service` LaunchAgent 块与 `caveats` 使用提示）与 `Casks/dropcat.rb`（指向 signed universal DMG/ZIP）。 |

---

## 7. 验收场景（macOS 实机必测）

1. **默认 Homebrew 安装（Core + Web）**：在干净 macOS 15+ 上执行 `brew install <owner>/dropcat/dropcat && brew services start dropcat && dropcat web open`，系统正常授予本地网络权限，浏览器自动以当前端口与一次性启动码打开，完成配对、单聊、群聊与文件收发。
2. **显式桌面安装（Cask）**：执行 `brew install --cask <owner>/dropcat/dropcat`，`/Applications/DropCat.app` 正常通过 Gatekeeper 启动且签名验证通过。
3. **双形态共存零冲突**：`brew services` 运行 `dropcatd` 期间启动 `DropCat.app`，桌面端自动附着 `runtime.sock` 复用同一核心（`lsof` 验证仅 1 进程打开 `history.sqlite` 且仅 1 进程监听 `47890` / `47891`）；退出 `DropCat.app` 后，浏览器 Web 与后台消息接收不中断。
4. **身份与历史无缝衔接**：先在 Cask 桌面端完成配对并收发消息，完全退出桌面端后启动 Formula `dropcatd`，验证设备指纹（`DeviceId`）未变化、既有配对设备与加密聊天历史完整可读、未读数一致。
5. **非 root 保护与 IPC 权限**：以 `sudo` 启动 `dropcatd` 被明确拒绝；同机另一低权限 macOS 用户尝试连接 `runtime.sock` 被 `0700`/`0600` 与 `getpeereid` 双重拦截。
6. **AWDL 与 Bonjour 回归**：两台 macOS 均通过 Formula 安装运行 `dropcatd`，验证同局域网 Bonjour 自动发现与 AWDL 点对点传输路径优先级仍为 `AWDL > LAN > IPv6Direct > 设备中继 > Relay`。
