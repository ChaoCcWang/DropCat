# DropCat（抛猫）

**默认点对点、端到端加密的消息、群聊与文件传输工具。**

DropCat 让 macOS、Windows 与 Linux 设备在局域网或跨网络场景下直接互传消息、图片、贴纸、文件与去中心化小群聊，不需要账号、不需要上传到网盘，也没有中心服务器保存内容。除了 macOS 与 Windows 原生桌面应用外，DropCat 还提供**无界面后台 Runtime Core（`dropcatd`）+ 命令行（`dropcat`）+ 按需加载的本地 Web 模式**，既可通过 Homebrew 一键安装后台服务与浏览器端，也可在桌面端随时开启浏览器访问。

[下载最新版本](https://github.com/ChaoCcWang/DropCat/releases) · [Homebrew 安装](#安装与快速使用) · [问题反馈](https://github.com/ChaoCcWang/DropCat/issues) · [Apache-2.0 License](LICENSE)

---

## 为什么是 DropCat

大多数跨设备传输工具默认把数据交给云端：登录账号、上传文件、生成分享链接，再下载回来。DropCat 反过来做：

- **数据默认留在局域网**：设备发现、消息、群聊、文件与配对认证都在本机与对端之间完成。
- **端到端加密不是可选项**：首次配对核对短码，之后每次连接都校验固定公钥，消息与文件在 TLS 1.3 之上还有每连接 AEAD 加密。
- **没有账号与设备目录**：不需要注册，不需要邮箱，也不需要把设备信息交给第三方。
- **多链路自动优选**：按 `AWDL > 局域网 > 公网 IPv6 直连 > 设备中继 > 公网 Relay` 自动探测与升级，弱网或跨网也能保持连通。
- **桌面、浏览器与命令行同一套核心**：桌面原生客户端、无界面后台 `dropcatd`、CLI 与浏览器 Web UI 共享同一份设备身份、已读水位与加密历史库。

适合这些场景：

- 同一 Wi-Fi 下 Mac ↔ Windows ↔ Linux 互传消息与大文件，不经过网盘或聊天软件。
- 办公室、家庭、实验室等对隐私敏感的环境，或需要无界面常驻/脚本自动化（CLI）的服务器与工作站。
- 企业 Wi-Fi 开启客户端隔离，普通 mDNS/直连失效的 macOS 设备之间仍可通过 AWDL 直连。
- 两台设备不在同一网络，但具备公网 IPv6、可借助共同已配对设备中继，或连接同一个自托管 Relay。

---

## 功能一览

### 设备发现、配对与身份

- **局域网自动发现**：通过 mDNS/Bonjour 发现处于配对模式的 DropCat 设备，不广播已配对设备的展示名称。
- **手动连接**：输入对端 IP / 端口即可发起安全配对，适合组播被禁用或跨子网的网络。
- **配对模式**：默认开启 180 秒（支持 30–600 秒），到期自动停止发现；进入配对模式后其他设备才能发现你。
- **双向短码确认**：首次配对双方核对同一组 SAS 短码，确认对方身份后才建立信任。
- **中继配对**：两台设备都连接到同一个 Relay 且处于配对模式时，可以跨网络完成首次配对，之后再协商直连或继续走 Relay。
- **本机头像与设备备注**：支持设置本机头像（静态图与 GIF，≤ 256 KiB）并向对端同步；可给已配对设备设置本地备注区分同名设备。

### 消息、图片、贴纸与文件

- **当前消息类型**：文本、Markdown、图片、普通文件与贴纸（内置 3D 表情 + 自定义表情包）。
- **端到端加密消息**：单条文本上限 32 KiB，支持发送中/已送达/已读/失败/结果未知状态与手动重试。
- **图片消息与内置图片浏览器**：输入框支持粘贴图片文件或剪贴板图片；图片经类型、大小与内容校验后自动接收并保存到媒体缓存。点击图片进入内置图片浏览器，支持放大/缩小、1:1、自适应、滚轮缩放、拖拽平移、拷贝图片、下载保存及同会话多图切换。
- **贴纸与表情包**：内置 48 个常用 emoji（Fluent UI Emoji 原始 3D PNG）随应用分发；支持导入 zip/文件夹自定义表情包（GIF/APNG/WebP，单张 ≤ 30 MiB），对端缺少时按需补发原件并缓存，重置聊天历史不会删除用户表情库。详见 [docs/stickers.md](docs/stickers.md)。
- **撤回与取消**：文本可随时撤回并「重新编辑」；传输中的图片/文件可取消并清理未完成临时文件；已完成图片撤回只隐藏并保留缓存，已完成普通文件不可撤回。
- **文件传输**：单次最多选择 64 个普通文件；支持接收前确认或关闭确认自动保存到默认目录（同名自动重命名不覆盖），无界面 `dropcatd` 同样支持后台自动接收。
- **拖拽与粘贴**：文件拖入聊天区、输入区或直接粘贴即可发送；粘贴图片自动作为图片消息发送。
- **聊天记录与跨端权威未读**：本地 SQLite 持久化（`history.sqlite` 整库加密 + `devices.sqlite` 独立明文存储）；离线可只读浏览，默认加载最近 20 条并支持上滚分页；未读计数基于持久化已读水位由运行时统一维护，桌面端、Web 多标签页与 CLI 状态一致。
- **清空记录 / 清除会话**：清空记录只删除本机聊天与文件记录，不删磁盘文件；解除配对后可清除会话并移除设备与全部本地历史。

### 去中心化群聊

- **定位与拓扑**：面向 3–12 台熟人/局域网设备的去中心化小群，采用**稀疏多 Hub 转发网**，无中心消息服务器。
- **群内委托信任**：群主签发的 `GroupManifest(epoch)` 包含全部成员 SPKI；接受邀请即在该群作用域内允许成员建连，无需群内两两手动 SAS 配对，且严格隔离、不自动提升为 1:1 已配对设备。
- **消息与大文件**：支持群文本、Markdown、图片及公告拉取式大文件（Announce + Pull），结合位图聚合确认与离线向量差集补齐。
- **成员与设置**：支持创建群聊、群名/成员管理、已读回执与桌面/Web/CLI 全端收发。详见 [docs/group-chat-design.md](docs/group-chat-design.md)。

### Web 模式（动态模块化）

- **按需加载、零空转开销**：桌面客户端（macOS / Windows）与 `dropcatd` 均内置动态 Web 模块（默认关闭）。未启用时不监听端口、不启任务、不订阅事件；即使已启用，无已鉴权浏览器连接时也不订阅或转发核心消息。
- **安全本地服务**：仅绑定本机回环 `127.0.0.1`（默认端口 `47891`，支持在弹窗或 CLI 中动态修改，端口冲突明确报错不静默换端口）；默认 HTTP/WS，可选启用 HTTPS/WSS（支持自定义 PEM 证书路径或一键生成独立 ECDSA P-256 自签证书并展示 SHA-256 指纹）。
- **会话鉴权**：通过 30 秒一次性启动链接换取 `HttpOnly; SameSite=Strict` 会话 Cookie，配合同源 `Origin` 校验，支持一键「在浏览器打开」、「复制浏览器链接（点击时即时生成一次性 key）」与「撤销全部浏览器会话」。
- **浏览器专属体验**：直接复用共享前端界面，并补充顶栏本地服务连接状态（已连接/重连中/不可用）、独立浏览器系统通知（多标签去重）与标签页标题实时未读数 `(N) 抛猫`；断线重连自动从客户端/Runtime Core 同步权威未读快照。详见 [docs/web-mode-design.md](docs/web-mode-design.md)。

### 无界面后台 Runtime Core（`dropcatd`）与 CLI（`dropcat`）

- **后台独立运行**：`dropcatd` 不依赖 GUI，可由 `brew services`、systemd 或 `dropcat daemon start` 在后台常驻，通过 `0600` 本地 Unix Domain Socket（Windows 为 Named Pipe）提供控制面接口，并支持在无浏览器/桌面界面时按配置自动接收普通文件与图片。
- **完整命令行覆盖**：所有命令支持 `--json` 机器可读输出，方便脚本集成：

```bash
dropcat status                              # 本机身份、在线设备、未读数与 Web 状态
dropcat doctor                              # 诊断锁文件、IPC Socket、密钥、数据库与 Web 资源
dropcat web start --port 47891              # 启用/更新本地 Web 模块（支持 --https）
dropcat web open                            # 签发一次性链接并在默认浏览器打开
dropcat web url                             # 仅输出一次性浏览器链接
dropcat devices list                        # 列出已配对设备与实时链路状态
dropcat pair start --duration 180           # 开启配对模式 / list / connect / confirm
dropcat send <peer> "你好"                  # 发送文本或 --markdown（peer 支持设备名/备注/ID 前缀）
dropcat send-file <peer> ./a.pdf            # 发送文件或 --image 图片
dropcat files pending                       # 查看待接收文件（accept [--dir] / reject 支持 ID 前缀）
dropcat groups list                         # 群聊 list / send / send-file / download / messages
dropcat settings get                        # 查看或 settings set 修改下载目录、中继、自动接收等配置
dropcat events                              # 实时订阅状态变更事件流（Ctrl+C 退出自动退订）
```

### 多链路与自动优选

DropCat 会为同一台已认证设备维护多条可用路径，并严格遵循 5 级优先级：

```text
AWDL（macOS 点对点） > 局域网直连（LAN） > 公网 IPv6 直连（Ipv6Direct） > 设备中继（DeviceRelay） > 公网中继（Relay）
```

- **AWDL 点对点（仅 macOS ↔ macOS）**：绕过企业 Wi-Fi 的接入点隔离，不经过路由器或云端。
- **局域网直连（LAN）**：同一网络下的普通 TCP 直连，支持多网口、多地址并发重连。
- **公网 IPv6 直连（Ipv6Direct）**：两端均具备公网单播 IPv6 地址（`2000::/3`）时直接建立点对点连接，无需中继。
- **设备中继（DeviceRelay）**：当两端无法直连但均连接到同一台开启「允许本设备作为中继」的共同已配对设备时，借由该设备转发端到端密文，不接触明文。
- **公网中继（Relay）**：跨网络或上述直连/设备中继不可达时的兜底通道，默认关闭，需手动配置自托管服务地址。
- **自动升级/回退与手动切换**：连接建立后在加密隧道内交换候选网口并探活，发现更高优先级路径时自动切换（文件传输期间延后切换，弱网回退带冷却窗口）；聊天窗口顶部支持查看已验证路径与 RTT 并临时手动切换。

### 桌面能力

- **双模式布局与紧凑列表**：支持「桌面模式（左右分栏）」与「精简模式（单栏栈）」一键切换并记忆窗口尺寸；会话支持置顶、2 行紧凑列表项与右上角联通方式标记。详见 [docs/ui-layout-modes.md](docs/ui-layout-modes.md)。
- **精简设置页**：设备只读诊断信息（身份指纹、监听端口、系统名/主机名、网络接口）默认折叠为单行，身份异常时自动展开；Web 模式在「文件」与「系统」之间提供勾选开关、打开/复制图标与高级配置弹窗。
- **驻留与通知**：macOS 菜单栏 / Windows 系统托盘驻留，关闭窗口后继续后台接收；配对、文件、消息通知可分别开关；支持开机启动、自定义默认下载目录与广播展示名。
- **安装与更新**：Windows 安装器自动写入防火墙规则（TCP 监听端口与 mDNS UDP 5353）并内置单实例互斥；macOS 与 Windows 桌面端均支持应用内检查更新。

---

## 安全模型

DropCat 的信任建立在「设备身份」而不是「账号」上。

| 环节 | 机制 |
|---|---|
| 首次配对 | TLS 1.3 双向认证 + 双方核对同一 SAS 短码 |
| 已配对重连 | 固定对端 SPKI 公钥校验，身份不匹配直接拒绝 |
| 群聊信任 | 群主签名 `GroupManifest(epoch)` 委托信任，严格限定于该群协议帧 |
| 消息与文件 | TLS 1.3 通道内再做每连接 AEAD 加密 |
| 本机身份 | 私钥仅保存在本机，由系统保护（macOS Keychain / Windows DPAPI / Linux 权限受限密钥文件） |
| 默认网络范围 | 仅局域网；不开启 Relay 时不主动连接外部中继 |
| 本地 Web 与 IPC | Web 仅绑 `127.0.0.1` + 一次性启动码 + `HttpOnly` Cookie + 同源 Origin 校验；IPC Socket 权限 `0600` |
| Relay / 设备中继可见信息 | 仅转发密文与必要路由元数据（Relay 仅见 16 位设备 ID 前缀、在线态与流量计数），不可见消息、文件名或明文内容 |

补充说明：

- Relay 是**透明加密字节转发**，服务端纯内存运行、不落盘数据库；设备内容仍由两端端到端加密保护。
- Relay 地址本身就是访问凭证，请勿公开；可在反向代理层限制路径或来源 IP。
- 通过公网 Relay 传输时单文件必须小于 **200 MiB（209,715,200 字节）**，超限会在 FileOffer 阶段整批拒绝；局域网直连、IPv6 直连与 AWDL 不受此限制。
- 配对模式开启期间会广播中性服务名与设备 ID 前缀，不包含展示名、备注、消息或文件名。

### 本地数据与加密存储

- **聊天历史整库加密**：`history.sqlite` 使用 SQLCipher 加密，包含消息正文、群聊记录、文件名与路径、传输错误以及 Relay 访问地址。数据库密钥为独立的 32 字节随机值，macOS 存入 Keychain（`ThisDeviceOnly`），Windows 使用 DPAPI 用户范围保护，Linux 无系统密钥环时保存于 `0600` 本地密钥文件；密钥不会写入数据库、日志或网络请求。
- **配对数据单独存储**：设备、备注、配对状态、会话元数据与端点保存在明文 `devices.sqlite`。这样历史数据库密钥丢失或被显式重置时，设备身份与配对记录仍然保留，不需要重新配对；设备名称与备注按本设计不加密。
- **绑定当前设备**：历史密钥不与备份或换机迁移兼容。密钥丢失、库损坏或换机后，聊天历史无法恢复；应用会明确提示并提供「重置本地历史」，重置只删除无法解密的 `history.sqlite` 与密钥，不改变设备身份、配对记录、用户表情库或已接收文件。
- **不在加密范围**：已接收的实际文件内容、诊断日志与网络传输（已有 TLS）不由本功能加密。
- **降级不兼容**：旧版本应用无法打开加密后的 `history.sqlite`；降级后需要重置聊天历史，配对与设备身份不受影响。

---

## 平台支持

| 能力 | macOS 桌面端 | Windows 桌面端 | Runtime Core + CLI + Web（macOS / Linux / Windows） |
|---|---|---|---|
| 局域网发现 / 直连 | ✅ | ✅ | ✅（mDNS / 手动 IP） |
| 公网 IPv6 直连 / 设备中继 / Relay | ✅ | ✅ | ✅ |
| AWDL 点对点（绕过 AP 隔离） | ✅（macOS ↔ macOS） | — | —（需桌面端） |
| 端到端加密单聊 / 群聊 / 文件 / 贴纸 | ✅ | ✅ | ✅（Web 全量 + CLI 单聊/群聊收发） |
| 动态本地 Web 模式（WS / WSS） | ✅ | ✅ | ✅ |
| 拖拽 / 粘贴文件发送 | ✅ | ✅ | ✅（浏览器端） |
| 托盘或菜单栏驻留 / 开机自启 | ✅ | ✅ | ✅（`brew services` / systemd） |
| 系统通知 | ✅ 原生通知 | ✅ 原生通知 | ✅ 浏览器独立通知 |
| 自动更新 / 包管理升级 | ✅ 应用内 pkg / Homebrew Cask | ✅ 应用内下载安装包 | ✅ Homebrew Formula 升级 |

系统要求：

- **macOS 13.0+**（桌面端与 Homebrew Formula 均为 Universal 包，同时支持 Apple Silicon 与 Intel）。
- **Windows 10/11 x64**（桌面端需 WebView2 Runtime，提供 per-machine NSIS 安装包；Runtime Core 提供免安装便携 zip）。
- **Linux x86_64 / aarch64**（无界面 Runtime Core + CLI + Web，支持 Homebrew on Linux 或 GitHub Releases tarball）。

> 协议版本：多路径控制帧使用线协议 `2.0`，与早期 `1.0` 客户端不互通，跨设备使用请保持两端版本一致。

---

## 安装与快速使用

### 通过 Homebrew 安装（推荐，支持 macOS 与 Linux）

DropCat 通过自有 Tap（`ChaoCcWang/homebrew-dropcat`）分发，遵循 Homebrew「**默认 Formula = 后台服务 + CLI + Web，显式 `--cask` = 桌面应用**」约定：

#### 默认安装：无界面 Runtime Core + CLI + Web（Formula）

```bash
brew install ChaoCcWang/dropcat/dropcat
```

> Homebrew 7+ 首次从第三方 Tap 安装或加载 Cask 时，若提示未受信任的 Tap，按提示执行一次 `brew trust chaoccwang/dropcat` 即可。

安装内容包含 `dropcatd`（后台核心）、`dropcat`（CLI）与共享静态前端 `web-ui/`。以**当前普通用户**启动后台服务（**切勿使用 `sudo`**）：

```bash
brew services start dropcat
dropcat status
dropcat doctor
dropcat web open    # 签发一次性链接并在默认浏览器打开完整 Web 界面
```

常用服务与升级命令：

```bash
brew services restart dropcat   # 重启后台服务
brew services stop dropcat      # 停止后台服务
brew update && brew upgrade dropcat
```

#### 可选安装：原生 macOS 桌面应用（Cask）

```bash
brew install --cask ChaoCcWang/dropcat/dropcat
# 若此前通过 .dmg/.pkg 手动安装过 /Applications/DropCat.app，可加 --force 改由 Homebrew Cask 接管：
brew install --cask --force ChaoCcWang/dropcat/dropcat
# 升级桌面应用：
brew upgrade --cask dropcat
```

> **签名与共存说明**
> - Formula 与 Cask 共用同一用户数据目录（macOS 默认 `~/Library/Application Support/DropCat`），通过 `runtime.lock` 保证同一数据目录单实例运行，防止双进程并发读写数据库或争抢端口；切换运行形态前先停止另一侧即可无缝延续配对与加密历史。
> - macOS Formula 预编译包为 Universal（`arm64` + `x86_64`），使用 Apple Developer ID 与固定标识符（`com.dropcat.runtime` / `com.dropcat.cli`）签名并公证，避免版本升级后反复触发钥匙串重授权。
> - 更多架构与权限细节见 [docs/homebrew-distribution-design.md](docs/homebrew-distribution-design.md)。

### 从 GitHub Releases 下载

也可在 [Releases](https://github.com/ChaoCcWang/DropCat/releases) 下载对应平台安装包：

- **macOS 桌面端**：Universal `.dmg` / `.pkg` / `.zip`（Apple Silicon + Intel，已签名公证）
- **Windows 桌面端**：x64 NSIS 安装包（`*-setup.exe`）
- **无界面 Runtime Core + CLI**：`dropcat-runtime-<ver>-{macos-universal,linux-x86_64,linux-aarch64}.tar.gz` 与 `windows-x86_64.zip`

### 首次配对与日常使用

1. 安装并启动 DropCat（桌面端直接打开应用；无界面版运行 `brew services start dropcat` 并执行 `dropcat web open` 或直接使用 `dropcat` CLI）。
2. 两台设备进入 **配对模式**（桌面/Web 在「发现并配对设备」开启，CLI 运行 `dropcat pair start`）。
3. 在局域网候选中选择对方，或手动输入对端 IP / 端口；核对双方显示的 SAS 短码一致后确认配对。
4. 在聊天页发送文本/Markdown/图片/贴纸，或拖拽/粘贴文件；桌面端如需浏览器访问，在「设置 → Web 模式」勾选启用并点击图标打开或复制链接。
5. 需要跨网络时，在「设置 → 中继发现」（或 `dropcat settings set`）填写自托管 Relay 地址并开启；服务端部署见 [deploy/relay/README.md](deploy/relay/README.md)。

常见问题：

- **互相发现不了**：确认双方都处于配对模式、处于同一局域网，并允许应用通过系统防火墙的专用网络。
- **企业 Wi-Fi 下 Windows 连不上 Mac**：可能是 AP 隔离或跨子网，改用 AWDL（仅 mac ↔ mac）、公网 IPv6 直连、设备中继、手动 IP 或 Relay。
- **Relay 连不上**：公网地址必须使用 `wss://`，并确认域名、证书、路径与反向代理转发正确。
- **`brew services start dropcat` 启动后首次提示钥匙串授权（macOS）**：当无界面 `dropcatd` 首次访问此前由桌面端创建的加密历史库钥匙串条目时，请在系统弹窗输入密码点击「始终允许」（最多 2 次：历史库密钥与设备私钥），后续经由 Homebrew 升级不再重复弹窗。

---

## 未来构想

DropCat 的目标不是再做一个网盘，而是成为「设备之间可信、直接、可验证的数据通道」。后续方向包括：

- **移动端与更多平台**：Android 优先（Wi-Fi Direct / NSD + Relay），逐步覆盖 iOS 与其他桌面系统。
- **桌面端与后台服务同机共存（薄 UI 模式）**：当 `dropcatd` 已在后台运行时，桌面应用直接通过本地 IPC 接入运行中的核心实例，实现真正常驻无缝衔接。
- **更可靠的点对点通道**：探索 Windows 上与 AWDL 等价的点对点能力；在 Relay 基础上实现打洞与 NAT 穿透，尽最大努力绕过局域网限制与跨网段隔离。
- **更强的传输能力**：文件夹传输、断点续传、多任务队列、限速与完整性校验展示。
- **跨设备协同**：跨设备剪贴板同步与轻量协同，同时保持端到端加密边界。
- **Relay 自托管体验**：一键部署、配额与可观测性、细粒度访问控制。
- **体验与可访问性**：更完整的键盘操作、辅助功能、国际化与更清晰的网络诊断。

以上为方向性规划，不代表具体版本承诺；欢迎通过 Issue 讨论场景与优先级。

---

## 项目结构

```text
crates/
  dropcat-core/        Rust 核心：配对、TLS/AEAD、单聊/群聊/文件、5 级传输优选、AWDL 桥接
  dropcat-storage/     SQLCipher 加密历史库 + 明文配对库存储与迁移
  dropcat-web/         动态本地 Web 模块（HTTP/HTTPS 静态页与文件流 + WS/WSS + 懒订阅）
  dropcat-ipc/         本地控制面 IPC 协议与单实例锁（Unix Socket / Windows Named Pipe）
  dropcat-runtime/     无界面后台 Runtime Core（dropcatd）
  dropcat-cli/         命令行控制工具（dropcat）
  dropcat-relay/       自托管 Relay 服务端
  dropcat-relay-proto/ Relay 线协议
apps/
  macos/               SwiftUI macOS 应用（XcodeGen + Rust 静态库 + 内嵌共享 Web UI）
  windows/             Tauri 2 + 共享 Web/桌面前端 + Rust 桌面壳
scripts/               Runtime 打包、本地签名安装、Homebrew Tap 渲染与推送、Windows 交叉编译脚本
deploy/relay/          Relay 部署示例（Docker / systemd / 反代）
docs/                  Web 模式、Homebrew 分发、群聊、双模式布局、贴纸与本地开发验证文档
openspec/              规格、变更与打包发布文档
```

---

## 自己构建

日常本地快速开发与免打包热验证流程详见 [docs/local-dev-and-verification.md](docs/local-dev-and-verification.md)。

### 公共前置

- Rust stable（以各 crate 的 `rust-version` 为准）
- Node.js 22（共享前端与 Tauri CLI）
- Git

### Runtime Core（`dropcatd`）与 CLI（`dropcat`）

```bash
# 编译共享 Web 前端、dropcatd 与 dropcat，并安装到 ~/.local（macOS 自动使用本机 Developer ID 签名）
./scripts/install-runtime-local.sh

# 验证安装
dropcat --version
dropcatd --version
```

或手动编译单测：

```bash
cargo test --locked --manifest-path crates/dropcat-web/Cargo.toml
cargo test --locked --manifest-path crates/dropcat-ipc/Cargo.toml
cargo test --locked --manifest-path crates/dropcat-runtime/Cargo.toml
cargo test --locked --manifest-path crates/dropcat-cli/Cargo.toml
```

### macOS 桌面端

前置：Xcode、`xcodegen`、Rust 两个目标、签名证书（仅打包签名时需要）。

```bash
brew install xcodegen
rustup target add aarch64-apple-darwin x86_64-apple-darwin

cd apps/macos
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer   # 若 xcode-select 指向 CLT

make build     # Debug 构建
make run-dev   # 隔离目录开发启动（支持前端热构建免重启刷新）
make test      # 单元测试
make release   # Universal Release（arm64 + x86_64）
make package   # 生成 zip / dmg / pkg + SHA256SUMS.txt
```

产物在 `apps/macos/dist/`。`make package` 使用 Developer ID Application / Installer 证书签名，但本地打包不做公证；正式包由 GitHub Actions 公证并 staple。证书身份可在 `apps/macos/Makefile` 的 `SIGN_IDENTITY` / `INSTALLER_SIGN_IDENTITY` 中查看或覆盖。

### Windows 桌面端

#### 原生构建（推荐，产物与流水线一致）

前置：Windows 10/11、Visual Studio Build Tools（C++ 桌面开发）、WebView2 Runtime、Node 22、Rust + `x86_64-pc-windows-msvc`。

```powershell
cd apps/windows
npm ci
npm test
npx tauri build --ci --target x86_64-pc-windows-msvc --bundles nsis -- --locked
```

产物：`apps/windows/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/*-setup.exe`。

#### 在 macOS 上交叉编译便携版

默认 vendored OpenSSL 在 Windows 目标下需要 `nmake`。macOS 本地推荐先用 zig 构建静态 OpenSSL，再启用 `prebuilt-sqlcipher-openssl` 绕过 nmake：

```bash
cargo fetch --manifest-path crates/dropcat-storage/Cargo.toml
rustup target add x86_64-pc-windows-msvc
sh scripts/build-windows-openssl-zig.sh /tmp/dropcat-openssl-win64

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

产物为 `src-tauri/target/x86_64-pc-windows-msvc/release/DropCat.exe`，需要与 `WebView2Loader.dll` 一起分发。SQLCipher 与 OpenSSL 均静态链接，不需要额外的 libcrypto DLL。**不要**直接使用 `cargo xwin build`，缺少 Tauri `custom-protocol` 特性会导致页面无法加载；必须走 `npx tauri build`。`CFLAGS="-DSQLCIPHER_OMIT_LOG"` 用于移除 SQLCipher 默认 stderr 日志，避免 Windows GUI 进程在无控制台环境下递归导致栈溢出。

> 如果本机已有 Windows `nmake`，也可以省略 `prebuilt-sqlcipher-openssl`，走与 CI 一致的 vendored OpenSSL 路径。完整命令见仓库根目录 `AGENTS.md`。

### 核心与存储测试

```bash
cargo test --manifest-path crates/dropcat-core/Cargo.toml
cargo test --manifest-path crates/dropcat-storage/Cargo.toml
cargo test --manifest-path crates/dropcat-relay/Cargo.toml
cargo test --manifest-path crates/dropcat-web/Cargo.toml
cargo test --manifest-path crates/dropcat-ipc/Cargo.toml
cargo test --manifest-path crates/dropcat-runtime/Cargo.toml
cargo test --manifest-path crates/dropcat-cli/Cargo.toml
```

### 构建 Relay 服务端

```bash
cd crates/dropcat-relay
cargo build --release
# 产物：target/release/dropcat-relay
```

部署方式（二进制、Docker、systemd、HTTPS 反向代理）见 [deploy/relay/README.md](deploy/relay/README.md)。

### 发布流程

发布以 **Git tag** 为准：

1. 更新版本号（Rust crates、macOS `Makefile` / `project.yml` / `Info.plist`、Windows `package.json` / `tauri.conf.json` / `Cargo.toml` 等；完整清单见 [openspec/packaging.md](openspec/packaging.md)）。
2. 提交并推送分支。
3. 推送形如 `vX.Y.Z` 的 tag：

```bash
git tag -a vX.Y.Z -m "DropCat vX.Y.Z"
git push origin vX.Y.Z
```

推送正式 tag 会同时触发 3 条 GitHub Actions 流水线并汇总发布到同一个 GitHub Release：

- `.github/workflows/macos-release.yml`：构建并签名公证 macOS Universal 桌面包（dmg / pkg / zip），并在配置了 `HOMEBREW_TAP_TOKEN` 时自动更新 `Casks/dropcat.rb`。
- `.github/workflows/windows-release.yml`：构建 Windows x64 NSIS 安装包。
- `.github/workflows/runtime-release.yml`：构建 macOS Universal（签名公证）、Linux（`x86_64` / `aarch64`）与 Windows x64 的 `dropcatd` + `dropcat` + `web-ui` 发行包，并在配置了 `HOMEBREW_TAP_TOKEN` 时自动更新 `ChaoCcWang/homebrew-dropcat` 的 `Formula/dropcat.rb`。

---

## 参与贡献

- 提交 Issue 前请附上系统版本、运行形态（桌面端 / `dropcatd` + Web / CLI）、连接方式（AWDL / 局域网 / IPv6 / 设备中继 / Relay）、复现步骤与日志路径。
- 安全相关问题请避免公开披露细节，先通过私下渠道联系维护者。
- 提交代码前至少运行对应平台的测试；涉及核心协议或运行时时请同时运行 `dropcat-core`、`dropcat-storage` 及相关 crate 测试。

## 许可证

[Apache License 2.0](LICENSE)
