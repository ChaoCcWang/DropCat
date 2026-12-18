# DropCat（抛猫）

**默认点对点、端到端加密的消息与文件传输工具。**

DropCat 让 macOS 与 Windows 设备在同一个局域网内直接互传消息和文件，不需要账号、不需要上传到网盘，也没有中心服务器保存内容。局域网不可达时，可以按需接入自托管的公网 Relay，让两台已配对设备在小文件传输与跨网络场景下保持连通；Relay 只转发加密字节，不接触明文。

[下载最新版本](https://github.com/ChaoCcWang/DropCat/releases) · [问题反馈](https://github.com/ChaoCcWang/DropCat/issues) · [Apache-2.0 License](LICENSE)

---

## 为什么是 DropCat

大多数跨设备传输工具默认把数据交给云端：登录账号、上传文件、生成分享链接，再下载回来。DropCat 反过来做：

- **数据默认留在局域网**：设备发现、消息、文件与配对认证都在本机与对端之间完成。
- **端到端加密不是可选项**：首次配对核对短码，之后每次连接都校验固定公钥，消息与文件在 TLS 1.3 之上还有每连接 AEAD 加密。
- **没有账号与设备目录**：不需要注册，不需要邮箱，也不需要把设备信息交给第三方。
- **网络不好也能用**：优先直连，直连不可达时按需走自托管 Relay，而不是被迫依赖公有云。
- **桌面原生体验**：macOS 与 Windows 都是原生应用，支持托盘/菜单栏驻留、系统通知、开机启动、拖拽与粘贴文件。

适合这些场景：

- 同一 Wi-Fi 下 Mac ↔ Windows 互传文件，不想经过网盘或聊天软件。
- 办公室、家庭、实验室等对隐私敏感的环境。
- 企业 Wi-Fi 开启客户端隔离，普通 mDNS/直连失效的 macOS 设备之间仍可通过 AWDL 直连。
- 两台设备不在同一网络，但都愿意连接一个自托管 Relay。

---

## 功能一览

### 设备发现与配对

- **局域网自动发现**：通过 mDNS/Bonjour 发现处于配对模式的 DropCat 设备，不广播已配对设备的展示名称。
- **手动连接**：输入对端 IP / 端口即可发起安全配对，适合组播被禁用或跨子网的网络。
- **配对模式**：默认开启 180 秒，到期自动停止发现；进入配对模式后其他设备才能发现你。
- **双向短码确认**：首次配对双方核对同一组 SAS 短码，确认对方身份后才建立信任。
- **中继配对**：两台设备都连接到同一个 Relay 且处于配对模式时，可以跨网络完成首次配对，之后再协商直连或继续走 Relay。
- **设备备注**：给已配对设备设置本地备注，方便区分多台同名设备。

### 消息与文件

- **当前消息类型**：文本、Markdown、图片、普通文件与贴纸（内置动画 emoji + 自定义表情包）。
- **端到端加密消息**：单条文本上限 32 KiB，支持发送中/已送达/已读/失败/结果未知状态与手动重试。
- **图片消息**：输入框可粘贴图片文件或剪贴板图片数据；图片经类型、大小与内容校验后自动接收并保存到应用媒体缓存，不逐次弹确认。
- **贴纸与表情包**：内置 48 个常用 emoji（Fluent UI Emoji 原始 3D PNG）随应用分发；支持导入 zip/文件夹自定义表情包（GIF/APNG/WebP，单张 ≤ 30 MiB）。对方缺少贴纸时自动按需补发原始文件并缓存，离线历史仍可显示；重置聊天历史不会删除用户表情库。详见 `docs/stickers.md`。
- **撤回与取消**：文本可随时撤回并“重新编辑”；传输中的图片/文件可取消，接收端会清理未完成临时文件；已完成图片撤回只隐藏并保留缓存，已完成普通文件不可撤回。
- **文件传输**：一次最多选择 64 个普通文件；接收前可确认，也可关闭确认自动保存到默认目录。
- **拖拽与粘贴**：文件拖入聊天区、输入区或直接粘贴（macOS 文件 URL / Windows 资源管理器复制的文件）即可发送；粘贴图片会作为图片消息发送。
- **进度与状态**：发送、接收、失败、拒绝、完成状态可见，支持重新发送与打开文件所在目录。
- **聊天记录**：本地 SQLite 持久化，聊天历史整库加密、配对数据独立明文存储；离线时可只读浏览；默认加载最近 20 条，滚动时动态加载更早内容；支持未读计数、已读回执、最新消息预览、会话按最新消息排序与设备备注。
- **显式编辑**：设置页可保存字段与设备备注默认只读，点击铅笔进入编辑，点击对勾保存并显示短暂 toast；即时开关仍直接生效。
- **清空记录 / 清除会话**：
  - 清空记录只删除本机聊天与文件记录，不删除磁盘文件；
  - 解除配对后可清除会话，同时删除设备与全部本地历史，设备从列表移除。
- **文本复制**：消息气泡右键提供「全选 / 复制」，macOS 使用自定义中文菜单替换系统默认菜单。
- **输入体验**：整体式圆角输入框，Enter 发送、Shift+Enter 换行，隐藏滚动条，发送按钮位于右下角。

### 多链路与自动优选

DropCat 会为同一台已认证设备维护多条可用路径，并严格遵循：

```text
AWDL（macOS 点对点） > 局域网直连 > Relay（公网中继）
```

- **AWDL 点对点（仅 macOS ↔ macOS）**：绕过企业 Wi-Fi 的接入点隔离，不经过路由器或云端。
- **局域网直连**：同一网络下的普通 TCP 直连，支持多网口、多地址并发重连。
- **Relay 中继**：跨网络、禁用组播或直连失败时的兜底通道，默认关闭，需手动配置自托管服务地址。
- **自动升级/回退**：连接建立后会在加密隧道内交换可用网口并探活；发现更高优先级路径时自动切换，文件传输期间延后切换，弱网回退带冷却窗口。
- **会话级手动切换**：聊天窗口顶部可查看所有已验证路径与 RTT，并手动切换（仅当前会话生效）。

### 桌面能力

- macOS 菜单栏 / Windows 系统托盘驻留，关闭窗口后可继续后台接收。
- 系统通知：配对、文件、消息可分别开关。
- 开机启动、可自定义默认下载目录、可自定义广播展示名称。
- Windows 安装器自动写入防火墙规则（TCP 监听端口与 mDNS UDP 5353），程序内置单实例互斥。
- 应用内检查更新：macOS 支持下载并安装签名 pkg，Windows 支持下载并自动打开安装包，按向导完成升级。

---

## 安全模型

DropCat 的信任建立在“设备身份”而不是“账号”上。

| 环节 | 机制 |
|---|---|
| 首次配对 | TLS 1.3 双向认证 + 双方核对同一 SAS 短码 |
| 已配对重连 | 固定对端 SPKI 公钥校验，身份不匹配直接拒绝 |
| 消息与文件 | TLS 1.3 通道内再做每连接 AEAD 加密 |
| 本机身份 | 私钥仅保存在本机，由系统保护（Windows DPAPI / macOS 本机存储） |
| 默认网络范围 | 仅局域网；不开启 Relay 时不建立任何公网连接 |
| Relay 可见信息 | 仅 16 位设备 ID 前缀、在线状态与流量计数；不可见设备名称、备注、消息、文件名或明文内容 |

补充说明：

- Relay 是**透明加密字节转发**，服务端纯内存运行、不落盘数据库；设备内容仍由两端端到端加密保护。
- Relay 地址本身就是访问凭证，请勿公开；可在反向代理层限制路径或来源 IP。
- 通过 Relay 传输时单文件必须小于 **200 MiB（209,715,200 字节）**，超限会在 FileOffer 阶段整批拒绝；局域网直连与 AWDL 不受此限制。
- 配对模式开启期间会广播中性服务名与设备 ID 前缀，不包含展示名、备注、消息或文件名。

### 本地数据与加密存储

- **聊天历史整库加密**：`history.sqlite` 使用 SQLCipher 加密，包含消息正文、文件名与路径、传输错误以及 Relay 访问地址。数据库密钥为独立的 32 字节随机值，macOS 存入 Keychain（`ThisDeviceOnly`），Windows 使用 DPAPI 用户范围保护；密钥不会写入数据库、日志或网络请求。
- **配对数据单独存储**：设备、备注、配对状态、会话元数据与端点保存在明文 `devices.sqlite`。这样历史数据库密钥丢失或被显式重置时，设备身份与配对记录仍然保留，不需要重新配对；设备名称与备注按本设计不加密。
- **绑定当前设备**：历史密钥不与备份或换机迁移兼容。密钥丢失、库损坏或换机后，聊天历史无法恢复；应用会明确提示并提供「重置本地历史」，重置只删除无法解密的 `history.sqlite` 与密钥，不改变设备身份、配对记录或已接收文件。
- **不在加密范围**：已接收的实际文件内容、诊断日志与网络传输（已有 TLS）不由本功能加密。
- **降级不兼容**：旧版本应用无法打开加密后的 `history.sqlite`；降级后需要重置聊天历史，配对与设备身份不受影响。

---

## 平台支持

| 能力 | macOS | Windows |
|---|---|---|
| 局域网发现 / 直连 | ✅ | ✅ |
| 手动 IP / 端口连接 | ✅ | ✅ |
| 端到端加密消息与文件 | ✅ | ✅ |
| Relay 发现 / 配对 / 小文件中继 | ✅ | ✅ |
| AWDL 点对点（绕过 AP 隔离） | ✅（macOS ↔ macOS） | — |
| 拖拽 / 粘贴文件发送 | ✅ | ✅ |
| 托盘或菜单栏驻留 | ✅ | ✅ |
| 系统通知 / 开机启动 | ✅ | ✅ |
| 自动更新 | ✅ 应用内安装 pkg | ✅ 应用内下载并打开安装包 |

系统要求：

- **macOS 13.0+**，Universal 包同时支持 Apple Silicon 与 Intel。
- **Windows 10/11 x64**，需要 WebView2 Runtime；安装器为 per-machine NSIS 安装包。

> 协议版本：多路径控制帧使用线协议 `2.0`，与早期 `1.0` 客户端不互通，跨设备使用请保持两端版本一致。

---

## 快速使用

1. 从 [Releases](https://github.com/ChaoCcWang/DropCat/releases) 下载对应平台安装包并安装。
2. 两台设备都打开 DropCat，在「发现并配对设备」页面进入 **配对模式**。
3. 在局域网候选中选择对方，或在 Windows/macOS 上手动输入对端 IP / 端口。
4. 核对双方显示的 SAS 短码一致后确认配对。
5. 在聊天页发送消息，或把文件拖入窗口 / 输入框，也可以直接粘贴文件。
6. 需要跨网络时，在「设置 → 中继发现」填写自托管 Relay 地址并开启；服务端部署见 [deploy/relay/README.md](deploy/relay/README.md)。

常见问题：

- **互相发现不了**：确认双方都处于配对模式、处于同一局域网，并允许应用通过系统防火墙的专用网络。
- **企业 Wi-Fi 下 Windows 连不上 Mac**：可能是 AP 隔离或跨子网，改用 AWDL（仅 mac ↔ mac）、手动 IP 或 Relay。
- **Relay 连不上**：公网地址必须使用 `wss://`，并确认域名、证书、路径与反向代理转发正确。

---

## 未来构想

DropCat 的目标不是再做一个网盘，而是成为“设备之间可信、直接、可验证的数据通道”。后续方向包括：

- **移动端与更多平台**：Android 优先（Wi-Fi Direct / NSD + Relay），逐步覆盖 iOS 与其他桌面系统。
- **更可靠的点对点通道**：探索 Windows 上与 AWDL 等价的点对点能力；在 Relay 基础上实现打洞与 NAT 穿透，尽最大努力绕过局域网限制与跨网段隔离。
- **更丰富的消息类型**：在文本、图片与文件之外支持表情包，并提供可自定义的表情包管理。
- **更强的传输能力**：文件夹传输、断点续传、多任务队列、限速与完整性校验展示。
- **多设备与协作**：设备组、群发、跨设备剪贴板与轻量协同，同时保持端到端加密边界。
- **Relay 自托管体验**：一键部署、配额与可观测性、细粒度访问控制。
- **体验与可访问性**：更完整的键盘操作、辅助功能、国际化与更清晰的网络诊断。

以上为方向性规划，不代表具体版本承诺；欢迎通过 Issue 讨论场景与优先级。

---

## 项目结构

```text
crates/
  dropcat-core/        Rust 核心：配对、TLS、消息/文件、传输优选、AWDL 桥接
  dropcat-storage/     SQLite 本地存储
  dropcat-relay/       自托管 Relay 服务端
  dropcat-relay-proto/ Relay 线协议
apps/
  macos/               SwiftUI macOS 应用（XcodeGen + Rust 静态库）
  windows/             Tauri 2 + WebView 前端 + Rust 桌面壳
deploy/relay/          Relay 部署示例（Docker / systemd / 反代）
openspec/              规格、变更与打包发布文档
```

---

## 自己构建

### 公共前置

- Rust stable（各 crate 的 `rust-version` 为准）
- Node.js 22（Windows 前端与 Tauri CLI）
- Git

### macOS

前置：Xcode、`xcodegen`、Rust 两个目标、签名证书（仅打包签名时需要）。

```bash
brew install xcodegen
rustup target add aarch64-apple-darwin x86_64-apple-darwin

cd apps/macos
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer   # 若 xcode-select 指向 CLT

make build     # Debug 构建
make test      # 单元测试
make release   # Universal Release（arm64 + x86_64）
make package   # 生成 zip / dmg / pkg + SHA256SUMS.txt
```

产物在 `apps/macos/dist/`。`make package` 使用 Developer ID Application / Installer 证书签名，但本地打包不做公证；正式包由 GitHub Actions 公证并 staple。证书身份可在 `apps/macos/Makefile` 的 `SIGN_IDENTITY` / `INSTALLER_SIGN_IDENTITY` 中查看或覆盖。

### Windows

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
cd crates/dropcat-core && cargo test
cd crates/dropcat-storage && cargo test
cd crates/dropcat-relay && cargo test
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

tag 会同时触发 `.github/workflows/macos-release.yml` 与 `.github/workflows/windows-release.yml`，分别产出 macOS Universal（dmg/pkg/zip）和 Windows NSIS 安装包，并发布到同一个 GitHub Release。

---

## 参与贡献

- 提交 Issue 前请附上系统版本、连接方式（AWDL / 局域网 / Relay）、复现步骤与日志路径。
- 安全相关问题请避免公开披露细节，先通过私下渠道联系维护者。
- 提交代码前至少运行对应平台的测试；涉及核心协议时请同时运行 `crates/dropcat-core` 与 `crates/dropcat-storage` 测试。

## 许可证

[Apache License 2.0](LICENSE)
