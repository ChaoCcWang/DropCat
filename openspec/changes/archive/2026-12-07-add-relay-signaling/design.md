# Design

## Context

现状（参见 `proposal.md`）：连接路径为前置变更 `add-multipath-transport` 统一管理的多路径框架（`TransportRegistry`、多网口缓存 `device_endpoints`、联通后网口交换与切换），覆盖 macOS AWDL 回环桥接、局域网 TCP + TLS 1.3（`LanRuntime`，默认端口 `47890`）与手动 IP。`PairingChannelBinding` 不绑定网络地址，因此传输替换不影响 SAS/SPKI。文件发送由 `LanRuntime::send_files` 在 `FileOffer` 中交换 `{file_id, name, size}`，确认后才发送内容。

设置通过 Rust `Settings` + SQLite 与 FFI 在双平台共享；macOS 使用 `AppSettingsModel`，Windows 使用 Tauri state/命令。本次在复用 `add-multipath-transport` 提供的 `TransportRegistry`（判定会话是否为 `TransportKind::Relay`）和通道切换能力的基础上，新增 Relay 服务端、客户端与 200 MiB 文件大小准入。

## Goals / Non-Goals

**Goals:**

- 公网 Relay 的发现撮合与受预算约束的小文件数据转发，macOS/Windows 共用 Rust 实现。
- 保持既有 TLS/SAS/AEAD 与文件协议不变，Relay 仅转发字节。
- 在 FileOffer 阶段可靠地执行单文件 200 MiB 上限，发送端与接收端双重校验。
- Relay 服务端可配置的每 IP 并发、每设备并发会话、单会话与设备日字节预算、速率限制，内存态无落盘；自部署 URL（域名/端口/私有路径）即为访问凭证，不维护冗余令牌。
- 中继默认关闭，配置与状态可见，不影响现有任何直连路径。

- **Non-Goals:**

- 首次配对发现（首版仅服务已配对设备；首次配对仍用局域网/手动 IP）。
- 公网打洞、UDP/QUIC、离线消息/文件、断点续传、账号体系或访问令牌体系。
- 通过 Relay 传输任何大于等于 200 MiB 的文件，即使分片或多次请求。
- 替代 AWDL 或局域网直连；Relay 永远是兜底。

## Decisions

### 1. 公网 Relay 使用 WSS（443）单连接多路复用

客户端与 Relay 建立一条持久 TLS/WebSocket 连接：控制帧使用 JSON（注册、订阅、心跳、候选下发、会话协商），数据帧使用二进制（`session_id + payload` 分块）。Relay 只在匹配的两个会话之间转发二进制帧。

- **理由**：企业网络通常放行 443 出站；WSS 可置于 Caddy/Nginx 之后自动处理证书；单连接减少 NAT/防火墙问题。
- **已否决**：额外自定义 TCP 端口（企业防火墙风险）；HTTP 轮询（延迟与开销高）；每个数据会话单独建连（连接数与时延不可控）。
- **约束**：每会话有界发送队列与背压；单帧上限 64 KiB；Relay 从不解析解密后的内容。

### 2. Relay 客户端放在 Rust 核心，数据会话复用回环桥接

新增 `crates/dropcat-relay`（服务端二进制）与 `dropcat-core::relay_runtime`（客户端）：

- 客户端维护 WSS 连接、已配对设备前缀订阅、候选缓存与 Relay 数据会话。
- 需要传输时，在 `127.0.0.1:0` 建立临时监听器，把回环 TCP 与 WSS 数据帧互相搬运；Rust 的 `connect_pairing` / `connect_paired` 仍连接本机回环端口，协议不变。
- 复用前置变更 `add-multipath-transport` 提供的 `TransportRegistry`（`Arc` 共享），将 Relay 回环桥接端口登记为 `TransportKind::Relay`，供 `LanRuntime` 执行 200 MiB 文件准入、优先级优选与手动切换。

- **理由**：跨平台共享、无需为两套 UI 复制逻辑；回环桥接已被 AWDL 验证，TLS 端到端不受影响。
- **已否决**：把 Relay 客户端写在 Swift（Windows 不可用）；为 `LanRuntime` 引入新的异步流抽象（改动面大，需重审协议路径）。
- **细节**：入站 Relay 桥接先绑定 `127.0.0.1:0` 源端口并注册后再连接 Rust 监听端口，消除「会话先建立、登记后到」的竞态；出站桥接使用已知的临时监听端口登记。

### 3. 发现与候选优先级

- 客户端只上报**已配对且 Available** 设备的 16 位 `did` 前缀与本地候选地址；Relay 仅在双方互相订阅时下发候选，不提供可搜索目录。
- 候选与联通优先级统一为：**点对点（AWDL，macOS）→ 局域网直连（含缓存多网口）→ Relay 候选 → Relay 数据会话 → 手动 IP**；Relay 候选只补充直连失败后的地址列表，且通过 Relay 联通后自动走 `add-multipath-transport` 的网口交换与探活流程，探测到 AWDL 或局域网可达即在空闲态升级脱离中继。
- 首版不支持「配对房间码」；未配对设备不能通过 Relay 发现彼此。
- Relay 数据会话对已配对设备**自动接受**（双方均启用中继），无需额外弹窗；可在后续版本增加按对端策略。

### 4. 文件大小准入：发送端与接收端双重校验

- 新增常量 `MAX_RELAY_FILE_BYTES = 200 * 1024 * 1024`（209,715,200，即 200 MiB）。
- `LanRuntime::send_files` 在创建记录和发送 `FileOffer` 前，若该 peer 的 `TransportKind == Relay`：
  - 逐文件检查 `size < MAX_RELAY_FILE_BYTES`；任一文件超限则**整个请求失败**，返回专用错误（FFI 新错误码），不读取文件内容、不写传输记录、不产生 Relay 流量。
- 接收端在收到 `FileOffer` 时同样检查：若会话经 Relay 且任一文件超限，直接以专用 reason code 拒绝，不落盘、不接受。
- 直连/AWDL 会话不应用该上限；会话重连到直连后自动恢复原行为。
- **理由**：发送端提供即时、可理解的错误；接收端防御旧版/被修改的发送端。Relay 因端到端加密无法识别文件边界，因此服务端只能执行字节预算作为硬上限。

### 5. Relay 服务端预算与限流

- 配置项：监听地址、TLS/反向代理（支持私有 `/ws` 路径）、全局/单 IP 最大并发连接、每设备最大并发会话、单会话字节预算、每设备日预算、每设备速率上限、心跳 TTL。
- 内存桶按 `did_prefix` 与 `session_id` 计数，连接上限按来源 IP（含本机反代透传的 `X-Real-IP` / `X-Forwarded-For`）计数；超限时关闭会话并返回明确错误；进程重启即清空。
- 建议默认值（可配置）：单会话 256 MiB、每设备每日 512 MiB、并发会话 4、单 IP 并发 64、心跳 30s/TTL 90s。
- 不记录消息/文件内容；仅记录聚合流量与错误计数用于运维。

### 6. 配置与开关

- Rust `Settings` 新增 `relay_enabled: bool`（默认 false）与 `relay_url: Option<String>`，随 SQLite 迁移；FFI 设置读写扩展。
- 开关/URL 变更立即生效（断开并按需重连），无需重启；关闭时清空候选并停止数据会话，但不影响现有直连会话。
- 设置页提供「测试连接」，区分网络不可达、证书错误、URL 格式错误与协议版本不匹配。

### 7. 界面与状态

- 设置页新增「中继发现」区块：开关、URL、测试连接、状态与今日已用流量。
- 候选/设备列表标注「中继发现」来源；在线地址可显示「中继（小文件）」；聊天/文件界面在 Relay 会话下显示中继标识。
- 超过 200 MiB 的文件在 Relay 会话中被拒绝时，提示「超过中继小文件上限，请改用直连/AWDL/有线」，并提供重试入口。
- Windows 与 macOS 的文案、状态与错误码保持一致。

### 8. 测试策略

- Rust 单元测试：协议编解码、版本检查、订阅匹配、TTL 清理、单 IP 并发/设备预算/速率/会话并发限制、会话配对与帧转发、`TransportRegistry` 判定、文件大小边界（199 MiB 通过 / 200 MiB 拒绝）。
- 集成测试：进程内 Relay 服务 + 两个 `LanRuntime` 经回环中继完成 TLS/SAS 配对、重连与小文件传输；超限文件被拒绝且 Relay 字节计数不变。
- 设置迁移与 FFI 测试；macOS/Windows 设置页与错误文案测试。
- 部署冒烟：Docker/反向代理下 WSS 连接、心跳与断线清理。

## Risks / Trade-offs

- [公网 Relay 被扫描或滥用] → 反向代理可配置随机私有路径（URL 即凭证），服务端叠加单 IP/设备并发、速率上限与单会话/日预算；不提供目录与开放代理。
- [Relay 可见元数据] → 仅上报 did 前缀、在线状态、地址与流量；文档明确隐私边界。
- [WebSocket 队头阻塞或吞吐不足] → 二进制分块、有界队列与背压、多会话隔离；大文件本就不允许经中继。
- [被修改客户端绕过 200 MiB 限制] → 接收端二次校验 + Relay 服务端字节预算作为硬上限。
- [首次配对仍不可用] → 明确提示使用局域网/手动 IP；后续可另立「配对房间码」变更。
- [Relay 抢占直连] → 严格优先级与「仅在直连/AWDL 失败后建立数据会话」的判定；测试覆盖。
- [新增依赖与许可证] → 选定 WSS/服务端库后核查 MIT/Apache 兼容性与 Windows/macOS 构建。
- [公网延迟与可用性] → URL 可配置、可自托管多实例；Relay 不可达时不影响其他路径。

## Migration Plan

- 纯增量、默认关闭：现有设备与连接不受影响；SQLite 设置表仅新增列，迁移失败时保留原库并提示。
- 发布顺序：先部署 Relay 服务端 → 发布客户端；用户自行填写 URL 并开启。
- 回滚：关闭开关或回退客户端即可回到现有直连路径；服务端可独立下线，无客户端数据迁移。

## Open Questions

- 默认日预算与并发数的最终取值（建议 512 MiB/设备/日、4 并发），可按实际部署调整。
- WSS 服务端/客户端库的最终选型（如 tokio-tungstenite / axum）与许可证核查，在实现首任务确定。
- 是否在后续版本提供「配对房间码」以支持首次配对，作为独立变更再评估。
