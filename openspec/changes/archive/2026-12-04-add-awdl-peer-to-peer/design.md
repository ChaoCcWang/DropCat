# Design

## Context

现状（详见 `proposal.md`）：macOS 仅通过两条路径连接对端——

- 基础 Wi-Fi Bonjour：`LanDiscoveryBrowser` 使用 `NWBrowser`（`_dropcat._tcp`，当前显式 `includePeerToPeer = false`）发现，`LanPairingAdvertiser` 用旧版 `NetService` 广播；解析出的 `ManualEndpoint` 传给 Rust 核心，由 `TcpStream::connect_timeout` 直连对端监听端口（默认 `47890`，冲突时回退随机端口）。
- 手动 IP/端口：同样走 Rust TCP 直连。

配对与传输安全完全位于 Rust 核心：固定 SPKI 双向 TLS 1.3、Matrix SAS、每连接 AEAD。关键约束是 `PairingChannelBinding` 只绑定协议版本、双方 `DeviceId` 与 TLS exporter，**不包含任何网络地址**（`crates/dropcat-core/src/sas_pairing.rs:19`），因此更换底层传输路径不会改变 SAS 与身份验证语义。

已配对重连由 Rust 的 `auto_reconnect_loop`（`crates/dropcat-core/src/lan_runtime.rs:962`）读取持久化的 `last_known_address` 直连完成；macOS 层目前不参与重连协调。AWDL 桥接会把本机回环地址（`127.0.0.1:<对端监听端口>`）持久化为最后已知地址，因此 Rust 自动重连跳过指向**自身监听端口**的回环地址，`connect_paired` 也会拒绝该地址，跨进程重连由 macOS 层在发现 AWDL 广播后重新建立。Windows 使用 `mdns_sd`，本变更不涉及。

## Goals / Non-Goals

**Goals:**

- 在 macOS 上新增 AWDL 点对点发现/广播，使被 AP 客户端隔离的 Apple 设备无需服务器或中继即可直连。
- 通过字节透明桥接复用现有 Rust TCP/TLS 1.3、SAS、消息与文件协议，核心协议零改动。
- 候选去重、AWDL 优先，以及已配对设备的存在性广播与自动重连。
- 提供用户可见的「AWDL 点对点直连」开关，默认开启，可完全关闭 AWDL 活动且立即生效。
- AWDL 不可用或失败时完整保留现有 Bonjour、手动 IP 与直连重连路径。
- 广播生命周期、TXT 内容与回环桥接面的最小权限边界可测试、可审计。

**Non-Goals:**

- Windows Wi-Fi Direct、iOS 客户端、公网打洞、中继或任何外部服务。
- 修改 TLS/SAS/wire 协议、数据库 schema 或设备身份模型。
- 在配对模式与「存在已配对设备」之外常驻广播。
- 承诺所有企业网络、MDM 策略或硬件都支持 AWDL。

## Decisions

### 1. 使用 Network.framework 的 P2P 模式与独立服务类型

新增 `AwdlTransportController`，用 `NWListener` 与 `NWBrowser`，均设置 `NWParameters.includePeerToPeer = true`，广播/浏览独立服务 `_dropcat-awdl._tcp`；并在 `Info.plist` / `project.yml` 的 `NSBonjourServices` 中声明该类型。

- **理由**：旧版 `NetService` 没有 P2P 开关，无法通过 AWDL 广播；`includePeerToPeer` 是 Apple 官方支持的点对点发现/连接路径。独立服务类型避免与现有 `_dropcat._tcp` 的服务名冲突、重复候选，以及 Windows 客户端误连到桥接端口。
- **已否决的替代方案**：
  - 直接在现有浏览器的 `_dropcat._tcp` 上打开 `includePeerToPeer`：`NetService` 仍无法做 AWDL 广播，会出现「只有一端能被发现」的半可用状态；且同名服务可能被系统重命名为 `Name (2)`。
  - 用 `MultipeerConnectivity` 承担传输：它拥有自己的数据会话语义，难以把字节流透明交给 Rust TLS 栈。
  - 修改 wire 协议在 `NWConnection` 上直接跑应用层协议：破坏「协议零改动」目标，且需重新安全评审。

### 2. 采用「回环 TCP ↔ NWConnection」字节桥接，而不是让 Rust 直连 AWDL 链路地址

桥接器有两个方向：

- **出站（本机主动连接）**：为一次连接尝试创建仅绑定 `127.0.0.1:0` 的临时 TCP 监听器，记录「本地端口 → 对端 AWDL 端点」映射；随后调用现有 Rust `connect_pairing` / `connect_paired`，目标写为 `127.0.0.1:<临时端口>`。Rust 连入后，桥接器建立到对端的 `NWConnection` 并双向搬运字节；任一侧失败即关闭本地连接，让 Rust 按既有逻辑报错/退避。
- **入站（对端主动连接）**：`NWListener` 收到 AWDL `NWConnection` 后，主动连接 `127.0.0.1:<Rust 监听端口>`，双向搬运字节。Rust 将其视为普通入站连接。

- **理由**：AWDL 链路地址是带 scope 的链路本地 IPv6，`std::net::SocketAddr` 不解析 zone id，且第三方应用直接用 BSD 套接字访问 `awdl0` 的可行性未经验证；回环桥接完全在 macOS 层完成，Rust 无需感知 AWDL，TLS 仍在两端端到端握手，桥接器不解析明文。
- **约束**：出站临时端口不得等于 Rust 监听端口（否则 `CoreBridge.isSelfEndpoint` 会把候选误判为本机）；桥接监听器只绑定回环地址，接受一个连接后立即停止监听。
- **待验证的简化项**：若实测证明 Rust 可用 `SocketAddrV6` + scope id 直连 `awdl0` 链路地址，可后续去掉出站回环桥接；本设计不依赖该结论。

### 3. 候选模型、去重与优先级

- 为 `DiscoveredCandidate.DiscoverySource` 增加 `awdl`，界面文案「AWDL 点对点」，`interfaceDescription` 标注「绕过接入点隔离」。
- 浏览器同时浏览 `_dropcat._tcp` 与 `_dropcat-awdl._tcp`。合并规则：TXT `did` 前缀相同即视为同一设备，保留 AWDL 候选并吸收基础 Wi-Fi 候选；无 `did` 时按 `inst`/服务名保守处理，不跨通道合并。
- 排序：AWDL 候选优先；连接失败后允许回退到同设备的基础 Wi-Fi 端点或手动连接。
- AWDL 候选的连接**不走** `NetService.resolve`，而是由桥接器直接使用 `NWBrowser` 结果中的 `NWEndpoint` 建连。

### 4. 已配对设备的存在性与重连协调

- 应用网络运行时激活且有 ≥1 个已配对设备时，`AwdlTransportController` 广播存在性服务；TXT 仅含 `did` 前缀，服务实例名使用中性标识（如 `dropcat-<did 前 8 位>`），不广播显示名、备注或任何内容。
- 配对模式期间切换为配对服务：TXT 含 `inst`（本次配对令牌）与 `did` 前缀，实例名使用经清理的显示名，与现有 Bonjour 广播行为对齐。
- 新增 Swift 侧 `AwdlReconnectCoordinator`：订阅 Rust 设备与在线快照；当某已配对设备离线、AWDL 发现其 `did` 前缀、且本机未在重连该设备时，通过出站桥接调用 `connect_paired(deviceId:endpoint: 127.0.0.1:<port>)`。失败按指数退避重试，成功后重置；Rust 的 `reconnect_inflight` 继续负责与自动直连去重。
- 仅 `did` 前缀匹配用于发现，**不构成身份**；连接仍由固定 SPKI 双向 TLS 验证，前缀碰撞只会导致连接失败，不会产生信任。
- 在线设备展示：桥接连接在 Rust 侧显示为 `127.0.0.1:<port>`，`CoreBridge` 维护「桥接端口 → 设备」映射，把界面地址改写为「AWDL 点对点」；配对快照中的地址同理可标注。`HistoricalDevice.address` 若为回环地址（只可能来自 AWDL 桥接），展示为「AWDL 点对点（上次连接）」；用户点击「重新连接」时，若已发现该设备的 AWDL 广播则优先走出站桥接，否则给出「未发现 AWDL 广播」的明确提示而不是拨打失效回环地址。

### 5. 生命周期与状态机

`AwdlTransportController` 由 `CoreBridge` 持有，随网络运行时启停：

- `idle` → `listening`（监听器就绪，按需注册服务）→ `connecting`（出站桥接中）→ `active`（存在至少一条桥接连接）；开关关闭时为 `disabled`。
- 广播触发条件：`开关开启 && (pairingModeActive || pairedDeviceCount > 0)`；条件不满足时注销服务（监听器可保留以接受既有对端连接，或整体停止，二选一在实现中固定并测试）。
- 退出配对模式、配对计时到期、关闭开关、应用停止时立即停止广播并清空 AWDL 候选；关闭开关不强制断开已建立的桥接连接，仅停止新建。
- 监听路径变化（Wi-Fi 关闭/开启、睡眠唤醒）时重新评估 AWDL 可用性；不可用时进入降级状态并保留诊断信息。

### 6. 用户开关与持久化

在设置页新增「AWDL 点对点直连」开关，默认开启：

- **持久化位置**：使用 macOS 本地 `UserDefaults`（`@AppStorage` 或等价的小型设置封装），而不是 Rust 的 `AppSettingsModel` / SQLite 设置表。理由：AWDL 仅 macOS 可用，若加入跨平台设置模型需要同时修改 Rust 结构体、FFI 与存储 schema，违背「Rust 核心零改动」目标；本地开关按机器/用户保存也更符合语义。
- **运行时联动**：`CoreBridge` 发布 `awdlP2PEnabled` 状态并观察开关变化；关闭时控制器进入 `disabled`，立即注销广播、停止浏览与重连协调、拒绝新建桥接（含入站连接），但已有桥接连接继续传输直到自然断开；开启时无需重启应用，重新评估生命周期条件并恢复。
- **界面**：设置页展示开关与说明（仅 Apple 设备可用、不经过中继、可能受企业网络限制）；配对页在开关关闭时提示「AWDL 已关闭」，与「系统不支持 / Wi-Fi 未开启」区分。
- **已否决**：把开关加入 Rust `AppSettingsModel` 并同步到 SQLite——需要跨平台 schema 迁移与 FFI 变更，收益低且扩大改动面。

### 7. 安全与资源边界

- 桥接监听器仅绑定 `127.0.0.1`；入站 `NWListener` 只把字节转发到 `127.0.0.1:<Rust 端口>`，不提供任意目标转发能力。
- 桥接器不解析、不改写、不记录 TLS 明文；仅做有界缓冲的双向复制（每连接上限、空闲超时、单侧错误即双向关闭）。
- 限制并发桥接连接数与每设备出站尝试数，避免被附近设备滥发连接耗尽资源。
- AWDL 不引入新 entitlement；沿用现有本地网络权限说明，文案补充「点对点直连」。
- 不改变 SAS 通道绑定、证书校验策略与消息/文件加密路径。

### 8. 测试策略

- 单元测试（不依赖真实 AWDL）：候选去重与排序、自过滤、TXT 生成（配对/存在性两种）、桥接端口分配与 `isSelfEndpoint` 边界、在线地址改写、生命周期启停与状态转换、开关关闭/开启时控制器与协调器的即时联动及 UserDefaults 持久化。
- 桥接数据面测试：以可注入的 `ByteChannel` 抽象代替 `NWConnection`，用两个回环套接字验证双向搬运、半关闭、对端失败与背压；真实 `NWConnection` 行为仅做少量集成测试。
- 更新现有 `DiscoveryAndPairingModeTests`：`NSBonjourServices` 断言改为同时包含 `_dropcat._tcp` 与 `_dropcat-awdl._tcp`。
- 实机验证（无法在 CI 模拟）：两台 macOS 在启用客户端隔离的企业 SSID 下完成首次配对、断线重连、消息与文件传输；记录 AWDL 是否可用、吞吐与延迟。

## Risks / Trade-offs

- [企业 MDM、硬件或系统设置禁用 AWDL] → 以降级路径保留 Bonjour/手动连接，界面明确提示；发布前双机实测，并把支持矩阵写入兼容性报告。
- [AWDL 仅在 Apple 设备间可用] → 明确标注 macOS 专属；Windows 继续使用原路径，不做隐性降级承诺。
- [回环桥接增加一次用户态复制与端口占用] → 使用有界缓冲与批量 send/receive；仅 AWDL 路径承担开销，基础 Wi-Fi 直连不变。
- [存在性广播暴露设备 ID 前缀] → 仅广播前缀、最小 TXT、仅在存在已配对设备时开启；如后续需要更强隐私，可增加「仅配对模式广播」设置。
- [Rust 自动直连与 Swift AWDL 重连并发] → 复用 Rust `reconnect_inflight` 去重，协调器自身退避；连接替换遵循既有对称 tie-breaker。
- [桥接端口被误判为本机] → 出站端口由系统分配并断言不等于 Rust 监听端口；入站桥接调用本地监听端口时不经过 `isSelfEndpoint`。
- [AWDL 桥接持久化回环地址导致无效自连与误导展示] → Rust 自动重连与显式连接均拒绝指向自身监听端口的回环地址；macOS 层按 AWDL 广播重连，历史地址展示为「AWDL 点对点（上次连接）」。
- [AWDL 服务同时出现在基础 Wi-Fi 接口上导致重复] → 独立服务类型 + `did` 去重；必要时按 `awdl0` 接口过滤。
- [真实 AWDL 行为与文档不完全一致] → 在任务中安排早期双机 spike，先验证「发现 + 连接 + TLS 握手」再扩展重连协调。

## Migration Plan

- 纯增量：无数据库、协议或持久化格式变更；现有已配对设备与连接路径不受影响。
- 发布顺序：先合并桥接与配对模式发现（可先在设置中以开关控制），实机验证通过后再默认开启已配对存在性广播与重连。
- 回滚：移除控制器启动/订阅即可回到现有 Bonjour + 手动连接行为；无需数据迁移。

## Open Questions

- `NWListener` 在 `includePeerToPeer = true` 时是否同时在基础 Wi-Fi 接口广播 `_dropcat-awdl._tcp`，需用双机 spike 确认；该结果只影响去重/过滤细节，不改变整体方案。
- 是否需要为 `_dropcat-awdl._tcp` 在 Apple 的 Bonjour 服务类型中做额外注册（本地链路使用通常不需要），以实机验证为准。
