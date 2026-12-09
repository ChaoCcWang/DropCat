# Proposal

## Why

AWDL 只覆盖 Apple 设备；Windows 与 macOS 之间、以及组播被禁用的跨子网网络中，现有 Bonjour/手动 IP 往往无法发现或直连。需要一个可选的公网「发现 + 小文件兜底」中继：不改变端到端加密与配对信任，只在直连失败时提供受严格预算约束的透明字节转发，并明确拒绝大文件经中继传输。

## What Changes

- 新增可自部署的公网 Relay 服务（独立 Rust 二进制）：仅做设备撮合与小文件中继，内存态、无数据库、不解析明文。
- 新增跨平台 Rust Relay 客户端（macOS / Windows 共用）：出站 TLS/WebSocket（443）长连接，上报已配对设备 ID 前缀与候选地址，交换对端候选并触发直连。
- 连接优先级保持 **点对点（AWDL，macOS）→ 局域网直连（含缓存多网口）→ Relay 候选 → Relay 小文件中继 → 手动 IP**；Relay 数据通道仅作为直连失败后的兜底，并在联通后复用 `add-multipath-transport` 交换网口与自动升级回直连。
- Relay 数据中继仅允许**单文件小于 200 MiB**；文件超过上限时必须在 FileOffer 阶段拒绝，不读取也不发送任何文件内容，并提示改用直连/AWDL/有线。大文件永远不得经 Relay 传输。
- Relay 做透明字节转发：两端仍完成 TLS 1.3 + Matrix SAS + 每连接 AEAD，Relay 不可解密、不可冒充。
- Relay 服务端按来源 IP 与设备执行连接数、会话并发、字节预算与速率限制，内存态无落盘；客户端与界面明确提示「当前通过中继」及剩余额度。
- 设置新增「中继发现」开关（默认关闭）、Relay URL（URL 本身即访问凭证，可含私有路径）与连接状态；macOS 与 Windows 行为一致。
- 不提供账号体系、访问令牌、离线消息/文件、断点续传、公网打洞或 Windows Wi-Fi Direct。

## Capabilities

### New Capabilities

- `relay-transport`: 公网 Relay 的发现撮合、直连失败时的小文件中继、文件大小准入、字节预算/限流、安全边界、开关与跨平台行为。

### Modified Capabilities

无既有主规范需求变更；Relay 专属的文件大小准入与小文件兜底由新能力承载，既有局域网/AWDL/手动路径保持不变。

## Impact

- 新增 `crates/dropcat-relay`（服务端二进制、协议、部署配置）与 `dropcat-core` 内的 Relay 客户端/桥接模块，接入前置变更 `add-multipath-transport` 提供的 `TransportRegistry` 与多路径切换框架。
- 扩展 Rust 设置模型与 SQLite 设置表（Relay URL/开关），新增 FFI；不引入额外的访问令牌或钥匙串/DPAPI 凭据。
- macOS：`CoreBridge`、`RootView`、设置页；Windows：Tauri state/commands、`main.js` 设置页与连接状态。
- 文件发送路径：`LanRuntime::send_files` 在 FileOffer 前按当前连接传输类型执行 200 MiB 准入检查；需要能识别某条会话是否经 Relay。
- 依赖：WebSocket/TLS 客户端与服务端库、TLS 证书处理；需完成许可证与 Windows/macOS 兼容性核查。
- 运维：公网 Relay 部署文档、TLS/反向代理（可自定义私有路径）、监控与配额配置。
- 安全与隐私：Relay 可见设备 ID 前缀、来源 IP 与流量大小，不可见文件名、消息内容或明文；恶意 Relay 最多造成连接失败，无法绕过 SPKI/SAS。

## Assumptions

- 「200M」按 **200 MiB = 209,715,200 字节** 作为单文件硬上限；界面显示为「200 MB」。
- 一个 FileOffer 可包含多个文件，但每个文件都必须小于上限；Relay 会话另有服务端可配置的总字节预算（默认建议 512 MiB/设备/日）。
- 首版 Relay 只服务**已配对设备**的发现与重连；首次配对仍使用手动 IP 或局域网发现。
