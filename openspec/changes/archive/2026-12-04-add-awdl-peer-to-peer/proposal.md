# Proposal

## Why

企业 Wi-Fi 常见「同一 SSID 下挂多个子网 + 无线客户端隔离（AP Isolation）」：终端之间的 ARP 与 mDNS 组播都会被 AP/AC 丢弃，导致 DropCat 既无法自动发现，也无法通过手动 IP 直连。Apple 设备的 AirDrop 通过 AWDL（Apple Wireless Direct Link，点对点 Wi-Fi）绕过 AP 直接通信；DropCat macOS 当前在 `LanDiscoveryBrowser` 中显式设置 `parameters.includePeerToPeer = false`，完全没有利用这条通道。

## What Changes

- macOS 新增 AWDL 点对点传输通道：在 Network.framework 中使用 `NWListener` / `NWBrowser`（`includePeerToPeer = true`）广播与发现 `_dropcat-awdl._tcp` 服务，作为现有 Bonjour（`_dropcat._tcp`）与手动 IP 之外的第三条发现路径。
- 新增透明字节桥接器：AWDL `NWConnection` 与「本机回环 TCP」之间双向转发，使 Rust 核心继续用现有 TCP + TLS 1.3 监听与连接流程，**不改动 TLS、Matrix SAS 配对、消息与文件协议**。
- 配对模式下的候选界面区分并优先展示 AWDL 候选（来源标记「AWDL 点对点」）；同一设备若同时被基础 Wi-Fi Bonjour 与 AWDL 发现，按设备 ID 前缀去重并优先选择 AWDL 通道。
- 已配对设备支持 AWDL 存在性广播与自动重连：应用运行且本地存在已配对设备时，广播仅含设备 ID 前缀的 AWDL 服务；当 Rust 常规直连不可用时，由 macOS 层协调通过 AWDL 桥接发起固定 SPKI 重连。
- 设置中新增「AWDL 点对点直连」开关（默认开启，macOS 本地持久化）：关闭后立即停止 AWDL 广播、发现、存在性广播与重连协调，不再新建 AWDL 桥接，但已建立的连接保持到自然断开；现有 Bonjour、手动 IP 与已配对直连路径不受影响。
- 更新 `NSBonjourServices` 声明，新增 `_dropcat-awdl._tcp`。
- Windows 端、iOS、公网打洞与中继保持不变；本变更不引入任何服务器或第三方流量依赖。

## Capabilities

### New Capabilities

- `peer-to-peer-transport`: Apple 平台 AWDL 点对点发现、广播、字节桥接、候选优先级与已配对设备重连行为；连接安全语义与既有局域网直连完全一致。

### Modified Capabilities

无既有主规范（`openspec/specs/` 当前为空）；本变更仅新增上述能力。

## Impact

- macOS 应用代码：`apps/macos/DropCat/LanDiscoveryBrowser.swift`（发现/广播）、`CoreBridge.swift`（配对模式生命周期、候选与重连协调、在线地址展示）、`RootView.swift`（候选来源与提示）、`Info.plist` / `project.yml`（Bonjour 服务声明）、`DropCatTests`（新增桥接与候选逻辑测试）。
- Rust 核心：协议与安全零改动；仅新增一处自动重连地址过滤（跳过指向自身监听端口的回环地址），避免 AWDL 桥接持久化的回环地址造成自连噪声。桥接其余部分完全在 Swift 层完成，Rust 仍只看到普通 TCP 连接（本机回环）。
- 权限与系统依赖：仅新增 Bonjour 服务类型声明；本地网络权限说明已存在。AWDL 无需额外 entitlement，但需要两端 macOS 开启 Wi-Fi（不必连接同一网络）。
- 设置：新增仅 macOS 使用的用户开关，使用本地 `UserDefaults` 持久化，不修改跨平台 SQLite 设置结构与 Rust FFI，保持核心零改动。
- 安全影响：传输层变化不影响身份认证与加密——SAS 通道绑定不包含网络地址，配对码与 SPKI 固定校验仍然生效；AWDL 候选与手动 IP 一样视为未授信输入。
- 平台限制：AWDL 仅 Apple 设备可用；Windows 设备继续走现有 Wi-Fi/Bonjour 或手动连接。公司 MDM、Wi-Fi 硬件或系统设置可能禁用 AWDL，需要双机实机验证。
