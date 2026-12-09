# Tasks

## 1. AWDL 通道基础与声明

- [x] 1.1 新增 `AwdlTransportController` 骨架：用 `NWListener` / `NWBrowser` 并设置 `includePeerToPeer = true`，服务类型 `_dropcat-awdl._tcp`；由 `CoreBridge` 持有，随网络运行时启停。验证：`make -C apps/macos build` 通过，单元测试断言启动/停止后控制器回到 `idle` 且无残留监听器。
- [x] 1.2 在 `Info.plist` 与 `project.yml` 的 `NSBonjourServices` 增加 `_dropcat-awdl._tcp`，并补充本地网络说明中的「点对点直连」表述；更新 `DiscoveryAndPairingModeTests` 中的服务声明断言。验证：`make -C apps/macos test` 通过。
- [ ] 1.3 双机 spike：两台开启 Wi-Fi 的 Mac（无需连接同一网络）临时启用广播/浏览，验证 AWDL 能发现对端并能建立 `NWConnection`；记录 `NWListener` 是否同时出现在基础 Wi-Fi 接口，回答 design 的 Open Question。验证：实测日志与结论写入 `openspec/changes/add-awdl-peer-to-peer/spike-notes.md`。

## 2. 字节桥接数据面

- [x] 2.1 定义可注入的 `ByteChannel` 抽象（分别包装 `NWConnection` 与回环 TCP），实现有界双向搬运器，处理半关闭、单侧错误、空闲超时与背压。验证：以回环套接字替代 `NWConnection` 的单元测试覆盖正常转发、对端关闭、大块传输与中断清理。
- [x] 2.2 实现入站桥接：`NWListener` 接受 AWDL 连接后只连接到 `127.0.0.1:<Rust 监听端口>` 并搬运字节；限制并发连接数，不提供任意目标转发。验证：单测注入监听/连接抽象，断言目标固定为本地监听端口、并发上限生效。
- [x] 2.3 实现出站桥接：为每次尝试创建仅绑定 `127.0.0.1:0` 的临时监听器并映射到对端 AWDL `NWEndpoint`，向 Rust 提供 `connect_pairing` / `connect_paired` 可用的回环端口。验证：单测覆盖端口分配（断言不等于 Rust 监听端口）、映射生命周期、Rust 未连入时的清理。
- [x] 2.4 资源上限与停止路径：每连接缓冲上限、握手/空闲超时、应用停止时关闭全部桥接并等待回调结束。验证：单测重复启停控制器，断言无残留连接、无崩溃。

## 3. 配对模式发现与候选整合

- [x] 3.1 扩展发现模型：`DiscoveredCandidate` 增加 AWDL 来源与 AWDL 端点信息，界面显示「AWDL 点对点 · 绕过接入点隔离」；自过滤继续使用 `inst` / `did` 前缀。验证：单测覆盖来源解析、自过滤与展示文案映射。
- [x] 3.2 候选合并与优先级：同一 `did` 前缀同时来自两种通道时合并为一条并优先 AWDL；缺失 `did` 时不跨通道合并。验证：单测覆盖同设备双通道、不同设备、缺失/异常 `did`。
- [x] 3.3 连接分支：`connectToCandidate` 对 AWDL 候选走出站桥接并复用现有 `connect_pairing`；失败后允许重试、回退基础 Wi-Fi 端点或手动连接；原有 Bonjour 与手动路径不变。验证：单测以桥接桩与 Rust 调用桩断言优先 AWDL、失败可回退、参数正确。
- [x] 3.4 配对模式生命周期集成：进入配对模式启动 AWDL 广播/浏览，退出或计时到期立即停止并清空 AWDL 候选；与现有 Bonjour 开关互不影响。验证：扩展 `DiscoveryAndPairingModeTests` 断言模式切换后的控制器状态与候选清空。

## 4. 已配对存在性与自动重连

- [x] 4.1 存在性广播：应用运行且存在已配对设备时广播仅含 `did` 前缀的中性服务；无已配对设备或应用停止时立即撤销；配对模式改为包含 `inst` + `did` 的配对服务。验证：单测断言两种模式的 TXT 字段与启停条件。
- [x] 4.2 `AwdlReconnectCoordinator`：发现已配对对端且其离线时，通过出站桥接调用现有 `connect_paired`；指数退避、成功重置、依赖 Rust `reconnect_inflight` 去重。验证：单测用桩覆盖离线触发、退避、成功停止、未配对广播被忽略。
- [x] 4.3 地址展示改写：桥接端口映射回设备，在线设备与配对快照中的 `127.0.0.1:<port>` 显示为「AWDL 点对点」；未知端口保持原样。验证：单测覆盖已知/未知端口映射与回退显示。
- [x] 4.4 安全回归：确认 Rust 的 `PairingChannelBinding`、SPKI 校验与 SAS 流程零改动，AWDL 候选与未配对存在性广播不产生信任。验证：运行既有 Rust 测试与 `make -C apps/macos test`，全部通过。
- [x] 4.5 修复桥接回环地址带来的重连与展示问题：Rust 自动重连与显式 `connect_paired` 均拒绝指向自身监听端口的回环地址；macOS 层「重新连接」优先路由到已发现的 AWDL 对端，历史「最后已知地址」展示为「AWDL 点对点（上次连接）」。验证：Rust 单测（47 项）、macOS AWDL/Discovery 单测与端到端桥接测试全部通过。

## 5. 设置开关（AWDL 点对点直连）

- [x] 5.1 设置持久化：新增「AWDL 点对点直连」开关（默认开启），使用 macOS 本地 `UserDefaults` 保存，不修改 Rust 设置模型；`CoreBridge` 发布并观察 `awdlP2PEnabled`。验证：单元测试覆盖默认值、修改后重启读取、无历史键时默认开启。
- [x] 5.2 运行时联动：关闭时控制器进入 `disabled`，立即注销广播、停止浏览/存在性广播/重连协调并拒绝新建桥接（含入站）；已建立的桥接连接保持到自然断开；开启时无需重启应用即可恢复并重新评估广播条件。验证：注入假控制器的单元测试断言启停调用顺序与已有连接保留行为。
- [x] 5.3 设置界面与说明：在设置页加入开关与说明（仅 Apple 设备可用、不经过中继、可能受企业网络限制），配对页区分「AWDL 已关闭」「系统不支持」「Wi-Fi 未开启」。验证：手动检查界面文案；单测覆盖状态到文案的映射。

## 6. 降级、诊断与文案

- [x] 6.1 状态与诊断建模：Wi-Fi 关闭、系统/硬件不支持 AWDL、权限拒绝、连接超时或失败时展示可理解原因，且不阻塞现有 Bonjour 与手动连接。验证：单测覆盖状态映射；手动关闭 Wi-Fi 检查提示与回退路径可用。
- [x] 6.2 文案与日志审查：候选来源、回退提示、存在性广播说明清晰；日志与 TXT 不包含聊天内容、文件名、备注等敏感数据。验证：审阅用户可见文案与诊断日志输出，确认敏感字段未写入。

## 7. 实机验证与文档

- [ ] 7.1 双机客户端隔离验证：在企业 SSID（启用 AP Isolation）下完成 AWDL 发现、首次配对（双方 SAS 一致）、断线自动重连、文本消息与文件传输；记录失败/未验证项。验证：结果、日志摘要与吞吐/延迟写入 `openspec/changes/add-awdl-peer-to-peer/verification.md`。
- [ ] 7.2 降级与开关矩阵验证：Wi-Fi 关闭、AWDL 开关关闭、对端为旧版本、Windows 对端、MDM 禁用 AWDL、无已配对设备等场景。验证：每项在 `verification.md` 中给出通过/失败/未测试结论。
- [x] 7.3 文档与发布说明：说明 AWDL 仅限 macOS、不使用任何中继、企业网络限制、设置开关位置与回退方式，以及如何确认当前连接走的是 AWDL。验证：按文档步骤可复现界面与连接行为。

## Workflow follow-up

- 在项目评审要求满足后归档本变更。
- 归档后确认 `peer-to-peer-transport` 主规范生成且内容与 delta 一致。
