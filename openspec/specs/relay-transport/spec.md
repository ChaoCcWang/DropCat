# relay-transport Specification

## Purpose

通过可选公网中继为已配对设备提供跨网络发现与受预算约束的小文件兜底传输，同时保持端到端身份认证与加密不变，并严格禁止大文件经中继传输。

## Requirements

### Requirement: 通过 Relay 发现已配对设备

中继开关开启且已配置时，系统 SHALL 与 Relay 建立出站连接，仅上报本机已配对设备的设备 ID 前缀与候选地址，并接收订阅对端的候选地址；Relay 候选 MUST 标注来源并视为未授信输入。

#### Scenario: Relay 发现离线对端

- **WHEN** 两台已配对设备均启用中继但所在网络无法互相发现
- **THEN** 双方 SHALL 从 Relay 获得对端候选地址，并在界面显示「中继发现」来源

#### Scenario: 未配对设备不可见

- **WHEN** 某设备未与本机配对
- **THEN** Relay MUST NOT 向本机返回其在线状态或地址，用户也不能通过 Relay 搜索陌生设备

#### Scenario: 中继关闭或不可达

- **WHEN** 用户关闭中继开关、未配置 Relay 或 Relay 不可达
- **THEN** 系统 SHALL 继续使用局域网、AWDL 与手动 IP 路径，不得阻塞或报错中断现有连接

### Requirement: Relay 仅在直连失败后作为兜底

系统 SHALL 按「点对点（AWDL，macOS）→ 局域网直连 → Relay 候选 → Relay 数据会话 → 手动 IP」的优先级尝试与优选连接；Relay 数据会话 MUST NOT 抢占可用的 AWDL 或局域网直连，且通过 Relay 联通后若探测到可达的 AWDL 或局域网路径，SHALL 交由多路径优选逻辑在空闲时自动升级脱离 Relay。

#### Scenario: AWDL 或局域网可用时不使用中继

- **WHEN** 对端可通过 AWDL（macOS）或局域网直连
- **THEN** 系统 SHALL 按 AWDL 优先于局域网的顺序使用直连，不得为此传输建立 Relay 数据会话

#### Scenario: 直连全部失败后启用中继

- **WHEN** AWDL 与局域网直连均不可用，且双方均可访问 Relay
- **THEN** 系统 SHALL 在用户允许的前提下建立 Relay 数据会话并继续传输

#### Scenario: 经 Relay 联通后发现直连路径则升级脱离中继

- **WHEN** 设备先通过 Relay 恢复在线，随后通过多路径网口交换探测到可达的局域网或 AWDL 路径
- **THEN** 系统 SHALL 按 `AWDL > 局域网 > Relay` 在空闲态自动升级至直连通道并释放 Relay 数据会话

### Requirement: Relay 数据会话保持端到端安全

Relay 数据会话 MUST 为透明字节转发；TLS 1.3 握手、固定 SPKI 校验、Matrix SAS 配对与每连接 AEAD SHALL 继续在两端完成，Relay MUST NOT 获得明文、私钥或可信身份。

#### Scenario: 首次经中继配对

- **WHEN** 双方通过 Relay 数据会话完成首次配对
- **THEN** 两端显示一致的 SAS，确认后建立信任，Relay 全程无法解密或冒充任一端

#### Scenario: 身份验证失败

- **WHEN** 对端公钥与已持久化身份不匹配或 SAS 不一致
- **THEN** 连接或配对 MUST 失败，系统不得因经由 Relay 而跳过任何身份校验

### Requirement: 小文件准入与 200 MiB 上限

经 Relay 数据会话发送文件时，系统 SHALL 在发送 FileOffer 前检查每个文件大小；任一文件大于等于 200 MiB（209,715,200 字节）时 MUST 拒绝整个请求，不读取也不发送任何文件内容，并提示改用直连、AWDL 或手动路径；大文件 MUST NOT 经 Relay 部分传输。

#### Scenario: 文件超过上限

- **WHEN** 当前会话经 Relay 且用户选择了 250 MiB 的文件
- **THEN** 系统 SHALL 在 FileOffer 阶段拒绝发送并提示超过中继小文件上限，不产生任何中继流量

#### Scenario: 多文件请求中的超限文件

- **WHEN** 多文件请求中任一文件达到或超过 200 MiB
- **THEN** 系统 MUST 拒绝整个请求，不得只发送其中较小的文件

#### Scenario: 直连会话不受上限影响

- **WHEN** 当前会话为局域网或 AWDL 直连
- **THEN** 文件大小上限不适用，保持既有文件传输行为

### Requirement: Relay 字节预算、限速与并发约束

Relay 服务端 SHALL 按会话、设备与来源 IP 执行可配置的字节预算、速率与并发上限；预算耗尽或超限时 MUST 关闭对应数据会话或拒绝新连接，客户端 SHALL 向用户显示原因与可操作提示。

#### Scenario: 会话预算耗尽

- **WHEN** 一条 Relay 数据会话达到服务端字节预算
- **THEN** Relay SHALL 终止该会话，发送端界面显示中继预算已用尽并建议改用直连

#### Scenario: 并发或速率超限

- **WHEN** 同一来源 IP 或设备超过服务端并发连接数、并发会话数或速率上限
- **THEN** Relay SHALL 拒绝新建连接/会话并返回明确错误，客户端不得无限重试

### Requirement: 中继配置、开关与状态展示

设置页 SHALL 提供「中继发现」开关（默认关闭）、Relay URL 与连接测试；自部署中继以 URL 本身作为访问凭证，无需配置额外访问令牌；macOS 与 Windows 行为一致。

#### Scenario: 首次配置中继

- **WHEN** 用户输入 Relay URL 并开启开关
- **THEN** 系统 SHALL 校验地址格式、测试连接并显示已连接/证书错误/不可达状态

#### Scenario: 关闭中继

- **WHEN** 用户关闭中继开关
- **THEN** 系统 SHALL 立即断开 Relay 连接并清空 Relay 候选，已建立的局域网/AWDL 会话不受影响

### Requirement: 中继隐私、生命周期与日志边界

Relay 通信 MUST 仅包含设备 ID 前缀、在线状态、候选地址与传输字节，不得包含设备名称、备注、消息内容、文件名或历史数据；应用停止、关闭中继或不存在已配对设备时 SHALL 立即撤销 Relay 注册。

#### Scenario: 不上报敏感元数据

- **WHEN** 客户端向 Relay 注册或发送心跳
- **THEN** 载荷不得包含聊天内容、文件名、备注或其他业务数据

#### Scenario: 应用退出立即注销

- **WHEN** 应用退出或网络运行时停止
- **THEN** 系统 SHALL 关闭 Relay 连接，Relay 应在心跳超时后清除其在线记录
