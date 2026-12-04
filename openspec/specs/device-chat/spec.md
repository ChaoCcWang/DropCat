# device-chat Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 历史设备列表及在线状态
系统 SHALL 默认展示历史配对设备及其名称、备注、在线状态、当前或最后已知 IP，离线时明确标识 IP 为最后已知；仅身份验证成功后才能显示设备在线。

#### Scenario: 设备离线
- **WHEN** 已配对设备无法建立已验证连接
- **THEN** 系统 SHALL 保留该设备及其最后已知 IP 并标记为离线

#### Scenario: IP 被其他设备占用
- **WHEN** 连接最后已知 IP 的设备不能证明已保存的身份
- **THEN** 系统 MUST NOT 将其显示为原设备在线

### Requirement: 单设备会话与离线浏览
系统 SHALL 提供与设备对应的聊天界面，展示文字和文件记录；在线时允许发送，离线时允许查看历史但 MUST NOT 创建新的待发送离线消息。

#### Scenario: 离线查看
- **WHEN** 用户打开离线设备的会话
- **THEN** 系统 SHALL 展示已保存历史并禁用新消息和文件发送

### Requirement: 文字消息可靠性
系统 SHALL 提供文本发送和接收，保存消息及状态，并使用消息唯一 ID 和接收确认避免重试重复；在应用完全退出或设备离线时不提供代收。

#### Scenario: 已确认消息
- **WHEN** 对端接收并确认消息
- **THEN** 发送方 SHALL 显示该消息已发送，双方记录 SHALL 可供后续查看

#### Scenario: 发送过程断线
- **WHEN** 发送方未收到接收确认且连接中断
- **THEN** 系统 MUST NOT 将消息标记为已确认，并 SHALL 允许用户安全重试

#### Scenario: 重复投递
- **WHEN** 相同发送方和消息 ID 被再次投递
- **THEN** 接收方 SHALL 避免生成重复的消息记录

### Requirement: 会话通信保护
系统 SHALL 在验证对方身份的 TLS 连接上传输消息，并对消息使用加密会话专属密钥进行额外认证加密；不同加密会话 SHALL 使用新的密钥，验证失败或重放消息 MUST NOT 被接受。

#### Scenario: 重新连接
- **WHEN** 双方建立新的加密连接
- **THEN** 系统 SHALL 建立新的消息加密上下文并验证已配对身份

#### Scenario: 篡改或重放
- **WHEN** 收到认证失败或已处理的重放密文
- **THEN** 系统 SHALL 拒绝该报文且不产生新的消息
