# device-identity-pairing Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 本机设备身份
系统 SHALL 为每个应用身份生成稳定的公私钥对，以规范化公钥的完整 SHA-256 指纹作为设备 ID，并使用私钥证明身份；IP、MAC 地址和名称 MUST NOT 作为可信身份。

#### Scenario: 网络地址变化
- **WHEN** 已配对设备更换 IP 或 MAC 地址且仍持有原身份私钥
- **THEN** 对端验证该身份后 SHALL 将其识别为原设备并更新连接地址

#### Scenario: 身份发生变化
- **WHEN** 名称或 IP 与已配对设备相同但公钥不同
- **THEN** 系统 MUST NOT 自动信任或覆盖原身份，并 SHALL 提示重新核对配对

### Requirement: 本机设备和网卡信息
系统 SHALL 展示本机名称、可用网络接口和 IP，以及系统允许获取的 MAC 地址；不可获取时明确显示不可用。

#### Scenario: 部分信息不可用
- **WHEN** 系统无法获取某个网卡的 MAC 地址
- **THEN** 系统 SHALL 仍展示其他可用信息并将该地址标记为不可用

### Requirement: 自动和手动发现
系统 SHALL 在配对模式提供雷达扫描动画、设备候选列表和手动 IP 连接，并对多个可用接口执行受限制的发现；候选设备信息 MUST NOT 被视为可信身份。

#### Scenario: 自动发现候选
- **WHEN** 双方处于配对模式且网络允许发现
- **THEN** 系统 SHALL 展示发现的候选名称及地址并允许用户选择

#### Scenario: 手动连接不成功
- **WHEN** 用户输入的地址不可达或对方不接受配对
- **THEN** 系统 SHALL 展示连接或配对失败的提示，不将原因断言为对方未开启配对模式

### Requirement: 双方配对确认
系统 SHALL 仅允许配对模式中的双方发起或接受新配对；使用经审查的握手生成与本次连接及双方身份绑定的配对码，双方核对并各自确认后才建立信任。

#### Scenario: 双方确认
- **WHEN** 双方显示相同配对码并在有效期内确认，且完成协议的双方确认流程
- **THEN** 系统 SHALL 持久化对方已验证的身份并展示配对结果

#### Scenario: 未确认或超时
- **WHEN** 任一方取消、拒绝、未确认、配对码不一致或配对流程超时
- **THEN** 系统 MUST NOT 将该次尝试当作成功配对并 SHALL 不授予新的持久信任

#### Scenario: 配对过程中断
- **WHEN** 在确认或持久化过程中连接中断，无法确认双方完成
- **THEN** 系统 MUST NOT 声称双方均已成功，并 SHALL 要求安全恢复或重新配对，不得静默信任未知身份

### Requirement: 配对管理
系统 SHALL 支持修改本机对对方的备注、查看设备身份与连接信息，以及解除配对；解除配对默认保留历史且不删除实际接收文件。

#### Scenario: 解除配对
- **WHEN** 用户确认解除配对
- **THEN** 本机 SHALL 删除该设备的可信关系，在线时尽力通知对方，并要求以后重新配对
