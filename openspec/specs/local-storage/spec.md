# local-storage Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 持久化设备和会话记录
系统 SHALL 使用 SQLite 持久化已配对设备、会话、消息、文件记录及相应状态，并实施版本化数据库迁移。

#### Scenario: 应用重启
- **WHEN** 用户关闭并重新启动应用
- **THEN** 已保存的设备、备注、聊天记录及文件记录 SHALL 可恢复

#### Scenario: 数据库升级
- **WHEN** 新版本需要升级既有数据库
- **THEN** 系统 SHALL 执行受控迁移，保留已有记录，并在失败时明确报告

### Requirement: 身份密钥安全存储
设备身份私钥 SHALL 保存在平台受保护的用户范围存储中，MUST NOT 明文写入 SQLite 或日志；消息会话密钥 MUST NOT 持久化在 SQLite。

#### Scenario: 首次初始化
- **WHEN** 应用首次创建身份
- **THEN** 系统 SHALL 将私钥存入平台安全存储并持久化可用于识别的公钥信息

#### Scenario: 身份私钥丢失
- **WHEN** 应用无法恢复原私钥并创建新身份
- **THEN** 系统 SHALL 提示身份已变化并要求受影响的设备重新配对

### Requirement: 记录与实际文件分离
系统 SHALL 区分删除数据库历史记录、解除配对和删除已接收的实际文件，对清理操作提供明确确认。

#### Scenario: 清除聊天记录
- **WHEN** 用户确认只清除聊天和文件记录
- **THEN** 系统 SHALL 删除所选记录但 MUST NOT 删除已保存的实际文件

### Requirement: 聊天历史数据库加密存储

系统 SHALL 对保存聊天历史的 SQLite 数据库 `history.sqlite` 实施整库加密。聊天正文、文件名与路径、传输错误信息及 Relay 访问地址 MUST NOT 以明文形式出现在该数据库文件或数据库临时文件中。

设备身份、配对记录、设备名称与备注、会话元数据及设备端点 SHALL 保存在独立的明文 `devices.sqlite` 中，该文件不依赖历史数据库密钥。这样历史密钥丢失或用户重置历史时，配对状态与设备身份仍可保留。

#### Scenario: 直接读取加密历史库

- **WHEN** 在应用未提供数据库密钥的情况下直接读取 `history.sqlite`
- **THEN** 无法从文件中解析出明文聊天记录、文件名、设置或索引内容

#### Scenario: 正常读取历史

- **WHEN** 应用从平台安全存储取得数据库密钥并打开 `history.sqlite`
- **THEN** 已保存的消息、文件记录和设置 SHALL 正常恢复，行为与加密前一致

#### Scenario: 错误密钥

- **WHEN** 使用与数据库不匹配的密钥尝试打开 `history.sqlite`
- **THEN** 系统 SHALL 拒绝读取并报告无法解密，MUST NOT 返回部分或损坏的数据

#### Scenario: 旧版本应用打开加密库

- **WHEN** 旧版本应用尝试打开新版本写出的加密数据库
- **THEN** 打开 SHALL 失败，且旧版本 MUST NOT 修改或重写数据库文件

### Requirement: 配对数据与历史密钥分离

设备列表、配对状态、设备备注、会话元数据与设备端点 SHALL 保存在 `devices.sqlite`，其可用性 MUST NOT 依赖历史数据库密钥。重置本地历史记录 MUST NOT 删除 `devices.sqlite`、设备身份或已接收的文件。

#### Scenario: 历史密钥缺失

- **WHEN** 平台安全存储中没有历史数据库密钥，而 `history.sqlite` 已加密且非空
- **THEN** 系统 SHALL 报告历史记录无法解密；`devices.sqlite` 中的设备与配对记录 SHALL 保留，并在用户重置历史后继续可读

#### Scenario: 用户确认重置本地历史

- **WHEN** 用户显式确认重置本地历史记录
- **THEN** 系统 SHALL 仅删除无法解密的 `history.sqlite` 并创建新的加密历史库，`devices.sqlite`、设备身份与配对状态 MUST 保持不变

### Requirement: 数据库密钥的保护与丢失处理

数据库密钥 SHALL 由密码学安全随机源生成，仅保存在平台用户范围的安全存储中并绑定当前设备，MUST NOT 写入 SQLite、日志或网络请求。数据库密钥 MUST 与设备身份私钥分离，其丢失或重置不得影响设备身份、配对记录或已接收的文件。

#### Scenario: 首次生成与保存

- **WHEN** 应用首次创建加密历史库
- **THEN** 系统 SHALL 生成独立的 32 字节数据库密钥并存入平台安全存储，且不将密钥写入数据库或日志

#### Scenario: 存在加密库但密钥缺失

- **WHEN** 平台安全存储中没有数据库密钥，而历史库已加密且非空
- **THEN** 系统 SHALL 报告历史记录无法解密并提供显式重置入口，MUST NOT 自动生成新密钥或覆盖原历史库

### Requirement: 明文历史数据库迁移

系统 SHALL 在首次升级到加密版本时自动将既有明文单库拆分并迁移：设备、会话与端点保存到明文 `devices.sqlite`，消息、文件、传输与设置保存到加密 `history.sqlite`。迁移 SHALL 保留全部已保存记录和各自 schema 版本，使用临时文件加原子替换完成，失败或中断 MUST NOT 丢失或删除原明文数据库。

#### Scenario: 升级迁移保留数据与配对

- **WHEN** 启动时检测到旧版明文单库且尚无数据库密钥
- **THEN** 系统 SHALL 先保存新密钥，再拆分迁移数据库，并保留原有设备、配对状态、消息、文件记录、设置及 schema 版本

#### Scenario: 迁移中断可重试

- **WHEN** 迁移在原子替换完成前中断
- **THEN** 原明文数据库 SHALL 保持可读，下次启动 SHALL 重新执行迁移；已生成的 `devices.sqlite` 可被安全覆盖

#### Scenario: 迁移完成后的清理

- **WHEN** `devices.sqlite` 与加密 `history.sqlite` 均已完成原子替换
- **THEN** 系统 SHALL 删除原明文数据库及其临时文件与 journal 文件；迁移失败时 MUST NOT 删除原数据库
