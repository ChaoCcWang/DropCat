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
