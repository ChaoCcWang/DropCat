# file-transfer Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 文件发送入口
系统 SHALL 支持在线会话通过文件选择或拖拽发送单个或多个文件，展示每个文件的传输状态；首版 MUST NOT 发送文件夹。

#### Scenario: 用户选择文件
- **WHEN** 用户在在线会话选择或拖入一个或多个普通文件
- **THEN** 系统 SHALL 发起包含文件名和大小的接收请求并显示发送状态

#### Scenario: 用户选择文件夹
- **WHEN** 用户选择或拖入文件夹
- **THEN** 系统 SHALL 明确提示不支持文件夹且不传输该文件夹

### Requirement: 每次接收须确认
系统 SHALL 对每次文件接收请求展示发送方、文件名和大小，要求接收方明确确认；未经确认 MUST NOT 传输文件内容。

#### Scenario: 拒绝接收
- **WHEN** 接收方拒绝或请求超时
- **THEN** 系统 MUST NOT 接收文件内容，并 SHALL 将结果反馈给发送方

#### Scenario: 多文件请求
- **WHEN** 一个请求包含多个文件
- **THEN** 系统 SHALL 在确认前展示文件列表和总大小，且每个文件保持独立传输状态

### Requirement: 文件保存及传输安全
系统 SHALL 将文件内容通过双方身份验证的 TLS 传输，默认保存到系统下载目录；用户 SHALL 能更改默认目录并在接收时选择其他目录，MUST NOT 静默覆盖已有文件。

#### Scenario: 确认并接收
- **WHEN** 用户确认并选择可写目录且传输完整
- **THEN** 系统 SHALL 完整保存文件并显示完成状态，文件不要求额外应用层加密

#### Scenario: 文件名或路径不安全
- **WHEN** 对方提供包含路径穿越、绝对路径或平台禁止字符的名称
- **THEN** 系统 SHALL 安全处理或拒绝该名称，MUST NOT 在选定目录外创建文件

#### Scenario: 目标文件已存在
- **WHEN** 目标目录已存在同名文件
- **THEN** 系统 MUST NOT 静默覆盖原文件，并 SHALL 以明确的非覆盖方式处理冲突

#### Scenario: 目录不可用
- **WHEN** 目录无权限、不存在或空间不足
- **THEN** 系统 SHALL 提示用户并将传输标为未完成，不得报告成功

### Requirement: 传输状态与完整性
系统 SHALL 流式处理文件，展示进度并在完成前检查长度和完整性；失败或中断 SHALL 显示失败并清理临时文件，不提供断点续传。

#### Scenario: 传输中断
- **WHEN** 文件传输中断或完整性检查失败
- **THEN** 系统 SHALL 标记失败，清理本次未完成临时文件并允许重新发送
