# desktop-experience Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 紧凑单栏桌面界面
macOS 和 Windows 应用 SHALL 提供一致的移动端 IM 式单栏设备列表、配对、聊天、设备详情和设置流程，默认窗口为 440×956 逻辑像素，并按屏幕可用区域适配。

#### Scenario: 小屏幕启动
- **WHEN** 显示器可用高度小于默认窗口高度
- **THEN** 系统 SHALL 缩小或适配窗口以保持主要操作可达

#### Scenario: 从设备进入会话
- **WHEN** 用户选择历史设备
- **THEN** 系统 SHALL 打开对应会话，提供返回设备列表的入口

### Requirement: 设置页面
系统 SHALL 提供设备名称、设备信息、文件保存位置、网络信息、通知、登录启动、后台驻留及数据和安全相关设置或详情入口；文件接收固定每次确认。

#### Scenario: 更新默认保存位置
- **WHEN** 用户选择新的有效文件保存目录
- **THEN** 系统 SHALL 保存该设置并在后续接收时默认使用它

#### Scenario: 保存位置不可访问
- **WHEN** 已设置目录的授权失效或目录不存在
- **THEN** 系统 SHALL 提示用户重新选择，而不是静默报告接收成功

### Requirement: 后台驻留和登录启动
系统 SHALL 支持设置登录时启动及窗口关闭后的后台驻留，并在 macOS 菜单栏或 Windows 托盘提供打开窗口和明确退出入口。

#### Scenario: 关闭窗口后后台运行
- **WHEN** 后台驻留已启用且用户关闭主窗口
- **THEN** 应用 SHALL 继续运行并允许从菜单栏或托盘重新打开窗口

#### Scenario: 显式退出
- **WHEN** 用户选择退出应用
- **THEN** 应用 SHALL 终止后台接收，并在下次启动时可恢复已保存记录

### Requirement: 系统与应用内通知
系统 SHALL 在收到配对请求、文件请求和新消息时提供系统通知，并处理系统权限未授予的情况。

#### Scenario: 通知未授权
- **WHEN** 用户未授予系统通知权限而应用收到事件
- **THEN** 应用 SHALL 保留应用内可见提示并提示通知权限状态
