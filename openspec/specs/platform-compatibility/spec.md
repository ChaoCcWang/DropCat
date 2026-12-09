# platform-compatibility Specification

## Purpose
TBD - created by archiving change build-lan-file-sharing. Update Purpose after archive.

## Requirements

### Requirement: 平台兼容目标
系统 SHALL 以 macOS 13、Windows 10 为暂定最低版本，macOS SHALL 同时构建 Apple Silicon 和 Intel 目标；最终支持范围 SHALL 以实际兼容性验证结果确认。

#### Scenario: 最低版本构建
- **WHEN** 构建面向 macOS 13 的应用
- **THEN** 两种 macOS 架构 SHALL 均能构建，且依赖与使用的 API SHALL 满足部署目标

#### Scenario: 缺少真实环境
- **WHEN** 指定版本或架构没有可用测试环境
- **THEN** 兼容性报告 SHALL 标注未测试，不得将编译通过描述为运行验证通过

### Requirement: 系统权限及运行环境
系统 SHALL 处理 macOS 局域网权限、文件授权和通知权限，以及 Windows 防火墙、通知和 WebView2 运行环境问题。

#### Scenario: 局域网访问被拒绝
- **WHEN** macOS 系统拒绝局域网访问
- **THEN** 应用 SHALL 提示可能的权限原因，并提供用户可操作的恢复指引

#### Scenario: Windows 缺少 WebView2
- **WHEN** Windows 安装或运行环境缺少所需 WebView2
- **THEN** 安装流程 SHALL 提供可用的运行时安装方式或明确失败指引

### Requirement: 兼容性评估报告
系统交付前 SHALL 对可用的平台环境执行兼容性检查并给出报告，覆盖构建、架构、配对、消息、文件、系统集成与权限，明确结果和未覆盖项。

#### Scenario: 跨平台验证
- **WHEN** 可用 macOS 和 Windows 测试环境完成双端互通测试
- **THEN** 报告 SHALL 列出系统版本、架构、测试项目、通过或失败结果及已知限制
