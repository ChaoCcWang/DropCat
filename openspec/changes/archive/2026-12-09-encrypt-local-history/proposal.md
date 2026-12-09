# Proposal

## Why

当前 `history.sqlite` 完全明文，任何能读取应用数据目录、备份文件或磁盘镜像的人都可以直接看到聊天正文、设备备注、文件名与路径，以及 `settings.relay_url` 这类访问凭证。聊天记录属于用户隐私数据，需要在静态存储层提供默认加密。

## What Changes

- 使用 SQLCipher 对保存聊天历史的 `history.sqlite` 做整库加密；聊天正文、文件名/路径、传输错误信息与 `settings.relay_url` 不再以明文落盘。
- 将配对与设备数据拆到独立的明文 `devices.sqlite`：设备身份、配对状态、设备备注、会话元数据与设备端点不依赖历史数据库密钥，历史密钥丢失或重置后仍可保留。
- 引入独立的 32 字节数据库密钥，与设备身份私钥分离：
  - macOS 存入 Keychain generic password，并使用 `ThisDeviceOnly` 绑定本机。
  - Windows 使用现有 DPAPI 用户范围保护，持久化为应用数据目录下的密钥文件。
- 首次升级时自动迁移现有明文单库：生成密钥并写入平台安全存储；设备/会话/端点写入 `devices.sqlite`；消息/文件/传输/设置导出到加密临时库；原子替换后再清理明文库。
- 密钥存在但无法解密时，明确报告「历史记录无法解密」并提供显式重置入口；重置只删除加密历史库与密钥，不触碰设备身份、配对记录或已接收文件；密钥丢失时不自动生成新密钥覆盖加密库。
- **BREAKING** 数据库格式变更：旧版本应用无法打开新版本写出的加密历史库，降级后聊天历史不可读。
- **Non-goals**：磁盘上已接收的文件内容、日志、网络传输（已有 TLS）不在本次加密范围内；`devices.sqlite` 中的设备名称与备注按本次设计保持明文；不支持把聊天历史随备份恢复到新设备。

## Capabilities

### New Capabilities

无。

### Modified Capabilities

- `local-storage`: 新增聊天历史数据库静态加密、配对数据分离、数据库密钥生命周期与明文库拆分迁移要求。

## Impact

- `crates/dropcat-storage`：`rusqlite` 改用 `bundled-sqlcipher-vendored-openssl`；新增 `DatabaseKey`、明文 `devices.sqlite` 与加密 `history.sqlite` 双连接、明文库拆分检测与迁移函数；设备/会话/端点表移到明文库，消息/文件/传输/设置表留在加密库；schema 版本分别维护。
- `crates/dropcat-core`：`CoreService::open` 接收密钥并打开两个存储连接；`dropcat_core_create` FFI 增加密钥参数；`dropcat_history_devices` 必须同步移除。
- `apps/macos`：新增 Keychain 数据库密钥存取与测试替身；`CoreBridge` 在打开历史库前提供密钥；重置历史只删除加密库与密钥。
- `apps/windows`：新增数据库密钥存储模块，复用 `KeyProtectionBackend`/DPAPI；`state.rs` 初始化流程接入双存储与重置入口。
- `.github/workflows/*`：验证 vendored OpenSSL 在 macOS universal 与 Windows MSVC 上构建；Windows 无 NASM 时依赖 `openssl-src` 的 `no-asm` 回退。
- 测试：新增密文不含聊天/设置明文、错误密钥拒绝、明文拆分迁移数据与配对状态完整、版本保留、密钥丢失错误路径与重置保留配对等覆盖。
