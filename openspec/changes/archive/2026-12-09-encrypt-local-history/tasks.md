# Tasks

## 1. 构建与依赖

- [x] 1.1 将 `crates/dropcat-storage/Cargo.toml` 的 `rusqlite` 切换为 `bundled-sqlcipher-vendored-openssl`，更新锁文件；验证 `cargo test -p dropcat-storage` 可完成编译并运行现有测试
- [x] 1.2 验证 macOS `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 交叉构建均通过，记录构建耗时与静态库体积变化
- [x] 1.3 验证 Windows MSVC 构建在 CI runner 上通过（无 NASM 时走 `no-asm` 回退），必要时调整 `.github/workflows/windows-release.yml`
- [x] 1.4 更新 macOS release workflow 的 Rust 构建说明，确认 vendored OpenSSL 在双架构下不依赖系统 OpenSSL

## 2. 存储层加密

- [x] 2.1 在 `dropcat-storage` 新增 `DatabaseKey`（32 字节、`Zeroize`/`ZeroizeOnDrop`、`generate`/`from_bytes`），并验证长度校验与零化测试通过
- [x] 2.2 将 `Storage` 拆分为明文 `devices.sqlite`（设备/会话/端点）与加密 `history.sqlite`（消息/文件/传输/设置）双连接门面；历史连接打开后立即设置 `cipher_compatibility` 与 `PRAGMA key`；验证现有 storage 测试在固定测试密钥下全部通过
- [x] 2.3 新增历史数据库状态检测（缺失、明文、加密）并验证文件头判断的单元测试覆盖三种状态
- [x] 2.4 新增错误类型与映射：无效密钥长度、解密失败、非预期文件格式；验证错误密钥打开时返回解密失败且不返回任何记录
- [x] 2.5 实现明文单库拆分迁移：设备/会话/端点复制到明文 `devices.sqlite`，消息/文件/传输/设置复制到加密 `history.sqlite`，分别恢复 `user_version`、fsync、原子替换、清理临时与 journal 文件；验证迁移保留设备配对状态与全部历史记录
- [x] 2.6 验证加密历史文件内搜索不到已知消息、文件名与 Relay 地址标记；验证设备/配对记录位于独立明文库且迁移成功后原明文单库被替换
- [x] 2.7 覆盖拆分迁移异常路径：替换前中断保留明文单库并可重试、复制失败不删除源库、陈旧临时文件可覆盖、两次 rename 之间中断可幂等重跑
- [x] 2.8 更新 `dropcat-storage` 顶部注释与文档，说明历史密钥必须由平台安全存储提供、不得写入 SQLite 或日志，并说明 `devices.sqlite` 为明文配对存储

## 3. Core 与 FFI

- [x] 3.1 将 `CoreService::open` / `open_in_memory` 改为接收 `DatabaseKey`，更新 core 内全部调用点和测试；验证 `cargo test -p dropcat-core` 通过
- [x] 3.2 修改 `dropcat_core_create` 增加密钥指针与长度参数，拒绝非 32 字节密钥；验证 FFI 测试覆盖正确密钥与错误长度
- [x] 3.3 增加可区分「密钥缺失/不匹配」「版本不支持」「I/O 失败」的创建状态输出，并更新 `apps/macos/DropCat/DropCatCore.h`；验证 Swift 能读取状态码
- [x] 3.4 移除只被测试使用的 `dropcat_history_devices` 无密钥打开入口及头文件声明，改用带密钥的存储 API；验证相关测试迁移后通过

## 4. macOS 应用

- [x] 4.1 新增 `DatabaseKeyStore` 协议与 Keychain 实现（generic password、`ThisDeviceOnly`、固定 service/account），提供内存替身；验证 Keychain 读写往返测试与替身测试通过
- [x] 4.2 在 `SerialCoreHandle` 注入密钥来源，创建句柄时传入密钥并映射创建状态；验证现有 CoreBridge 测试使用固定密钥通过
- [x] 4.3 实现启动决策树：仅按历史库缺失/明文/加密处理，迁移前先保存密钥；验证用临时明文单库副本启动后拆分为加密历史库 + 明文配对库且记录完整
- [x] 4.4 密钥缺失或解密失败时向 UI 暴露明确状态，并提供显式「重置本地历史」确认操作；验证状态与重置流程的手动/单元测试
- [x] 4.5 覆盖错误密钥场景：验证 UI 不显示部分历史；重置只删除加密历史库与密钥，设备身份与 `devices.sqlite` 配对记录保持不变

## 5. Windows 应用

- [x] 5.1 新增 `database_key.rs`，使用现有 `KeyProtectionBackend` 将 32 字节密钥 DPAPI 保护后原子写入 `history.key.dpapi`；验证 mock backend 下的读写、缺失与损坏测试
- [x] 5.2 在 `AppState::initialize_with` 中接入双存储与启动决策树（历史库缺失/明文/加密），迁移前先保存密钥；验证使用临时目录的初始化与拆分迁移测试
- [x] 5.3 将密钥缺失/解密失败映射为前端可见错误，并提供显式重置入口；验证错误路径不会自动建新密钥覆盖加密库，且重置只影响加密历史库
- [x] 5.4 移除/替换 `state.rs` 中无密钥打开历史数据库的调用，确保所有历史初始化路径都经过密钥；验证全量 Windows 测试通过

## 6. 集成与发布验证

- [x] 6.1 新增集成测试：两端各自使用加密历史库 + 明文配对库完成消息、文件记录、设置读写，验证行为与明文版本一致
- [x] 6.2 用真实旧版 `user_version=6` 明文单库副本在 macOS 与 Windows 上各执行一次拆分迁移演练，验证设备、配对状态、消息、文件、设置和各自版本号全部保留
- [x] 6.3 更新 README/发布说明：说明聊天历史整库加密、配对数据单独明文存储、设备绑定、备份/换机后聊天历史不可恢复、实际文件内容未加密、降级不兼容
- [x] 6.4 执行 macOS 与 Windows release 构建，记录产物体积和启动/迁移耗时，确认在可接受范围
- [x] 6.5 运行 `openspec validate encrypt-local-history --strict` 并确认规格与任务一致

## Workflow follow-up

- 在项目评审要求满足后归档该变更。
- 归档后检查 `openspec/specs/local-storage/spec.md` 中的新要求与场景。
