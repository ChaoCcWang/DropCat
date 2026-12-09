# Design

## Context

- `crates/dropcat-storage` 用 `rusqlite 0.40`（`bundled`）管理单个 `history.sqlite`，当前 `SCHEMA_VERSION = 6`。设备/配对/会话/端点与消息/文件/设置同库。
- 所有生产读写都经过 Rust：macOS Swift 只通过 FFI 访问 `dropcat_core_create`，不直接读 SQLite；Windows 在 `state.rs` 中调用 `CoreService::open`。
- 设备身份私钥已经分别存放在 macOS Keychain 和 Windows DPAPI 保护的文件中，本次数据库密钥复用同样的平台边界。
- 已用临时 spike 验证：`rusqlite` + `bundled-sqlcipher-vendored-openssl` 在 aarch64 本机构建（约 29s）和 x86_64-apple-darwin 交叉构建（约 25s）均通过；明文库经 `ATTACH` + `sqlcipher_export` 可迁移为密文库，错误密钥被拒绝；`sqlcipher_export` **不保留** `user_version`，必须显式恢复；Windows runner 有 Perl，缺少 NASM 时 `openssl-src` 自动使用 `no-asm`。

## Goals / Non-Goals

**Goals:**

- 聊天历史 `history.sqlite` 整库加密，消息、文件记录、传输与设置读写路径和上层 API 行为保持不变。
- 配对与设备数据保存在明文 `devices.sqlite`，不依赖历史加密密钥；历史密钥丢失或重置时配对状态保留。
- 数据库密钥设备绑定、独立于身份私钥，并有明确的丢失/重置路径。
- 现有明文单库在升级时自动、可重试、原子地拆分迁移。
- 加密实现集中在 `dropcat-storage`，平台层只负责提供密钥。

**Non-Goals:**

- 不加密 `devices.sqlite` 中的设备名称、备注、配对状态与会话元数据。
- 不加密已接收的实际文件、日志、网络传输。
- 不做数据库密钥轮换、跨设备聊天历史恢复或云端备份。
- 不改变 wire protocol、配对协议或各存储的 schema 版本语义。

## Decisions

### 1. 拆分存储：明文配对库 + 加密聊天库

- `devices.sqlite`（明文 SQLite）：`devices`、`conversations`、`device_endpoints`。
- `history.sqlite`（SQLCipher）：`messages`、`files`、`transfers`、`settings`。

敏感目标是聊天正文、文件名/路径、传输错误与 `relay_url`；配对记录需要跨密钥丢失/重置保留，因此不放入加密历史库。代价是设备名称与备注以明文落盘，已在提案 Non-goals 中明确接受。

`Storage` 作为双连接门面同时持有 `devices: Connection` 与 `history: Connection`，上层 `CoreService` API 尽量保持不变。跨库操作（删除设备会话）无法共享事务，采用“先删历史、再删设备”的幂等顺序，失败可重试。

### 2. 密钥由应用层获取，`dropcat-core` 保持平台无关

新增 `dropcat_storage::DatabaseKey`（32 字节，`Zeroize`/`ZeroizeOnDrop`）。`Storage::open(history_path, &key)`、`Storage::open_in_memory(&key)`、`CoreService::open(history_path, &key)` 都显式接收密钥；`devices.sqlite` 路径由 `history.sqlite` 同目录派生，不需要密钥。

macOS 新增 `DatabaseKeyStore` 协议与 Keychain 实现，在 `SerialCoreHandle.ensureOpenLocked` 创建句柄前取得密钥，通过新的 FFI 参数传入；测试注入固定密钥。Windows 新增 `database_key.rs`，复用现有 `KeyProtectionBackend` 保护 `history.key.dpapi`。

不在 Rust 核心里直接调用 Security.framework/DPAPI：macOS 的密钥访问边界已在 Swift 侧（身份私钥同处），Windows 已有可测试的 `KeyProtectionBackend` 抽象，应用层持有密钥来源更容易写测试。

### 3. 密钥格式与加密参数固定

- 使用原始 32 字节密钥，以 `PRAGMA key = "x'<hex>'"` 传入，避免口令转义和口令 KDF 的歧义。
- 打开时固定 `PRAGMA cipher_compatibility = 4`，防止 SQLCipher 升级改变默认 KDF/页参数导致旧库打不开；兼容参数必须在 `PRAGMA key` / `ATTACH ... KEY` 之前设置。启用 `PRAGMA cipher_memory_security = ON`。
- 数据库密钥与身份私钥完全独立；重置历史密钥不影响设备身份或 `devices.sqlite`。

### 4. 明文单库拆分迁移

1. 应用检测到 `history.sqlite` 为明文且平台存储无密钥时，先生成并保存密钥（先持久化密钥，再动数据）。
2. 以无密钥方式打开旧明文单库，读取 `PRAGMA user_version`。
3. 在旧库连接上 `ATTACH` 明文临时 `devices.sqlite.tmp`，按新 schema 建 `devices`/`conversations`/`device_endpoints` 并用 `INSERT ... SELECT` 复制数据，写入各自 `user_version`。
4. `ATTACH` 加密临时 `history.sqlite.encrypting-<pid>`，按历史 schema 建 `messages`/`files`/`transfers`/`settings` 并复制数据；历史表不保留指向 `conversations` 的跨库外键；恢复 `user_version`。
5. 关闭并 fsync 两个临时文件，先原子替换 `devices.sqlite`，再原子替换 `history.sqlite`，并 fsync 目录；成功后删除明文库的 `-journal`/`-wal`/`-shm` 与临时文件。
6. 打开两个存储进入正常初始化。

迁移失败或中断时保留原明文库；下次启动看到「history 为明文文件头」会重试并覆盖陈旧临时文件。若在两次 rename 之间中断，`devices.sqlite` 可能已是新文件，下次迁移会重新生成并覆盖它，结果保持一致。

替代方案是用 `sqlcipher_export` 复制整库后删除设备表；但历史表仍带有指向 `conversations` 的外键，删除会破坏 schema，因此采用显式历史 schema + `INSERT ... SELECT`。

### 5. 用文件头区分明文、密文与缺失

`HistoryStore` 新增状态检测：读取 `history.sqlite` 前 16 字节，匹配 `SQLite format 3\0` 为明文，否则视为加密；文件不存在或长度为 0 为缺失。`devices.sqlite` 的存在与版本独立检测，不参与历史密钥决策。

应用侧的启动决策（仅针对历史库）：

```
(history 状态, 平台密钥)
(Missing,   无)   -> 生成密钥 -> 保存 -> 打开/建库（devices.sqlite 独立打开或创建）
(Missing,   有)   -> 打开/建库
(Plaintext, 无)   -> 生成密钥 -> 保存 -> 拆分迁移 -> 打开
(Plaintext, 有)   -> 拆分迁移 -> 打开（上次中断后的重试）
(Encrypted, 无)   -> DatabaseKeyUnavailable：报错并提供显式重置；devices.sqlite 仍可读
(Encrypted, 有)   -> 打开；密钥不匹配由存储层报解密失败
```

迁移与打开辅助函数放在 `dropcat-storage`；平台层只负责取密钥、展示错误和执行重置。

### 6. FFI 与错误可见性

- `dropcat_core_create` 增加 `key`/`key_len` 参数，长度不是 32 时返回失败；Swift 在调用前从 `DatabaseKeyStore` 取密钥。
- 为了区分「密钥缺失/不匹配」「库版本过新」「I/O 失败」，新增带 `out_status` 的 `dropcat_core_create_ex`；现有 Swift 的 `.failed` 泛化状态改为可展示具体原因。
- 新增 `dropcat_database_status` / `dropcat_database_migrate`，供平台层执行拆分迁移决策。
- 移除 `dropcat_history_devices` 这个只被测试使用的无密钥打开入口及头文件声明，杜绝绕过加密的路径；相关测试改用带密钥的 `Storage` API。
- 重置入口只删除 `history.sqlite`、其 sidecar 与平台存储中的数据库密钥；`devices.sqlite`、设备身份与磁盘文件保持不变。

### 7. 测试策略

- 存储层：固定测试密钥；断言加密历史文件中搜索不到已知消息、文件名与 relay URL 标记；错误密钥拒绝；拆分迁移后设备/配对/消息/文件/设置与各自版本完整；迁移中断（保留明文库 + 已有密钥）可重试；`Missing`/`Plaintext`/`Encrypted` 检测；`devices.sqlite` 不含密钥依赖。
- macOS：`DatabaseKeyStore` 用内存替身，Keychain 实现单独做一次真实读写校验；`SerialCoreHandle` 测试注入固定密钥；重置后 `devices.sqlite` 与身份保持不变。
- Windows：复用 `KeyProtectionBackend` 的 mock，覆盖密钥文件缺失、损坏、正常读取；初始化测试验证拆分迁移与重置保留配对。
- 集成测试：两端各自使用临时目录中的加密历史库 + 明文配对库完成消息、文件、设置读写；确认错误密钥不会返回部分历史。

## Risks / Trade-offs

- **明文配对库**：设备名称与备注不再加密；这是为了让配对状态跨历史密钥丢失保留而接受的取舍。→ 在规格与用户文档中说明。
- **明文残留在物理磁盘**：迁移只能删除明文历史文件，无法保证 SSD 物理擦除。→ 加密保证迁移后的历史数据与新增数据不可读。
- **密钥丢失等于聊天历史永久丢失**：设备绑定是已确认的产品选择。→ 提供显式重置；不自动生成新密钥覆盖；重置不影响身份、配对记录与文件。
- **错误密钥与损坏不可区分**：SQLCipher 对两者都返回「无法解密」。→ 统一提示「密钥不匹配或数据损坏」，并引导用户重置或恢复密钥。
- **跨库操作非原子**：删除设备会话需要同时清理两个库。→ 先删历史再删设备，失败可重试；删除设备本身仍需设备库事务。
- **`user_version` 与 `sqlcipher_export`**：导出不保留版本。→ 本方案使用显式 schema 复制并分别写入版本；测试覆盖。
- **迁移期间多进程/多句柄**：迁移必须在任何连接打开前完成。→ 迁移只发生在应用初始化、创建核心句柄之前；用 `BEGIN IMMEDIATE`/文件锁避免并发迁移。
- **构建与产物变大**：vendored OpenSSL 增加编译时间和静态库体积。→ CI 已有 macOS 双架构与 Windows 构建；先跑一次 release 构建确认产物和耗时可接受。
- **旧版本无法打开新库**：数据格式是 breaking change。→ 版本一起发布；降级不自动回滚，需重置历史。发布说明中明确。
- **备份/换机不可恢复**：与设备绑定选择一致。→ 文档说明；换机后重新配对，聊天历史不迁移。

## Migration Plan

1. 先在 `dropcat-storage` 落地明文配对库、加密历史库、密钥类型、状态检测与拆分迁移函数，并用单元测试覆盖。
2. 接入 `dropcat-core` 与 FFI，更新 macOS/Windows 调用方与测试替身。
3. macOS 先落地 Keychain 读取与迁移，Windows 落地 DPAPI 密钥文件；两端都覆盖「已有明文单库」升级路径与「重置历史保留配对」。
4. 更新 CI 依赖与构建验证。发布前用真实旧版数据库副本做一次迁移演练。
5. 回滚策略：加密历史库无法被旧版本读取；回滚需要重置聊天历史，不提供自动解密回退。发布说明必须写明。

## Local Build Verification

- macOS universal Release（arm64 + x86_64，vendored SQLCipher/OpenSSL）：本机耗时约 114s；`libdropcat_core.a` 约 45 MiB（arm64）/ 46 MiB（x86_64），`DropCat` 可执行文件约 43 MiB（universal）。构建前需安装 `x86_64-apple-darwin` Rust 标准库。
- macOS Debug 全量测试：63 个 Swift 测试通过；`dropcat-storage` 23 个测试（另有 1 个需真实旧库的演练测试默认忽略）、`dropcat-core` 80 个测试、Windows Tauri 后端 9 个测试通过。
- 真实旧库演练：用变更前 HEAD 代码生成 `user_version=6` 明文单库（设备/配对/会话/消息/文件/传输/设置/端点），存储层拆分迁移约 48ms；macOS `CoreBridge` 路径与 Windows `AppState` 路径均成功加载全部记录，历史库变为加密、`devices.sqlite` 保持明文。演练测试在缺少 fixture 时自动跳过。
- Windows 本地交叉编译：使用 `prebuilt-sqlcipher-openssl`（静态 SQLCipher + 用 zig 构建的 x64 静态 OpenSSL，`OPENSSL_DIR` 提供）绕过 nmake；`DropCat.exe` 约 19 MiB（PE32+ x64），release 构建约 37s，OpenSSL 静态链接、无需 libcrypto DLL。macOS Release universal 构建与上述 Windows 产物均在可接受范围。原生 NSIS 安装包与 Windows 实机启动耗时仍由 Windows CI / 发布前验证。
- 发布/CI 仍使用默认的 `vendored-sqlcipher`（`bundled-sqlcipher-vendored-openssl`）；`prebuilt-sqlcipher-openssl` 只是本地交叉编译的可选 feature，不改变发布配置。

