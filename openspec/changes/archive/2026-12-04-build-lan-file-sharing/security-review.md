# 抛猫（DropCat）首版安全协议评审与签核文档

- **关联变更**：`openspec/changes/build-lan-file-sharing`（任务 2.1 / 2.2 / 2.3）
- **评审日期**：2026-12-02
- **当前状态**：**已签核（首版开发基线）**（2026-12-02 经项目负责人批准，允许进入双机 Mac 真实网络配对与传输开发；正式公开发布前仍保留独立第三方安全审计要求）

---

## 1. 威胁模型与信任边界

### 1.1 攻击者能力假设（局域网主动网络攻击者）
- 可监听、篡改、注入、重放、延迟、阻断同一局域网内的全部 TCP/UDP/mDNS 流量；
- 可伪造任意设备名称、IP 地址、MAC 地址、Bonjour 服务记录及自签名证书；
- 可在首次配对时充当主动中间人（MITM），分别与两端建立 TLS 连接并尝试转发或替换 SAS 公钥；
- 可对处于配对模式的设备发起高频配对骚扰或短码在线猜测。

### 1.2 安全目标
1. **长期身份防伪造**：设备信任只绑定 91 字节规范 P-256 SPKI DER 的完整 64 位 SHA-256 指纹（`DeviceId`），私钥永不导出、不入 SQLite、不写日志。
2. **首次配对防主动 MITM**：要求双方均处于单调计时的有效配对模式，经双向 TLS 1.3 证明私钥持有权后，再运行通道绑定 Matrix SAS 先承诺后揭示协商与双方人工核对；任何单侧确认、拒绝、超时、断线或未验证提交均不授信。
3. **已配对重连防冒充**：仅允许数据库状态为 `Available` 的精确 SPKI 完成双向 TLS 1.3 握手（含 `CertificateVerify`），禁用 TLS 1.2、0-RTT 与会话恢复。
4. **消息层会话隔离与防重放**：每条认证连接独立派生方向隔离 ChaCha20-Poly1305 密钥，强制规范 AAD、单调唯一 nonce、无污染 64 位滑动防重放窗口与单方向限额。

### 1.3 明确非目标与残余风险边界（签核须知）
- **不防物理克隆/已授权密钥导出**：若操作系统钥匙串被本机高权限恶意软件读取或整机克隆，无法仅凭 `DeviceId` 区分克隆实例。
- **消息层密钥依赖已认证 TLS 端点**：消息密钥从双向认证 TLS 1.3 exporter 派生，提供传输与消息层密钥分离及防重放，但不构成独立于 TLS 端点的端到端信任边界。
- **无本地静态加密**：首版 SQLite 聊天记录与已接收文件不宣称静态加密（设备私钥除外）。
- **文件传输不叠加应用层二次加密**：文件经双向认证 TLS 1.3 流式传输并校验长度与 SHA-256 摘要（用于完整性检测）。
- **macOS 未签名开发态为软件钥匙串**：未签名开发构建使用 `softwareKeychain`（不导出私钥，非硬件 Secure Enclave 隔离），界面已明示区分。

---

## 2. 协议栈与锁定依赖

| 层级 | 成熟库与锁定版本 | 许可证 | 关键约束 |
| --- | --- | --- | --- |
| 长期身份存储 | macOS `Security.framework`（Keychain P-256）<br>Windows CNG/DPAPI（待实现） | 系统框架 | 私钥不导出；`SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)`；私钥丢失/不匹配拒绝静默重建 |
| 双向 TLS 1.3 | `rustls = "=0.23.46"` (`ring`, `std`)<br>`rcgen = "=0.13.2"`<br>`x509-parser = "=0.16.0"` | MIT / Apache-2.0 / ISC | 仅 TLS 1.3；禁用 0-RTT 与会话恢复；拒绝任何中间证书链；强制双向 `ECDSA_NISTP256_SHA256` `CertificateVerify` |
| 首次配对 SAS | `vodozemac = "=0.9.0"` (Matrix 官方库) | Apache-2.0 | 先承诺后揭示（SHA-256 承诺绑定 `EXPORTER-dropcat-pairing-v1` 与双方 `DeviceId`）；3 组 4 位十进制短码（39-bit 熵）；角色域分离确认 MAC 与提交 MAC |
| 消息层 AEAD | `hkdf = "=0.12.4"`、`sha2 = "=0.10.9"`<br>`chacha20poly1305 = "=0.10.1"`<br>`zeroize = "=1.8.2"` | MIT / Apache-2.0 | 每连接由 `EXPORTER-dropcat-msg-salt-v1` + `EXPORTER-dropcat-msg-v1` 自动派生独立盐与方向密钥（`c2s`/`s2c`）；51B 规范 AAD；单向限额 `1<<24` 条 / `1 GiB` |

> `dropcat-core` 全量密码传递依赖均为宽松许可证（MIT / Apache-2.0 / ISC / BSD / Zlib / Unicode-3.0），零强制 GPL/LGPL。

---

## 3. 关键安全参数基线

| 参数项 | 基线取值 | 代码位置 |
| --- | --- | --- |
| 配对模式默认有效期 / 最大有效期 | 180 秒（3 分钟）/ 600 秒（10 分钟），单调时钟计时 | `crates/dropcat-core/src/pairing_mode.rs` |
| 单次配对确认超时 | 30 秒 | `crates/dropcat-core/src/pairing.rs` |
| 配对尝试限速与失败退避 | 300 秒滑动窗口最多 5 次尝试；验签失败后强制退避 3 秒 | `crates/dropcat-core/src/pairing.rs` |
| SAS 短码格式与熵值 | 3 组 4 位十进制（`XXXX - XXXX - XXXX`），39-bit 熵 | `crates/dropcat-core/src/sas_pairing.rs` |
| 两阶段提交持久化 | 双方确认后先落 `CommitUncertain`，仅收到并验证对端本轮 `commit-ack` 后推进 `Available` | `crates/dropcat-core/src/pairing.rs` + `dropcat-storage` V3 |
| 消息防重放与单向重协商上限 | 64 位无污染滑动窗口；每方向 `1<<24` 条或 `1 GiB`（收发双侧校验） | `crates/dropcat-core/src/crypto_session.rs` |
| 多网卡 IPv4 扫描预算 | 全局上限 512、单网卡上限 253、并发 ≤ 16、速率 ≤ 64/秒、轮询公平分配 | `crates/dropcat-core/src/network_info.rs` |

---

## 4. 内部对抗审查发现与已修复项（2026-12-02）

在签核前的逐行代码安全审查中发现以下 4 项加固点，**均已在代码中修复并通过单元测试**：

1. **TLS 证书链严格度加固**（`tls_identity.rs`）：`verify_server_cert` / `verify_client_cert` 新增 `intermediates.is_empty()` 强制检查，拒绝任意附加中间证书。
2. **禁止自配对与反射连接 + 常量时间承诺校验**（`sas_pairing.rs`、`crypto_session.rs`、`tls_identity.rs`）：
   - `ResponderSas::new`、`InitiatorSas::new` 拒绝 `initiator_id == responder_id`（返回 `SelfPairingForbidden`）；
   - `InitiatorSas::finish` 承诺校验改用常量时间比较 `constant_time_eq_32`，`verify_peer_mac` 显式校验 32 字节 MAC 长度；
   - `MessageCryptoSession` 与 `derive_message_session_from_tls*` 拒绝 `client_id == server_id`。
3. **自动 TLS Exporter 会话盐 + 接收侧限额对称保护**（`tls_identity.rs`、`crypto_session.rs`）：
   - 新增 `derive_message_session_from_tls_auto_salt`，从独立标签 `EXPORTER-dropcat-msg-salt-v1` 自动导出 16 字节会话盐，杜绝调用方误传固定盐；
   - `decrypt()` 补齐 `frame.seq >= max_messages` 与 `received_bytes > max_bytes` 接收侧上限保护。
4. **限速与失败退避对齐设计规格**（`pairing.rs`）：将 `RateLimitConfig::default()` 与设计规格统一为 300 秒内最多 5 次尝试 + 验签失败后 3 秒强制退避，并验证退避期拦截测试通过。

---

## 5. 验证证据汇总

- **Rust 核心**：33/33 单元测试通过，clippy `-D warnings` 零警告（覆盖完整配对→固定 mTLS→AEAD 闭环、主动 MITM 拆 TLS 转发 SAS 失配、承诺篡改、自配对禁止、反射攻击、伪造高序号窗口污染、跨连接自动盐隔离、失败退避限速、`CommitUncertain` 跨重启恢复）。
- **Rust 存储**：11/11 单元测试通过（V3 `pairing_state` 约束、禁止直接写 `Available`、公钥冲突拦截、旧版拒绝打开新版）。
- **macOS Apple Silicon 真机 XCTest**：19/19 通过，含：
  - 两把真实 Keychain P-256 私钥（不导出）经 `SecKeyCreateSignature` 驱动 `rustls` 完成双向 TLS 1.3 固定 SPKI + exporter AEAD + 冒用拦截；
  - Apple `CryptoKit` 与 Rust `MessageCryptoSession` 字节级测试向量交叉验证完全一致（`3dfc6d04cd6f308c5096698440b3db5b4828b200ebfa25c5b7a3633be0`）。
- **尚未验证环境**（不宣称通过）：两台 Apple Silicon Mac 局域网实机互通、已签名应用 Secure Enclave 与 macOS 15+ 局域网权限、macOS 13 实机、Intel Mac 实机、Windows 10/11 原生构建与互通。

---

## 6. 签核记录

- **内部协议基线签核（允许进入双机 Mac 真实网络配对与传输开发）**：**已批准（2026-12-02，项目负责人确认）**
- **同期确认的首版文件传输策略（2026-12-02）**：
  - 多文件接收：展示完整文件列表与总大小，由用户统一确认接收或拒绝（确认前不传任何文件内容）；
  - 同名文件落盘：绝不覆盖已有文件，同卷原子落盘时自动追加序号重命名（如 `report (1).pdf`），并在界面明确展示实际保存文件名。
- **外部独立安全审计（正式公开发布前要求，对应任务 7.6 汇总）**：待安排（当前不宣称已完成外部第三方审计）
