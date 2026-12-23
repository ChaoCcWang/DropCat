# DropCat 群聊可行性分析与架构设计方案

> 本文档整理自 DropCat 群聊架构前期探讨结论，作为后续设计评审与分期立项的基线方案留存。

## 1. 背景与总体结论

### 1.1 DropCat 现有架构基线
DropCat 当前核心能力围绕 **1:1 设备直连**构建：
- **纯设备身份**：无账号、无中心化服务器，长期 P-256 私钥驻留平台安全存储（macOS Keychain / Windows DPAPI），以 SPKI 的 SHA-256 指纹作为 `DeviceId`。
- **强信任建立**：首次连接必须经双向 TLS 1.3 + SAS 短码人工核验，随后固定校验对端 SPKI。
- **无状态盲中继**：`dropcat-relay`（`crates/dropcat-relay/src/state.rs`）为纯内存态信令/转发服务，无数据库、不落盘，仅感知 16 位 `did_prefix` 与随机会话 ID。
- **即时在线投递**：每条 1:1 mTLS 会话通过 RFC 8446 Exporter 派生独立的 `MessageCryptoSession`（`crates/dropcat-core/src/crypto_session.rs`）；对端离线时发送直接拒绝返回 `-2`，无离线存储转发队列。
- **双库存储边界**：`devices.sqlite` 存明文配对与设备元数据，`history.sqlite` 为 SQLCipher 整库加密的聊天历史；重置历史只删 `history.sqlite` 与密钥，保留 `devices.sqlite`（`AGENTS.md`）。

### 1.2 总体结论
- **可行性**：可行，但群聊应明确定位为 **“去中心化熟人/局域网小群（约 3–12 台设备）”**，而非传统 IM 的百人大群。
- **选定总体形态**：**稀疏多 Hub 转发网（1-Hop Hub Mesh + Leaf 单挂靠）+ 位图聚合确认（Aggregated ACK）+ `SyncVector` 向量差集补收 + 公告拉取式大文件（Announce + Pull）**。

---

## 2. 架构路线对比

| 维度 | 方案 A：全互联 P2P 扇出 | 方案 B：单 Hub 星型转发 | 方案 C：有状态服务端托管（扩展 Relay） | 选定方案：稀疏多 Hub 转发网（$1 \le K \le 3$） |
| :--- | :--- | :--- | :--- | :--- |
| 与 DropCat 定位契合度 | 高 | 中 | 低（破坏 Relay 零存储/零业务边界） | **高**（去中心化、无中心存储） |
| 群规模与连接数 | 小，$O(N^2)$ 连接 | 中，$O(N)$ 连接 | 大，$O(N)$ 连接 | 中小，**严格收敛至 $O(N)$** |
| 单点故障风险 | 无 | 高（Hub 离线全群停摆） | 依赖服务端可用性 | **低**（多 Hub 容灾 + 分区 Acting Hub 兜底） |
| 离线消息体验 | 差（需 Gossip） | 中（依赖单 Hub 在线） | 好（服务端持久化信箱） | **良**（在线 Hub 窗口缓存 + 双向反熵补齐） |
| 成员管理一致性 | 难（易脑裂） | 简单 | 简单 | **简单**（控制面单群主 `epoch` 定序，数据面多 Hub 盲转发） |
| 发送方流量放大 | $O(N)$ | $O(1)$ | $O(1)$ | 发送方 $O(1)$，全网总转发 $(N-1)+(K-1)$ |

---

## 3. 核心卡点（与现有架构的硬冲突）

### 3.1 非全配对信任图谱（A↔B, B↔C, 但 A↮C）
- **冲突**：现有 mTLS 要求两台设备事先完成 SAS 人工配对；$N$ 人群要求两两配对需 $\binom{N}{2}$ 次操作，体验不可接受。
- **方案（群内委托信任）**：
  - 群主签发的 `GroupManifest(epoch)` 包含全部成员的完整 SPKI 与 Hub 候选列表（含 SPKI）。
  - 成员 A 接受群邀请即表示在该群上下文内信任群主背书的成员 SPKI，允许与未 1:1 配对的群成员/Hub 建立 mTLS 隧道。
  - **严格作用域隔离**：仅通过群清单建立的连接只允许收发对应 `group_id` 的群协议帧，**不自动提升为 1:1 已配对设备**；UI 必须明确区分「已 SAS 核验」与「仅群内介绍」。

### 3.2 离线消息与异步投递缺失
- 3 台以上设备很难时刻全员在线，“离线拒发”会导致群聊瘫痪或各端历史永久断层。
- 必须引入 **发送方本地 Outbox + Hub 有界密文缓存 + `SyncVector` 差集补收**（详见第 7 节）。

### 3.3 连接数、通道配额与公网 Relay“发夹弯”
- **代码硬上限**：
  - 公网 Relay 客户端并发会话上限 `MAX_CLIENT_RELAY_SESSIONS = 8`（`crates/dropcat-core/src/relay_runtime.rs:42`）。
  - 设备中继 `device_relay` 限制 `MAX_TUNNELS = 8`、`MAX_PER_NEIGHBOR = 2`、单隧道上限 `256 MiB`、速率 `8 MiB/s`（`crates/dropcat-core/src/device_relay.rs:25`）。
  - 经 Relay 传输文件单文件上限 `200 MiB`（`SEND_FILES_ERR_RELAY_FILE_TOO_LARGE`，`crates/dropcat-core/src/service.rs:3423`）。
- **发夹弯陷阱**：若 Leaf A、Leaf B 和 Hub 都只能走公网 Relay，消息经 `Leaf A → Relay → Hub → Relay → Leaf B` 会导致 Relay 流量翻倍、延迟翻倍，且 Hub 挂满 8 个外网 Leaf 即打满并发上限、挤占私聊通道。
- **对策**：
  - 优先同局域网设备汇聚到同局域网 Hub（LAN/AWDL 零公网成本），跨网仅由 Hub 间走一条公网通道汇总；
  - 大文件绝不经 Hub 转发；
  - 纯公网极小群（如 ≤ 5 人）可按需退化为直连或把 Hub 指向具备 IPv6 直连/高配额的常在线设备。

### 3.4 严格单控制面（禁止多群主）与数据面解耦
- **硬约束：全群任意时刻有且仅有 1 位群主（Owner），绝不允许存在多群主或多管理员并行控制面**。
- **多 Hub ≠ 多群主**：多个 Hub 仅承担数据面转发职责，无权拉人、踢人、改群名或签发新 `epoch`；从而在无中心服务器前提下彻底杜绝并发控制面脑裂。
- **解耦原则**：
  - **控制面（管理权）**：由唯一群主签名签发单调递增的 `group_epoch` 成员清单（`GroupManifest`），构成全群唯一的线性签名链。
  - **数据面（转发权）**：Hub 只是无权篡改的密文邮局，仅转发带原发送者签名的 E2EE 群密文，看不到明文也无法伪造发言。

### 3.5 主动退群机制（单群主前提下）
主动退群必须同时满足两件事：**不破坏单群主唯一性**，且**不能因为群主暂时离线导致成员“退不出去”**。分两类角色处理：

#### 1. 普通成员主动退群：两阶段机制（自签生效 + 群主升 `epoch` 收口）
- **阶段 1（立即退出，不依赖群主在线）**：
  - 退群成员用自己的身份密钥签发一条占正常 `sender_seq` 的 **`MemberLeave(group_id, epoch, device_id, leave_ts)`** 群事件，发往当前在线 Hub（若离线则留在本地，或在下次仅发这一条退出帧后即断开；本地立即进入已退群状态、销毁发送密钥、停止接收后续消息，用户可选保留只读历史或清空）。
  - **群主离线时的兜底行为**：任意在线 Hub 和其他成员收到合法签名的 `MemberLeave` 后，**立即在本地将该成员标记为 `LeftPendingEpoch`**：
    - 停止向其转发任何后续消息；
    - 拒收其 `sender_seq > MemberLeave.sender_seq` 的一切后续消息（防止退群后反悔发言）；
    - 不再将其计入 ACK 位图等待集合；
    - UI 立即提示“XXX 已退出群聊”。
  - 该动作**不违反单控制面**：成员仅能用自身私钥声明“我退出”，无权变更任何他人状态，不会引发任何并发冲突。
- **阶段 2（群主上线后正式收口与密钥轮换）**：
  - 群主收到（实时或补收）合法的 `MemberLeave` 后，自动签发新版本 **`GroupManifest(epoch + 1)`**，正式将该成员移出活跃名单（若其原为备选 Hub，一并从 Hub 列表移除）并保留其旧 `epoch` 槽位与公钥为只读历史（供历史消息验签）。
  - 随 `epoch + 1` 触发全员 Sender Key 轮换，确保已退群者永久无法解密后续新消息。

#### 2. 唯一群主主动退群：二次确认弹窗（转让群主 or 解散群聊）
由于严格禁止多群主，群主点击「退出群聊」时**必须弹出确认窗**，在两个明确动作中二选一（若群内仅剩群主 1 人，则只展示「解散群聊」），确认后由原群主签发单调递增的 `GroupManifest(epoch + 1)`，全群及离线分区合网后按签名链无分歧收敛：
- **选项 A：转移群主并退出（默认推荐）**
  - 确认窗内直接选择 1 名现有活跃成员作为继任群主（优先提示当前在线或已 1:1 配对成员）。
  - 确认后签发 `GroupManifest(epoch + 1)`，将 `owner_device_id` 变更为继任者并将原群主移出活跃名单（若原群主在 Hub 列表中一并移除，必要时由新群主按默认规则补位主 Hub），触发全员 Sender Key 轮换。任意时刻全群仍只有唯一群主。
  - **投递保障**：建议至少确认该 `GroupManifest(epoch + 1)` 已成功送达继任者或至少 1 个在线 Hub 后再彻底销毁本机群会话；若全员离线无法送达，弹窗内明确提示风险（可选择取消，或暂留单条待发控制帧待任一成员上线自动送达后静默退出）。
- **选项 B：解散群聊（高危操作，视觉区分）**
  - 确认窗内明确提示“解散后所有成员将无法继续发送消息，且不可恢复（本地历史记录保留只读）”。
  - 确认后签发终态 `GroupManifest(epoch + 1, status = Dissolved)`。所有成员收到后该群转为**永久只读归档态**（停止发言与同步，保留本地历史记录）。

> **极端边界（群主设备永久损坏/丢失）**：因无中心服务器且不允许多群主，若群主私钥永久丢失，控制面自然冻结（现有成员仍可正常聊天，但无法拉人/踢人/改名），由成员新建群替代。这是坚持“无中心 + 单群主 + 零脑裂”最诚实且可控的权衡。

---

## 4. 稀疏多 Hub 拓扑与防风暴设计

### 4.1 拓扑结构：1-Hop Hub Mesh + Leaf 单挂靠
将群成员分为两类角色：
- **Hub 节点（$1 \le K \le 3$）**：新建群聊只将创建者设为固定 Hub，不再手动选备用节点。固定 Hub 不可达时，所有活跃成员都可按第 8 节规则成为临时转发节点，不会同时切为固定 Hub。已有群的签名名单仍按原规则解析，最多支持 3 个固定 Hub。
- **普通节点 Leaf（$N - K$）**：每个 Leaf 仅主动挂靠 **1 个**当前最优在线 Hub（按通道优先级与 Hub 列表选择，主 Hub 失联后自动切换至下一个）。

```mermaid
flowchart LR
    subgraph HubCore["Hub 核心 (K ≤ 3，全互联，仅 1 跳互转)"]
        H1(("Hub 1\n(局域网 A)"))
        H2(("Hub 2\n(局域网 B / 公网)"))
        H1 <== "仅转发 Leaf 原创消息\n(禁止再转给第 3 个 Hub)" ==> H2
    end

    L1["Leaf 1"] <--> H1
    L2["Leaf 2"] <--> H1
    L3["Leaf 3"] <--> H2
    L4["Leaf 4"] <--> H2
```

### 4.2 防消息风暴三道硬规则
1. **水平分割（Split Horizon）+ Hub 间 1 跳封顶**：
   - Leaf 发言 → 只发给自己挂靠的 1 个 Hub。
   - Hub 收到 **Leaf 原创消息** → 转发给「自己名下其他 Leaf」+「其他所有在线 Hub」。
   - Hub 收到 **另一 Hub 转来的消息** → **只转发给自己名下 Leaf，绝不再转给其他 Hub**。
   - 效果：彻底无环，全网总转发数严格收敛在 $(N-1) + (K-1)$。
2. **全网幂等去重（Seen Cache）**：
   - 任意节点在切 Hub 或并发重连期间收到已处理过的 `(group_id, sender_id, sender_gen, sender_seq)` / `msg_id`，直接静默丢弃，不入库、不转发、不通知。
3. **防切 Hub 震荡（迟滞 Hysteresis）**：
   - 固定 Hub 持续失联 **8 秒**后，才开始尝试连接其他活跃成员作为临时转发节点；
   - 主 Hub 恢复后等待稳定在线 **≥ 30–60 秒**再平滑迁回，或采用粘性挂靠（当前 Hub 健康时不强切）。

### 4.3 确认回执（“收到后告诉其他人收到了”）防 ACK 风暴
若每人收到消息后向全群广播确认，会产生 $O(N^2)$ 的 ACK 风暴（10 人群发 1 条正文产生 81 条 ACK，20 人群产生 361 条）。

| 群人数 $N$ | 正文转发次数 | 朴素全群广播 ACK | Hub 位图聚合 ACK |
| :---: | :---: | :---: | :---: |
| 5 人 | 4 | 16 | 4 次上行微帧 + 4 次下发位图（可合批） |
| 10 人 | 9 | 81 | 9 次上行微帧 + 9 次下发位图 |
| 20 人 | 19 | 361 | 19 次上行微帧 + 19 次下发位图 |

**位图聚合设计**：
1. **成员槽位位图**：在 `GroupManifest(epoch)` 中给每个成员分配固定 `member_slot: u16`，64 人群的全员送达态仅需 **8 字节（`u64` 位图）**。
2. **Leaf 单播汇报**：Leaf 收到消息落盘后，只向当前 Hub 发送轻量 `GroupAck`（批量补收时只发 1 帧 `GroupAckVector` 水位线）。
3. **Hub 延迟窗口合并（150–300ms）**：
   - Hub 本地做按位或：`acked_mask |= (1 << member_slot)`。
   - 窗口到期或全员在线位图齐备时，合并多个成员及多条消息的状态为 **1 帧 `GroupAckSummary`** 下发给本 Hub 名下 Leaf 与其他 Hub。
4. **三条铁律**：
   - **ACK 绝不触发 ACK**：位图按位或天然幂等单调，丢包不单独重传，靠后续更新或心跳顺带最终一致。
   - **不空等离线成员**：UI 展示如「5/7 已收到（2 人离线）」，离线成员补收后上报一次水位线即自动刷新位图。
   - **无新增 bit 不扩散**：Hub 收到位图摘要后若 `new_mask == old_mask`，立刻停止传播，彻底杜绝乒乓循环。

---

## 5. 端到端加密与身份验证

DropCat 现有 `MessageCryptoSession` 派生自单条 1:1 mTLS 握手的 RFC 8446 Exporter，绑定于瞬时连接，若直接复用则 Hub 必须解密再重加密（明文暴露给 Hub）。

### 5.1 加密方案对比与选型
| 方案 | 优点 | 缺陷 / 权衡 |
| :--- | :--- | :--- |
| 1:1 成对扇出 | 零新密码学风险，直接复用现有通道 | 发送方 $O(N)$ 加密与流量；第三方节点无法盲转发或 Gossip 补发 |
| **Sender Keys（选定）** | 发送方只加密 1 次；密文包可被任意 Hub 缓存、转发与离线补收 | 踢人/退群需全员随新 `epoch` 轮换 Sender Key；无强后向安全（PCS） |
| MLS（RFC 9420） | 标准化群 E2EE，前向/后向安全完备 | 无中心 Delivery Service 时 TreeKEM 状态极易分叉，工程过重 |

### 5.2 关键实现细节
- **Sender Key 分发**：每个成员为每个 `epoch` 生成群发送链密钥，经已有 1:1 安全通道（或针对群成员公钥单独封装的 `SenderKeyWrap`）加密发给所有在群成员，密文封装包可暂存于 Hub 供离线成员上线拉取。
- **群消息子密钥签名（避开平台安全存储高频回调瓶颈）**：
  - 设备长期 P-256 私钥位于 Keychain / DPAPI，通过 `DropCatExternalSignFn` 回调签名，不适合每条聊天消息高频调用。
  - 每次入群或轮换 `epoch` 时，用长期私钥签发一张**群会话子密钥证书**（如 Ed25519 / P-256 临时签名密钥，存于加密存储/内存）；日常每条群消息用该子密钥签名，所有成员均可独立验签原发送者身份，Hub 既看不见明文也无法篡改或冒充。
- **历史身份保留**：成员退出或被踢后，其在旧 `epoch` 下的 `member_slot` 与群签名公钥必须保留为历史只读记录（标记 `removed_at_epoch`），否则离线成员补收历史消息时无法验签。

---

## 6. 序号唯一性（`seq`）设计与异常处理

DropCat 为纯设备身份（无同账号多端共享 `sender_id`），无需分布式全局发号器，只需保证 **「单群 × 单发送设备 × 单库代数」内严格单调递增**。

### 6.1 群事件消息头坐标
| 字段 | 大小 | 作用 |
| :--- | :--- | :--- |
| `group_id` | 16 B | 群唯一标识 |
| `epoch` | 4 B | 成员变更与密钥版本（验签/解密上下文） |
| `sender_slot` | 2 B | 当前 `epoch` 下的成员槽位（映射固定 `sender_id`） |
| `sender_gen` | 8 B | 发送者本地历史库代数（防重置/恢复归零撞车） |
| `sender_seq` | 8 B | 该代数内严格单调递增序号（从 1 开始，缺口可检测） |
| `msg_id` | 16 B | 随机 UUID（兼容现有 `history.sqlite` 主键） |

### 6.2 正常发号四铁律
1. **禁用 `MAX(seq) + 1`**：清空或淘汰末尾消息会导致回退重号；必须使用独立的只增不减游标表：
   ```sql
   CREATE TABLE group_sender_cursors (
       group_id   TEXT PRIMARY KEY NOT NULL,
       sender_gen INTEGER NOT NULL,
       last_seq   INTEGER NOT NULL DEFAULT 0
   );
   ```
2. **原子发号入库**：在 `CoreService` 单连接 `BEGIN IMMEDIATE` 事务内原子完成 `last_seq += 1` → 写 `messages`（`UNIQUE(group_id, sender_id, sender_gen, sender_seq)`）→ 写 Outbox → `COMMIT`，**提交成功后**才交由网络层发送。
3. **重试复用原号**：`Failed / Unknown` 重试必须沿用原 `(sender_gen, sender_seq, msg_id)`。
4. **统一序列**：文本、Markdown、图片元数据、文件元数据、撤回事件全部共用同一条 `sender_seq` 序列，确保无空洞。

### 6.3 为什么必须引入 `sender_gen`
DropCat 支持在密钥丢失时独立重置 `history.sqlite` 而保留 `devices.sqlite`：
- 若无 `sender_gen`，防重置重号只能把 `last_seq` 放进明文 `devices.sqlite`，会泄漏用户在各群的发言数量；
- 引入存于加密 `history.sqlite` 内的 `sender_gen`（每次新建/重置历史库随机生成 `u64`）后，旧消息留在 `(sender_id, old_gen, 1..N)`，新库从 `(sender_id, new_gen, 1..M)` 起步，**零碰撞且不污染明文库隐私**。

### 6.4 极端异常场景兜底
| 异常场景 | 原因 | 兜底策略 |
| :--- | :--- | :--- |
| 重置 `history.sqlite` | 本地 `last_seq` 归零 | 自动换新 `sender_gen`；连上 Hub 后先握手对齐历史，不撞旧号 |
| Time Machine / 磁盘快照回滚 | 本地 `last_seq=50`，群内已有 `51..80` | 上线先收 Hub `SyncVector` 对齐，发现 `hub_seq > local_seq` 时快进游标并拉回己方消息，对齐前不发新号 |
| 离线回滚后已先发消息 | 离线发出 `seq=51`，上线与既有 `51` 冲突 | Hub 拒收并返回 `SeqConflict(min_next_seq=81)`；发送方将本地未被确认的 `pending` Outbox 条目重编为 `81` 重签重发 |
| 恶意节点 / Bug 同号双发（分叉） | 同一 `(sender_id, gen, seq)` 发两份不同密文 | 签名绑定 `(group_id, epoch, sender_id, gen, seq, msg_id, ciphertext_hash)`；**First-Seen Wins**：哈希同则幂等丢弃，哈希异则拒绝覆盖/转发并记告警 |

---

## 7. 消息补收协议（`SyncVector` 双向差集同步）

**硬性原则**：绝不用物理时间戳 `created_at` 做增量同步起点（时钟偏差与后发先至必漏消息），统一使用 **SyncVector**。

### 7.1 SyncVector 表示
对群内每个活跃 `(sender_slot, sender_gen)` 记录：
- `contiguous_seq: u64`：连续已收到的最大序号；
- `ahead_mask: u64`：`contiguous_seq` 之后最多 64 条乱序已收位图（用于补收期间同时到达实时新消息时不卡水位线）。

16 人群完整 `SyncVector` 仅约 **200 字节**。

### 7.2 四步双向差集同步流程（Leaf 重连 & 多 Hub 互联完全复用）

```mermaid
sequenceDiagram
    participant A as 重连方 (Leaf 或 Hub1)
    participant H as 对端 Hub (Hub2)

    Note over A,H: ① 控制面先对齐 (先拉群名单与密钥，避免密文解不开)
    A->>H: GroupSyncHello(group_id, local_epoch, sync_vector)
    opt local_epoch < hub_epoch
        H->>A: GroupManifestDelta(epochs: local+1 .. hub_epoch)
        H->>A: GroupKeyWraps(发给 A 的历史/当前 epoch SenderKey)
    end

    Note over A,H: ② Hub 算差集，分批下发 A 缺失事件
    loop 每批 ≤ 32 条 / ≤ 48 KiB (低于实时消息发送优先级)
        H->>A: GroupSyncBatch(events[], has_more, truncated_ranges[])
        A->>A: 验签 → 解密 → 幂等落盘
    end

    Note over A,H: ③ 反向补齐 (A 有而 H 没有的事件)
    opt H 的 sync_vector 落后于 A
        H->>A: GroupSyncRequest(missing_ranges)
        A->>H: GroupSyncBatch(events[])
        H->>H: 落盘并按 1-hop 规则转发给其他在线成员
    end

    Note over A,H: ④ 一次性批量水位线 ACK (绝不逐条发 ACK)
    A->>H: GroupAckVector(per_sender_contiguous_seq)
    H->>H: 批量置位 acked_mask |= (1 << A.slot)，窗口聚合后广播
```

### 7.3 四种现实场景覆盖
| 场景 | 补收机制 | 兜底主体 |
| :--- | :--- | :--- |
| Leaf 离线后重连原 Hub 或切换新 Hub | 发 `GroupSyncHello` 拉精确缺口 | 在线 Hub 滑动窗口缓存（如最近 7 天 / 2000 条，仅 ~2 MiB/群） |
| Hub 1 与 Hub 2 分区后恢复互联 | 两 Hub 互发 `GroupSyncHello` 双向反熵，再各自推给名下 Leaf | Hub 间双向反熵 |
| 发言瞬间断网 / 全 Hub 不可达 | 写入本地 Outbox（已编好 `seq`），连上任意 Hub 自动重放 | 发送方本地 Outbox |
| 离线过久超出 Hub 缓存窗口 | Hub 返回 `truncated_ranges`，客户端推进水位线并插“更早消息未同步”提示 | 优雅降级（防死循环拉取） |

### 7.4 补收 5 大边界坑与解法
1. **跨多 `epoch` 离线与被踢截断**：控制面必须先于数据面同步，Hub 留存 `GroupManifest` 链与每成员的 `SenderKeyWrap`；若成员在 `epoch 6` 被踢，Hub 仅允许补收 `epoch < 6` 消息后下发签名移出通知并断开同步。
2. **撤回墓碑（防已撤回消息复活且不卡水位线）**：撤回事件自身占一个 `seq`；Hub 验签通过后抹除原消息密文正文，但保留极小占位墓碑 `Tombstone(slot, orig_seq, recalled_by_seq)`，离线者补收后既看不到原文又能顺利推进 `contiguous_seq`。
3. **补收与实时消息并发乱序**：实时新消息直接入库展示并记入 `ahead_mask`，不阻塞当前聊天；补收填满空洞后 `contiguous_seq` 自动跃迁。
4. **媒体与大文件不进补收流**：补收流只传元数据/内联缩略图（< 4 KiB 级），大文件与原图按需异步拉取。
5. **批大小与流控**：遵循 `wire.rs` 控制帧 64 KiB 上限，每批 ≤ 48 KiB，且排队优先级低于实时新消息。

---

## 8. 网络分区与合网场景（A/B 与 C/D 隔离后合网）

假设群成员为 `{A(0), B(1), C(2), D(3)}`、指定主 Hub 为 `A`。分区期间 A/B 在局域网 1，C/D 在局域网 2，彼此不可见。

### 8.1 无主 Hub 分区存活：确定性 Acting Hub 规则
- 当节点发现所有指定 Hub 失联超过 8s，但在本地网络可连上其他同群成员时，**当前连通分量中 `member_slot` 最小的在线成员自动降级充当 `Acting Hub`**。
- 局域网 1：`A` 作为主 Hub 正常服务 `{A, B}`；
- 局域网 2：看不到 `A`，`C(2) < D(3)` → **`C` 自动成为 Acting Hub** 服务 `{C, D}`，零分布式选举。

### 8.2 合网自动补收时序
假设分区前水位线 `{A:10, B:4, C:7, D:2}`；分区期间左区产生 `A:11..12, B:5..6`，右区产生 `C:8..9, D:3`。合网后：

```mermaid
sequenceDiagram
    participant A as A (主 Hub)
    participant B as B (Leaf)
    participant C as C (原 Acting Hub)
    participant D as D (Leaf)

    Note over A,D: ① 拓扑收敛：C/D 发现主 Hub A 恢复
    C->>A: 建链 + GroupSyncHello(SV={10,4,9,3})
    D->>A: 改挂靠主 Hub A

    Note over A,C: ② Hub 对接：精确双向差集同步
    A->>C: GroupSyncBatch(A:11..12, B:5..6)
    A->>C: GroupSyncRequest(缺 C:8..9, D:3)
    C->>A: GroupSyncBatch(C:8..9, D:3) [原签名密文包]
    Note over C: 交接完成，C 自动退回普通 Leaf

    Note over A,D: ③ 主 Hub 单点向名下 Leaf 补差集
    A->>B: GroupSyncBatch(C:8..9, D:3)
    A->>D: GroupSyncBatch(A:11..12, B:5..6)

    Note over A,D: ④ 批量水位线 ACK → 汇总位图广播
    B-->>A: GroupAckVector({12,6,9,3})
    C-->>A: GroupAckVector({12,6,9,3})
    D-->>A: GroupAckVector({12,6,9,3})
    A->>B: GroupAckSummary(全员已收位图)
    A->>C: GroupAckSummary(全员已收位图)
    A->>D: GroupAckSummary(全员已收位图)
```

> **附带能力**：因节点转发的是原发送者签名的密文包，即便合网时 D 已离线，C 也能安全代转 `D:3` 给 A/B；若普通成员也保留短期密文缓存，甚至支持物理跨网的“摆渡人”同步。

### 8.3 合网必须处理好的 4 个细节
1. **竞态重复拉取调度**：A 同时连上 C 和 D 时，按 `(sender, seq)` 去重调度缺口请求（避免重复向 C、D 同时拉 `D:3`），底线靠唯一索引静默幂等。
2. **统一排序与防漏看提示**：
   - 全局排序统一使用 **HLC（混合逻辑时钟）** `(hlc_ms, hlc_counter, sender_slot, sender_seq)`，保证四端顺序 100% 一致；
   - 本地另存不参与同步的 `received_at`，当补收消息插入到当前已读游标之前时，UI 展示**“同步了 N 条分区期间的新消息 ↓”**可点击跳转浮条，防止用户漏看。
3. **分区期间控制面变更**：合网先同步 `GroupManifest` 再同步数据；若左区群主 A 在分区期间踢了 D（`epoch 5 → 6`），右区 C 仍能用历史 `epoch 5` 密钥正常合入，对 D 在 `epoch 5` 期间合法签发的消息建议保留并标灰（避免 C 对 D 的回复变成无上下文悬空消息），同时终止 D 的后续同步。
4. **合网期大文件**：仅同步元数据卡片，绝不把大文件字节塞入合网补收流。

---

## 9. 群图片与“原图丢失”三层防线

复用 DropCat 贴纸系统已验证的 **“元数据 + 内联缩略图随消息走，原图按 SHA-256 按需拉取”** 范式（`crates/dropcat-core/src/sticker.rs`、`lan_runtime.rs:2276`）。

### 9.1 三层防线处理原图丢失
1. **第一层（保底不裂图）**：发群图片时生成有界缩略图（如长边 ≤ 320px、≤ 24 KiB）连同 `(image_sha256, byte_size, width, height, mime)` 一起加密签名随消息体发送。即便原图全网灭失，气泡仍可见缩略图，同步水位线绝不卡死。
2. **第二层（多源按 `sha256` 补救）**：原发送者 C 离线或删图时，向 Hub 查询已登记持有该 `sha256` 的其他在线群成员（例如分区期间收过图的 D）或 Hub 缓存拉取，拉回后严格校验 `sha256 == 签名消息内的哈希`，防掉包篡改，且无需全群广播寻源。
3. **第三层（清晰资产终态）**：

```mermaid
flowchart TD
    Miss["收到图片消息\n(已有内联缩略图, 缺原图)"] --> AskOwner{"原发送者在线\n且有原图?"}
    AskOwner -- 是 --> PullOwner["直连原发送者拉取"]
    AskOwner -- 否 / NotFound --> QueryHub["问 Hub 查持有该 sha256 的在线成员\n或 Hub 加密 Blob 缓存"]
    QueryHub -- 命中持有者 --> PullPeer["向持有者拉取并校验 sha256"]
    QueryHub -- 在线均无 --> CheckOffline{"仍有未上线成员?"}
    CheckOffline -- 是 --> Unavail["Unavailable: 展示缩略图\n成员上线时可静默重试"]
    CheckOffline -- 否 --> Lost["Lost: 永久展示缩略图\n标「原图已失效」, 停止探测"]
```

| 资产状态 | 含义 | UI 与后台行为 |
| :--- | :--- | :--- |
| `Available` | 本地原图完整可用 | 正常渲染高清原图 |
| `Fetching` | 正在拉取原图 | 展示缩略图 + 加载指示 |
| `Unavailable` | 在线成员均无，但仍有离线成员 | 展示缩略图 + “原图暂不可用（点击重试）”；离线成员上线时可触发一次补拉 |
| `Lost` | 确认全群不可得或超有效期（如 30 天） | 永久保留缩略图 + “原图已失效”，停止后台重试 |

### 9.2 从源头降低原图丢失率
- **发送方受控内容寻址缓存**：发出群图片（上限沿用 `MAX_IMAGE_BYTES = 20 MiB`）时，写入应用内部 LRU 内容寻址缓存目录（类似 `MAX_STICKER_CACHE_BYTES = 512 MiB`），防止用户发完截图顺手删除桌面源文件导致合网补收失败。
- **Hub 轻量加密小图缓存（可选）**：Hub 按磁盘配额（如 256 MiB LRU）缓存 ≤ 2–5 MiB 的图片**加密 Blob**（每张图独立随机对称密钥，密钥置于群消息密文中，Hub 不可见明文），大幅提升异步上线拉图成功率。

---

## 10. 群文件设计（Announce + Pull 公告拉取模型）

群文件与 1:1 推流式 `FileOffer`（60 秒确认超时）彻底解耦，改为 **“永久留存的签名元属性记录 + 尽力而为的按需点对点拉取”**。

### 10.1 签名元属性卡片
发送方必须先在后台流式算完完整 `sha256`，再发出占 `sender_seq` 的群文件元数据消息：
- `file_id`（16 B，区分同一内容多次发送）、`name`（清洗路径分隔符/控制字符）、`size`（`u64`）、`sha256`（32 B 内容锚点）、`mime/ext`、`owner_slot`、可选分块校验信息。

### 10.2 五种“无法下载”细分状态
| 状态 | 触发条件 | UI 提示 | 可否重试 |
| :--- | :--- | :--- | :--- |
| `SourceOffline` | 原发送者及已下载该 `sha256` 的成员均离线 | 发送者当前离线，上线后可下载 | 可（上线点亮按钮） |
| `FileMissing` | 发送者在线但原路径已删除/移动，且无其他在线持有者 | 原文件已被发送方移动或删除 | 仅当其他持有者上线可恢复 |
| `FileModified` | 路径仍在，但 `size` 或 `sha256` 与签名元属性不符 | 发送方本地文件已修改，原版本不可用 | 严禁发送被改动的新版本 |
| `BlockedByRelayLimit` | 文件 ≥ 200 MiB 且与在线持有者仅通公网 Relay | 超过中继 200 MiB 限制，请在同一局域网内下载 | 可（回局域网自动解除） |
| `Unavailable` | 发送方主动停止分享或已超过分享有效期 | 该文件已停止共享 / 已过分享期 | 否（需发送方手动重新分享） |

### 10.3 群文件四项安全与工程红线
1. **防内容漂移**：响应 `GroupFilePull` 前校验 `mtime/size` 并边读边校验 `sha256`（接收方同样校验），发现源文件已被修改立刻中止并返回 `FileModified`。
2. **多源分流不烧他人公网预算**：原发送者默认响应拉取；其他已下载成员**仅在 LAN / AWDL 下协助分流，公网 Relay 下默认不静默代发**（保护第三方 `dropcat-relay` 日流量预算）。
3. **严格拉取鉴权**：响应拉取必须校验 ① 请求方属于当前合法 `epoch` 群成员（拒收已被踢者）；② `(group_id, file_id, sha256)` 确为本机在该群登记授权的共享条目，杜绝任意哈希拖文件漏洞。
4. **复用断点续传与有效期收口**：复用现有 `MIN_RESUMABLE_FILE_BYTES = 30 MiB` 分块续传机制（`offset + prefix_sha256`），天然支持跨源续传；本机自动响应拉取窗口默认有界（如 7 天），元数据记录永久保留。

---

## 11. DropCat 现有代码改造面评估

```mermaid
flowchart TB
  subgraph Storage["1. 存储层 (crates/dropcat-storage)"]
    DevDB["devices.sqlite (明文)\n解耦 conversations.device_id UNIQUE\n评估群目录存放位置与重置策略"]
    HistDB["history.sqlite (SQLCipher)\nmessages 已有 sender_id\nfiles 补 sender_id\n新增 group_sender_cursors / deliveries / tombstones"]
  end

  subgraph Core["2. 核心与协议 (crates/dropcat-core)"]
    Wire["wire.rs: 新协议 minor + 群控制/同步/聚合ACK帧"]
    Crypto["crypto_session.rs 旁新增群 SenderKey 与子密钥验签模块"]
    Service["service.rs & DropCatCore.h: peer_id → conversation_id 抽象"]
    Runtime["lan_runtime / relay_runtime: Outbox、Hub路由、多源拉取"]
  end

  subgraph Clients["3. 双端原生壳 (apps/macos & apps/windows)"]
    Mac["SwiftUI & CoreBridge.swift: 左侧会话与设备解耦"]
    Win["Tauri state.rs & main.js: 统一会话列表、成员指纹/信任态标识"]
  end

  Storage --> Core --> Clients
```

### 重点工程注意事项
1. **双库加密边界决策**：
   - `devices.sqlite`（明文）还是 `history.sqlite`（密文）存放群名与群成员关系？
   - 若放 `history.sqlite`（推荐，保护社交关系与群名隐私），需配套**历史库重置后的群恢复机制**：重置后本地失去群状态，若后续有同群 Hub 联系本设备，由用户确认重新拉取当前 `GroupManifest`（并以新 `sender_gen` 加入）或主动退群。
2. **`conversations` 表解耦**（`crates/dropcat-storage/src/lib.rs:2074-2078`）：
   - 将 `device_id TEXT NOT NULL UNIQUE` 演进为 `kind ('direct' | 'group')` + 部分唯一索引（仅 `direct` 绑定唯一 `device_id`），新增 `groups`、`group_members`（含历史 `epoch` 槽位与公钥）、`group_sender_cursors`、`message_deliveries`、`group_outbox`。
   - `files` 表补充 `sender_id` 与群资产状态字段。
3. **C FFI 与双端解耦**：
   - `apps/macos/DropCat/DropCatCore.h` 及 `CoreBridge.swift`、`apps/windows/src-tauri/src/state.rs` 当前以 `peer_id` 作为所有消息/时间线/已读/清历史接口主键，需统一抽象为 `conversation_id`。
   - UI 左侧从“设备列表 = 会话列表”演进为“会话列表（单聊 + 群聊）”，单聊通道状态与群成员/Hub 状态分离展示；未 1:1 配对群成员需显式标识设备短指纹与信任来源，防 `display_name` 冒充。
4. **跨版本兼容**：
   - 通过 `SessionHello` 新 `minor` 版本协商群能力；拉人建群时禁止添加不支持群协议的旧版本设备。

---

## 12. 建议的分期演进路线

| 阶段 | 目标范围 | 关键交付 |
| :--- | :--- | :--- |
| **一期（MVP）** | 验证核心群聊闭环，控制协议复杂度 | `conversation_id` 全链路解耦（storage → core → FFI → 双端 UI）；严格单群主控制面 + 两阶段主动退群（含群主转让/解散）；单 Hub（群主）模式；文本 / Markdown / 贴纸 / 带内联缩略图的图片；Sender Keys + 群子密钥签名；`sender_gen + sender_seq` 唯一发号；`SyncVector` 差集补收 + Hub 位图聚合 ACK；群规模软上限 ≤ 8–12 人 |
| **二期（多 Hub 与分区自愈）** | 消除单点、支持离线分区与合网 | 1-Hop 多 Hub 转发网（$K \le 3$）+ 水平分割；无主 Hub 分区确定性 `Acting Hub`；合网双向反熵 + HLC 排序 + 分区穿插消息跳转提示；图片多源按 `sha256` 补拉与发送方 LRU 缓存 |
| **三期（群文件与跨网增强）** | 完整覆盖大文件协作与长离线场景 | 群文件 Announce + Pull 公告拉取（5 种不可下载细分状态、局域网多源分流、内容漂移校验、跨源断点续传）；Hub 可选小图加密 Blob 缓存；按需评估放宽 Relay 会话上限或提供可选自部署加密信箱 |
