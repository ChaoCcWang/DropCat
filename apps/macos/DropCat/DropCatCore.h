#ifndef DROPCAT_CORE_H
#define DROPCAT_CORE_H

#include <stddef.h>
#include <stdint.h>

// 与 Rust 的 CoreStatus 保持一致，所有字段均按值传递。
typedef struct {
    uint16_t protocol_major;
    uint16_t protocol_minor;
    uint8_t available;
} DropCatCoreStatus;

// 读取数据库文件头状态：0 缺失，1 明文，2 加密；-1 参数无效，-2 I/O 失败。
int32_t dropcat_database_status(const char *path);

// 将明文历史库迁移为加密库：0 成功，-1 参数无效，-2 密钥无效，
// -3 不是明文库，-4 I/O 或存储错误，-5 数据库版本不支持。
int32_t dropcat_database_migrate(const char *path, const uint8_t *key, size_t key_len);

// 不透明的应用级核心句柄，由 dropcat_core_create 创建并由 dropcat_core_destroy 释放。
typedef struct DropCatCoreHandle DropCatCoreHandle;

// 持久化配对状态码；均不代表当前连接已通过身份认证。
enum {
    DROPCAT_PAIRING_STATE_NONE = 0,
    DROPCAT_PAIRING_STATE_PENDING_CONFIRMATION = 1,
    DROPCAT_PAIRING_STATE_COMMIT_UNCERTAIN = 2,
    DROPCAT_PAIRING_STATE_AVAILABLE = 3,
};

DropCatCoreStatus dropcat_core_status(void);
// 同步调用一次；函数返回后不会再使用回调和上下文。
int32_t dropcat_core_status_event(void (*callback)(void *context, DropCatCoreStatus status), void *context);

// 主机名仅作展示，不代表设备身份；指针只在同步回调期间有效。
int32_t dropcat_system_hostname(void (*callback)(void *context, const char *name), void *context);

// MAC 为空字符串表示不可用；接口和地址均只在同步回调期间有效。
int32_t dropcat_network_macs(void (*callback)(void *context, const char *name, const char *mac), void *context);

// 字符串只在同步回调期间有效，失败时不产生回调。
int32_t dropcat_network_addresses(
    void (*callback)(void *context, const char *name, const char *address, uint8_t prefix, uint8_t loopback),
    void *context
);

// 同步读取本地历史记录的入口已移除：所有历史访问必须通过带密钥的核心句柄，
// 杜绝绕过整库加密直接打开 SQLite 的路径。

// 打开数据库并创建串行管理存储的应用级核心句柄；key 必须指向恰好 32 字节的
// 数据库密钥（由平台安全存储提供）。失败或版本不支持时返回 NULL。
DropCatCoreHandle *dropcat_core_create(const char *path, const uint8_t *key, size_t key_len);

// 创建结果码，供 dropcat_core_create_ex 输出。
enum {
    DROPCAT_CREATE_OK = 0,
    DROPCAT_CREATE_INVALID_ARGUMENT = 1,
    DROPCAT_CREATE_KEY_INVALID = 2,
    DROPCAT_CREATE_KEY_MISMATCH = 3,
    DROPCAT_CREATE_VERSION_UNSUPPORTED = 4,
    DROPCAT_CREATE_IO_ERROR = 5,
    DROPCAT_CREATE_STORAGE_ERROR = 6,
};

// 与 dropcat_core_create 相同，但通过 out_status 回传可区分的创建结果；
// out_status 可为 NULL。
DropCatCoreHandle *dropcat_core_create_ex(
    const char *path,
    const uint8_t *key,
    size_t key_len,
    int32_t *out_status
);
// 释放核心句柄；传入 NULL 安全无操作。释放期间不得有其他线程并发使用该句柄。
void dropcat_core_destroy(DropCatCoreHandle *handle);

// 读取完整设备快照及当前事件序号；字符串指针仅在同步回调期间有效。
// pinned_at_ms 为 0 表示未置顶，大于 0 表示置顶 Unix 毫秒时间戳。
// 返回 0 成功，-1 参数无效，-2 存储或内部错误，-3 字段包含 NUL。
int32_t dropcat_core_snapshot_devices(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *id, const char *name, const char *note, const char *address, uint8_t pairing_state, int64_t pinned_at_ms),
    void *context,
    uint64_t *out_sequence
);

// 设置或取消已存在设备的置顶状态并递增事件序号；pinned 非 0 表示置顶，0 表示取消置顶。
int32_t dropcat_core_set_device_pinned(
    const DropCatCoreHandle *handle,
    const char *device_id,
    uint8_t pinned,
    uint64_t *out_sequence
);

// 更新已存在设备的备注并递增事件序号；note 为 NULL 或空串表示清空备注。
int32_t dropcat_core_update_device_note(
    const DropCatCoreHandle *handle,
    const char *device_id,
    const char *note,
    uint64_t *out_sequence
);

// 查询事件序号变更状态：0 无变化，1 有增量变更，2 事件断档或已重启需重拉全量快照，负数为错误。
int32_t dropcat_core_poll_changes(
    const DropCatCoreHandle *handle,
    uint64_t last_seen_sequence,
    uint64_t *out_current_sequence
);

// 进入配对模式（单调时钟计时）；duration_secs 须在 1..=600 秒之间，否则返回 -1。
int32_t dropcat_core_enter_pairing_mode(
    const DropCatCoreHandle *handle,
    uint64_t duration_secs,
    uint64_t *out_remaining_ms,
    uint64_t *out_sequence
);

// 立即退出配对模式并递增事件序号。
int32_t dropcat_core_exit_pairing_mode(
    const DropCatCoreHandle *handle,
    uint64_t *out_sequence
);

// 查询配对模式状态（*out_active 为 1 表示仍在有效期内，*out_remaining_ms 为剩余毫秒）。
int32_t dropcat_core_pairing_mode_status(
    const DropCatCoreHandle *handle,
    uint8_t *out_active,
    uint64_t *out_remaining_ms
);

// 同步回传受限 IPv4 多网卡发现扫描计划摘要，不发送任何网络探测。
int32_t dropcat_discovery_scan_plan(
    void (*callback)(
        void *context,
        const char *interface_name,
        const char *local_ip,
        uint8_t original_prefix,
        uint8_t effective_prefix,
        uint8_t subnet_restricted,
        uint32_t planned_count,
        uint32_t dropped_by_budget
    ),
    void *context,
    uint32_t *out_total_targets,
    uint32_t *out_skipped_interfaces,
    uint32_t *out_max_concurrency,
    uint32_t *out_max_probes_per_second
);

// 外部 ECDSA-SHA256 DER 签名回调（私钥不离开平台安全存储）。返回 0 表示成功。
typedef int32_t (*DropCatExternalSignFn)(
    void *context,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t *out_sig,
    size_t out_cap,
    size_t *out_len
);

// 原型验证：使用两把外部 Keychain P-256 私钥完成双向 TLS 1.3 固定 SPKI 认证、
// TLS exporter 消息层 AEAD 双向传输及冒用拦截测试。返回 0 表示通过。
int32_t dropcat_tls_prototype_verify_keychain_handshake(
    const uint8_t *spki_a,
    size_t spki_a_len,
    DropCatExternalSignFn sign_a,
    void *ctx_a,
    const uint8_t *spki_b,
    size_t spki_b_len,
    DropCatExternalSignFn sign_b,
    void *ctx_b
);

// 活跃配对交互阶段码。
enum {
    DROPCAT_ACTIVE_PAIRING_IDLE = 0,
    DROPCAT_ACTIVE_PAIRING_HANDSHAKING = 1,
    DROPCAT_ACTIVE_PAIRING_AWAITING_CONFIRMATION = 2,
    DROPCAT_ACTIVE_PAIRING_COMMIT_UNCERTAIN = 3,
    DROPCAT_ACTIVE_PAIRING_COMPLETED = 4,
    DROPCAT_ACTIVE_PAIRING_FAILED = 5,
};

// 启动局域网双向 TLS 1.3 传输监听与客户端运行时。
// sign_ctx 必须在调用 dropcat_core_stop_network 或 dropcat_core_destroy 完成前始终有效。
int32_t dropcat_core_start_network(
    const DropCatCoreHandle *handle,
    const uint8_t *local_spki,
    size_t local_spki_len,
    DropCatExternalSignFn sign_fn,
    void *sign_ctx,
    const char *display_name,
    uint16_t preferred_port,
    uint16_t *out_bound_port
);

// 停止局域网传输运行时并同步等待后台线程退出。
int32_t dropcat_core_stop_network(const DropCatCoreHandle *handle);

// 查询当前监听端口；未启动时返回 *out_port = 0。
int32_t dropcat_core_network_port(const DropCatCoreHandle *handle, uint16_t *out_port);

// 更新对端展示的本机名称（仅作展示，不代表设备身份）。
int32_t dropcat_core_set_display_name(const DropCatCoreHandle *handle, const char *display_name);

// 在配对模式下向指定 "IP:端口" 发起首次双向 TLS + SAS 配对连接。
int32_t dropcat_core_connect_pairing(const DropCatCoreHandle *handle, const char *ip_port);

// 在配对模式下依次尝试多个逗号分隔的 "IP:端口" 候选地址；TCP 连接失败时自动改用下一个。
int32_t dropcat_core_connect_pairing_candidates(const DropCatCoreHandle *handle, const char *ip_ports);

// 对已配对设备发起固定 SPKI 双向 TLS 重连；ip_port 为 NULL 或空串时使用最近已知地址。
int32_t dropcat_core_connect_paired(
    const DropCatCoreHandle *handle,
    const char *device_id,
    const char *ip_port
);

// 同步读取当前活跃配对交互快照；字符串指针仅在回调期间有效。
int32_t dropcat_core_active_pairing(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        uint8_t phase,
        uint64_t attempt_id,
        const char *peer_id,
        const char *peer_name,
        const char *peer_address,
        const char *sas_code,
        uint8_t local_confirmed,
        uint8_t peer_confirmed,
        const char *detail
    ),
    void *context
);

// 确认或拒绝/取消当前活跃配对，以及清理已结束的配对提示快照。
int32_t dropcat_core_confirm_pairing(const DropCatCoreHandle *handle, uint64_t attempt_id);
int32_t dropcat_core_reject_pairing(const DropCatCoreHandle *handle, uint64_t attempt_id);
int32_t dropcat_core_clear_pairing(const DropCatCoreHandle *handle);

// 同步读取当前已通过双向 TLS 1.3 认证的在线设备列表；字符串指针仅在回调期间有效。
int32_t dropcat_core_online_devices(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *device_id, const char *display_name, const char *address),
    void *context
);

// 传输通道类型码（严格优先级：AWDL > 局域网 > IPv6 直连 > 设备中继 > 公网中继）。
enum {
    DROPCAT_TRANSPORT_AWDL = 1,
    DROPCAT_TRANSPORT_LAN = 2,
    DROPCAT_TRANSPORT_RELAY = 3,
    DROPCAT_TRANSPORT_DEVICE_RELAY = 4,
    DROPCAT_TRANSPORT_IPV6_DIRECT = 5,
};

// 设备中继会话的 address 字段为中继设备 ID，而非 IP 地址。
int32_t dropcat_core_device_relay_pairing_candidates(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *via, const char *peer, uint64_t window, const char *display_name),
    void *context
);
int32_t dropcat_core_connect_pairing_via_device_relay(
    const DropCatCoreHandle *handle, const char *via, const char *peer, uint64_t window
);

// 同步读取在线设备的当前通道元数据（transport_kind、是否手动锁定当前会话、是否有进行中文件传输）。
int32_t dropcat_core_online_devices_ex(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *device_id,
        const char *display_name,
        const char *address,
        uint8_t transport_kind,
        uint8_t manual_override,
        uint8_t has_active_file_transfer,
        uint8_t markdown_supported
    ),
    void *context
);

// 登记/注销本地回环桥接端口对应的真实链路类型（AWDL / Relay），消除回环端口识别竞态。
int32_t dropcat_core_register_loopback_transport(
    const DropCatCoreHandle *handle,
    uint16_t port,
    uint8_t transport_kind,
    const char *peer_hint
);
int32_t dropcat_core_unregister_loopback_transport(
    const DropCatCoreHandle *handle,
    uint16_t port
);

// 同步读取指定设备的当前通道与所有已验证/缓存备选路径；rtt_ms < 0 表示未知延迟。
int32_t dropcat_core_peer_paths(
    const DropCatCoreHandle *handle,
    const char *device_id,
    void (*callback)(
        void *context,
        uint8_t transport_kind,
        const char *address,
        uint8_t verified,
        int32_t rtt_ms,
        uint8_t is_active
    ),
    void *context
);

// 手动切换已配对设备的联通方式（仅当前会话生效）；
// 成功返回 0；失败返回 -1 参数无效/未配对，-2 运行时未启动，-3 目标不可达，-4 握手未通过，-5 中继未连上或对端未上线。
int32_t dropcat_core_switch_peer_transport(
    const DropCatCoreHandle *handle,
    const char *device_id,
    uint8_t transport_kind,
    const char *ip_port
);

// 按严格优先级（AWDL > LAN > Relay）向在线设备触发自动优选升级；
// 返回 1 立即发起，0 跳过/延后（冷却、活跃传输、手动锁定或非高优先级），-1 参数无效，-2 运行时未启动。
int32_t dropcat_core_request_auto_upgrade(
    const DropCatCoreHandle *handle,
    const char *device_id,
    const char *ip_port
);

// 解除配对授权：立即断开在线会话并保留本地记录为未配对状态。
int32_t dropcat_core_unpair_device(
    const DropCatCoreHandle *handle,
    const char *device_id,
    uint64_t *out_sequence
);

// 消息方向与持久化状态码。
enum {
    DROPCAT_MSG_DIRECTION_INCOMING = 0,
    DROPCAT_MSG_DIRECTION_OUTGOING = 1,
};

enum {
    DROPCAT_MSG_STATUS_PENDING = 0,
    DROPCAT_MSG_STATUS_ACKNOWLEDGED = 1,
    DROPCAT_MSG_STATUS_FAILED = 2,
    DROPCAT_MSG_STATUS_UNKNOWN = 3,
    DROPCAT_MSG_STATUS_RECEIVED = 4,
};

// JSON 请求与响应。回调同步调用；响应指针仅在回调期间有效。
int32_t dropcat_core_group_request_json(
    const DropCatCoreHandle *handle,
    const char *request,
    void (*callback)(void *, const char *),
    void *context
);

// 向已认证在线设备发送经每连接 AEAD 二次加密的文字消息；离线设备拒绝发送并返回 -2。
int32_t dropcat_core_send_message(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *text,
    char *out_message_id_buf,
    size_t out_message_id_cap
);

// format: 0=纯文本，1=Markdown。
int32_t dropcat_core_send_message_with_format(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *text,
    uint8_t format,
    char *out_message_id_buf,
    size_t out_message_id_cap
);

// 对 Failed 或 Unknown 状态的出站消息沿用原 message_id 发起幂等重试。
int32_t dropcat_core_retry_message(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *message_id
);

// 撤回发送方自己的文本消息；未确认或对端不支持扩展帧时返回 -1。
int32_t dropcat_core_recall_message(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *message_id
);

// 发送本地内置或自定义表情包中的贴纸；格式：32 字节消息 ID（可空）。
int32_t dropcat_core_send_sticker(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *hash_hex,
    char *out_message_id_buf,
    size_t out_message_id_cap
);

// 以 JSON 数组同步回调当前内置与自定义表情包列表。
int32_t dropcat_core_sticker_packs_json(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *packs_json),
    void *context
);

// 从 zip（is_zip=1）或文件夹导入自定义表情包。
int32_t dropcat_core_import_sticker_pack(
    const DropCatCoreHandle *handle,
    const char *path,
    uint8_t is_zip
);

// 删除自定义表情包（内置包不可删除）。
int32_t dropcat_core_delete_sticker_pack(
    const DropCatCoreHandle *handle,
    const char *pack_id
);

// 将已缓存/内置贴纸加入指定自定义包，或新建表情包。
int32_t dropcat_core_add_sticker_to_pack(
    const DropCatCoreHandle *handle,
    const char *hash_hex,
    const char *pack_id,
    const char *pack_name,
    const char *title
);

// 读取某条贴纸消息的元数据与本地资源路径。
// pack_kind: 0=内置，1=自定义；asset_state: 0=缺失，1=等待原图，2=可用。
int32_t dropcat_core_sticker_message_info(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *message_id,
    void (*callback)(
        void *context,
        const char *hash,
        const char *mime,
        int64_t byte_size,
        uint8_t pack_kind,
        const char *pack_name,
        const char *title,
        uint8_t asset_state,
        const char *thumb_path,
        const char *original_path
    ),
    void *context
);

// 撤回/取消图片或文件；已完成普通文件或对端不支持扩展帧时返回 -1。
int32_t dropcat_core_recall_file(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *file_id
);

// 同步读取指定设备的历史文字消息列表（离线只读可用）；字符串指针仅在回调期间有效。
int32_t dropcat_core_messages(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    void (*callback)(
        void *context,
        const char *sender_id,
        const char *message_id,
        uint8_t direction,
        const char *text,
        uint8_t status,
        int64_t created_at_ms,
        int64_t recalled_at_ms,
        int64_t read_at_ms,
        uint8_t format,
        const char *markdown_json
    ),
    void *context,
    uint64_t *out_sequence
);

// 记录接收方已读到的最新入站时间线项；在线且对端支持扩展帧时立即发送已读回执。
int32_t dropcat_core_mark_conversation_read(
    const DropCatCoreHandle *handle,
    const char *peer_id
);

// 清除指定设备的本地消息与文件记录（不删除磁盘文件）。
int32_t dropcat_core_clear_history(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    uint64_t *out_sequence
);

// 清除未配对设备的会话：删除设备记录与全部聊天/文件历史（不删除磁盘文件），
// 清除后该设备不再出现在设备列表中。仍处于已配对状态时返回 -1。
int32_t dropcat_core_clear_session(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    uint64_t *out_sequence
);

// 文件发送专用错误码：经中继连接发送的文件达到或超过 200 MiB（209,715,200 字节）上限。
#define DROPCAT_SEND_FILES_ERR_RELAY_TOO_LARGE (-3)

// 文件传输状态码。
enum {
    DROPCAT_TRANSFER_PENDING = 0,
    DROPCAT_TRANSFER_ACCEPTED = 1,
    DROPCAT_TRANSFER_TRANSFERRING = 2,
    DROPCAT_TRANSFER_COMPLETED = 3,
    DROPCAT_TRANSFER_FAILED = 4,
    DROPCAT_TRANSFER_REJECTED = 5,
};

// 文件消息类型。
enum {
    DROPCAT_FILE_KIND_FILE = 0,
    DROPCAT_FILE_KIND_IMAGE = 1,
};

// 向已认证在线设备发送多文件接收请求；遇到目录、符号链接或不存在文件时整批拒绝。
int32_t dropcat_core_send_files(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *const *paths,
    size_t path_count,
    char *out_request_id_buf,
    size_t out_request_id_cap
);

// 发送图片消息；对端不支持扩展或图片超限时退回普通文件确认流程。
int32_t dropcat_core_send_images(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    const char *const *paths,
    size_t path_count,
    char *out_request_id_buf,
    size_t out_request_id_cap
);

// 同步读取待用户确认的入站文件请求列表。
int32_t dropcat_core_pending_file_offers(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *request_id,
        const char *peer_id,
        const char *peer_name,
        const char *file_id,
        const char *file_name,
        uint64_t file_size
    ),
    void *context
);

// 同意或拒绝整批文件接收请求。
int32_t dropcat_core_accept_file_offer(
    const DropCatCoreHandle *handle,
    const char *request_id,
    const char *save_dir
);
int32_t dropcat_core_reject_file_offer(
    const DropCatCoreHandle *handle,
    const char *request_id
);

// 合并时间线分页：消息与文件回调按页内顺序调用。
// mode: 0=最新，1=游标之前，2=游标之后；before_kind: 1=消息，2=文件。
int32_t dropcat_core_timeline_page(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    uint8_t mode,
    int64_t before_created_at,
    uint8_t before_kind,
    const char *before_id,
    size_t limit,
    void (*message_callback)(
        void *context,
        const char *sender_id,
        const char *message_id,
        uint8_t direction,
        const char *text,
        uint8_t status,
        int64_t created_at_ms,
        int64_t recalled_at_ms,
        int64_t read_at_ms,
        uint8_t format,
        const char *markdown_json
    ),
    void (*file_callback)(
        void *context,
        const char *file_id,
        const char *request_id,
        uint8_t direction,
        uint8_t kind,
        const char *file_name,
        uint64_t total_bytes,
        uint64_t transferred_bytes,
        uint8_t status,
        const char *local_path,
        const char *digest,
        const char *error,
        int64_t created_at_ms,
        int64_t recalled_at_ms,
        int64_t read_at_ms
    ),
    void *context,
    uint8_t *out_has_more,
    uint64_t *out_sequence
);

// 同步读取指定设备的文件传输记录与进度。
int32_t dropcat_core_files(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    void (*callback)(
        void *context,
        const char *file_id,
        const char *request_id,
        uint8_t direction,
        const char *file_name,
        uint64_t total_bytes,
        uint64_t transferred_bytes,
        uint8_t status,
        const char *local_path,
        const char *digest,
        const char *error,
        int64_t created_at_ms,
        uint8_t kind,
        int64_t recalled_at_ms,
        int64_t read_at_ms
    ),
    void *context,
    uint64_t *out_sequence
);

// 同步读取各设备最近一条消息/文件摘要、时间戳与入站条数（用于设备列表预览与未读红点）。
int32_t dropcat_core_conversation_summaries(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *device_id,
        const char *latest_preview,
        int64_t latest_timestamp_ms,
        uint8_t latest_is_incoming,
        uint64_t incoming_count
    ),
    void *context
);

// 设备头像：回调的 device_id 为 NULL 表示本机，数据仅在同步回调中有效。
uint64_t dropcat_core_device_avatar_revision(const DropCatCoreHandle *handle);
int32_t dropcat_core_device_avatars(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *device_id, const uint8_t *data, size_t len, uint8_t custom),
    void *context
);
int32_t dropcat_core_set_device_avatar(const DropCatCoreHandle *handle, const uint8_t *data, size_t len, uint8_t custom);

// 读取与保存持久化应用设置。
int32_t dropcat_core_settings(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *device_name,
        const char *download_directory,
        uint8_t pairing_notifications,
        uint8_t file_notifications,
        uint8_t message_notifications,
        uint8_t launch_at_login,
        uint8_t background_on_close,
        uint8_t file_transfer_prompt
    ),
    void *context
);

int32_t dropcat_core_save_settings(
    const DropCatCoreHandle *handle,
    const char *device_name,
    const char *download_directory,
    uint8_t pairing_notifications,
    uint8_t file_notifications,
    uint8_t message_notifications,
    uint8_t launch_at_login,
    uint8_t background_on_close,
    uint8_t file_transfer_prompt,
    uint64_t *out_sequence
);

// Relay 信令连接状态码（对应 Rust `RelayConnectionState`）。
#define DROPCAT_RELAY_STATE_DISABLED 0
#define DROPCAT_RELAY_STATE_NOT_CONFIGURED 1
#define DROPCAT_RELAY_STATE_CONNECTING 2
#define DROPCAT_RELAY_STATE_CONNECTED 3
#define DROPCAT_RELAY_STATE_UNREACHABLE 4
#define DROPCAT_RELAY_STATE_TLS_ERROR 5
#define DROPCAT_RELAY_STATE_VERSION_MISMATCH 6
#define DROPCAT_RELAY_STATE_RATE_LIMITED 7
#define DROPCAT_RELAY_STATE_INVALID_URL 8
#define DROPCAT_RELAY_STATE_STOPPED 9

// Relay 一次性连接测试结果码（对应 Rust `RelayTestResult`）。
#define DROPCAT_RELAY_TEST_OK 0
#define DROPCAT_RELAY_TEST_UNREACHABLE 1
#define DROPCAT_RELAY_TEST_TLS_ERROR 2
#define DROPCAT_RELAY_TEST_VERSION_MISMATCH 3
#define DROPCAT_RELAY_TEST_INVALID_URL 4
#define DROPCAT_RELAY_TEST_RATE_LIMITED 5
#define DROPCAT_RELAY_TEST_PROTOCOL_ERROR 6

int32_t dropcat_core_get_relay_settings(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, uint8_t relay_enabled, const char *relay_url),
    void *context
);

int32_t dropcat_core_save_relay_settings(
    const DropCatCoreHandle *handle,
    uint8_t relay_enabled,
    const char *relay_url,
    uint64_t *out_sequence
);

int32_t dropcat_core_get_device_relay_settings(
    const DropCatCoreHandle *handle,
    uint8_t *out_enabled,
    uint8_t *out_intro_seen
);

// enabled: -1 preserves the stored choice; 0 disables; 1 enables.
int32_t dropcat_core_update_device_relay_settings(
    const DropCatCoreHandle *handle,
    int8_t enabled,
    uint8_t mark_intro_seen,
    uint64_t *out_sequence
);

int32_t dropcat_core_relay_status(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        uint8_t state_code,
        uint8_t enabled,
        uint8_t online,
        uint64_t used_bytes_today,
        uint64_t daily_budget_bytes,
        uint32_t matched_peers,
        const char *last_error
    ),
    void *context
);

int32_t dropcat_core_relay_candidates(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *device_id,
        const char *did_prefix,
        const char *kind,
        const char *addr
    ),
    void *context
);

// 枚举同一 Relay 上同样处于配对模式的设备前缀（仅 16 位前缀，未授信输入）。
int32_t dropcat_core_relay_pairing_peers(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *did_prefix),
    void *context
);

// 与 dropcat_core_relay_pairing_peers 相同，但额外下发配对设备的广播展示名称（可为 NULL）。
int32_t dropcat_core_relay_pairing_peers_named(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *did_prefix, const char *display_name),
    void *context
);

// 经 Relay 向配对模式候选（16 位前缀）发起首次配对。
// 返回 0 已发起，-1 参数无效/未处于配对模式/目标不在候选列表，-2 中继未连接。
int32_t dropcat_core_connect_pairing_via_relay(
    const DropCatCoreHandle *handle,
    const char *did_prefix
);

// 服务端是否支持中继配对（已连接 v2 Relay）；未启动网络或旧服务端写 0。
int32_t dropcat_core_relay_pairing_support(
    const DropCatCoreHandle *handle,
    uint8_t *out_available
);

int32_t dropcat_core_test_relay_connection(
    const char *relay_url,
    void (*callback)(void *context, uint8_t result_code, const char *detail),
    void *context
);

// 初始化诊断日志文件并写入脱敏日志（level: 0=DEBUG, 1=INFO, 2=WARN, 3=ERROR）。
int32_t dropcat_core_init_log(const char *path);
int32_t dropcat_core_write_log(uint8_t level, const char *tag, const char *message);

// v2 会话摘要：包含运行时基于持久化已读水位计算的权威 unread_count。
int32_t dropcat_core_conversation_summaries_v2(
    const DropCatCoreHandle *handle,
    void (*callback)(
        void *context,
        const char *device_id,
        const char *latest_preview,
        int64_t latest_timestamp_ms,
        uint8_t latest_is_incoming,
        uint64_t incoming_count,
        uint64_t unread_count
    ),
    void *context
);

// 按精确游标单调推进已读水位（item_id 为 NULL 时退回最新入站项；kind: 1=message, 2=file）。
int32_t dropcat_core_mark_conversation_read_cursor(
    const DropCatCoreHandle *handle,
    const char *peer_id,
    int64_t created_at_ms,
    uint8_t kind,
    const char *item_id
);

// 动态 Web 模式宿主状态、发现候选与启停/证书/唤起/撤销接口。
int32_t dropcat_core_web_set_host_state(
    const DropCatCoreHandle *handle,
    const char *static_dir,
    const char *data_dir,
    const char *download_dir,
    const char *log_path,
    const char *identity_json
);

int32_t dropcat_core_web_set_discovered_candidates(
    const DropCatCoreHandle *handle,
    const char *candidates_json
);

int32_t dropcat_core_get_web_settings(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *json_str),
    void *context
);

int32_t dropcat_core_web_apply_config(
    const DropCatCoreHandle *handle,
    uint8_t enabled,
    uint16_t port,
    const char *tls_mode,
    const char *cert_path,
    const char *key_path,
    void (*callback)(void *context, const char *status_or_error),
    void *context
);

int32_t dropcat_core_web_status(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *status_json),
    void *context
);

int32_t dropcat_core_web_create_bootstrap_url(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *url_or_error),
    void *context
);

int32_t dropcat_core_web_revoke_sessions(const DropCatCoreHandle *handle);

int32_t dropcat_core_web_generate_self_signed_cert(
    const DropCatCoreHandle *handle,
    void (*callback)(void *context, const char *info_or_error),
    void *context
);

#endif
