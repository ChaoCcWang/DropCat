# DropCat Web 模式与 Runtime Core 演进架构设计方案

> 本文档整理 DropCat Web 模式（本地服务 + WebSocket + 复用 Windows 前端）及后续无界面后台 Runtime Core 演进的完整设计方案与全仓库改动点清单，作为立项评审与分期实施的基线文档。

---

## 1. 背景、目标与已确认决策

### 1.1 设计目标
- **浏览器只是当前客户端的另一张 UI**：浏览器不拥有设备身份、不打开独立数据库、不直接与对端设备建连；真实配对、加密传输、消息/群聊/文件收发与落盘全部留在运行中的客户端（以及后续的无界面后台 Runtime Core）。
- **完全复用现有 Windows 前端页面**：直接复用 `apps/windows/src/*` 的聊天、配对、群聊、时间线与样式代码，仅在入口层替换宿主适配器并补齐 Web 专属交互。
- **动态模块化、零空转开销**：Web 模块未启用时不监听端口、不启任务、不订阅事件，核心收发消息零转发开销；即使已启用，无已鉴权浏览器连接时也不订阅或缓存业务事件。
- **多端未读与状态强一致**：桌面窗口与所有浏览器标签页共用客户端（及后续 Runtime Core）维护的权威未读状态与持久化已读水位，断线重连后以服务端权威快照为准。
- **平滑演进到无界面 Runtime Core**：先将「命令分发、状态订阅、平台能力」从桌面 UI 宿主解耦，再把运行时抽为后台进程，同时支持 CLI、Web 与桌面端接入，WebSocket 协议保持不变。

### 1.2 已确认设计决策

| 编号 | 决策项 | 已确认方案 |
| :--- | :--- | :--- |
| D1 | 首期客户端范围 | **Windows + macOS 同步纳入一期**，两端共享同一套 Rust Web 模块与 Windows 前端构建产物。 |
| D2 | 绑定范围与端口策略 | 仅绑定本机回环 `127.0.0.1`，**默认端口 `47891`**，**支持动态修改**；端口冲突时明确报错不静默换端口。Web 页面由客户端或后续 CLI 唤起，**唤起时自动带入当前协议、端口与一次性启动码**。 |
| D3 | 浏览器会话鉴权 | 唤起时通过一次性短期启动码换取 **`HttpOnly; SameSite=Strict` 会话 Cookie**；本轮客户端运行期间刷新与重连免重登；客户端重启、关闭 Web 模式或手动撤销后立即失效。 |
| D4 | 老库单聊未读迁移 | 数据库迁移时，对缺失 `conversation_read_state` 的历史单聊，**按当前最新入站记录初始化已读水位**（历史旧消息视为已读，避免升级后瞬间出现大量历史未读），此后统一按持久化水位计算未读。 |
| D5 | 可选 WSS 证书策略 | 默认 `http://127.0.0.1:<port>` + 同源 `ws://`；可选开启 HTTPS/WSS，同时支持 **① 用户显式指定自定义 PEM 证书/私钥路径** 与 **② 一键生成本机自签证书**（独立密钥，不复用设备身份、不自动修改系统根证书信任库，由用户在浏览器手动信任）。 |

---

## 2. 总体架构与动态模块化设计

### 2.1 一期架构（客户端内嵌动态 Web 模块）

```mermaid
flowchart LR
    Browser["浏览器标签页\n(复用 Windows 前端)"] <-->|"同源 WS / WSS + HTTP 文件流"| WebMod["动态 Web 模块\n(crates/dropcat-web)"]
    WebMod <-->|"RuntimeController + 懒订阅"| Host["客户端宿主适配\n(Win AppState / macOS CoreBridge)"]
    NativeUI["桌面 UI\n(Tauri WebView / SwiftUI)"] <--> Host
    Host <--> Core["DropCat Core + Storage\n(LanRuntime / RelayRuntime / CoreService)"]
    Host <--> Platform["平台能力\n(Keychain/DPAPI, Bonjour/mDNS, macOS AWDL)"]
    Core <--> Peers["其他 DropCat 设备\n(mTLS 1.3 / AWDL / IPv6 / Relay)"]
```

### 2.2 动态加载与零无用转发设计
后端采用**进程内按需装配的可启停模块（`Option<WebServerHandle>`）**，不做平台脆弱的 `.dll`/`.dylib` 动态插件加载；前端在浏览器入口通过 ES Module 动态 `import()` 加载 WebSocket 适配器，Tauri 桌面入口不加载 Web 适配代码。

#### Web 模块四态生命周期与开销约束

| 状态 | 端口与任务 | 上游事件订阅 | 业务消息转发开销 |
| :--- | :--- | :--- | :--- |
| **1. 未启用（默认）** | 不绑定端口、不创建 HTTP/WS 服务实例、无后台任务 | 无订阅者（`subscriber_count == 0`） | **绝对零开销**：核心不构造、不序列化、不投递任何 Web 消息 |
| **2. 已启用，0 个网页连接** | 监听 `127.0.0.1:<port>`，仅响应静态资源与鉴权入口 | **未订阅业务事件**，也不为未来连接缓存历史事件 | **零业务转发开销** |
| **3. 已启用，≥1 个已鉴权 WS 连接** | 维护活跃 WS 连接表与心跳 | **首个连接建立时才向核心注册 1 条共享上游订阅**；多标签共享并按需扇出 | 仅在状态变更时推送轻量修订通知（非全量载荷），客户端拉取所需增量/快照 |
| **4. 停用 / 动态修改端口** | 停止接入新连接、关闭现有 WS（标准 Close Code）、释放监听端口与服务句柄；改端口则先释放旧句柄再绑定新端口 | **最后一个连接断开或模块停用时立即退订** | 恢复绝对零开销；不影响配对、收发消息与桌面通知 |

#### 核心不感知 Web 的解耦机制
- 在 `crates/dropcat-core` 中引入通用的轻量变更广播原语（例如基于 `AtomicU64` 修订号 + 仅在 `subscriber_count > 0` 时唤醒的条件变量/通道），`CoreService`、`LanRuntime`、`RelayRuntime` 以及宿主层（如发现候选变化、AWDL 状态变化）统一调用 `notify_change(ChangeTopic)`。
- 当 `subscriber_count == 0` 时，`notify_change` 仅执行一次无锁/原子序号递增，**不分配内存、不克隆 DTO、不序列化 JSON**。
- 网页重新打开或断线重连后，始终通过拉取**权威快照**恢复完整状态，不依赖核心保留离线消息队列。

---

## 3. 复用 Windows 前端与 Web 端专属交互

### 3.1 前端适配器边界
现有 `apps/windows/src/main.js:1712` 的 `mountApp(root, { invoke, listen, window, fetch })` 已具备清晰的依赖注入边界。拆分出平台抽象层 `PlatformHost`：

| 能力 | Tauri 桌面入口（保持现状） | Web 浏览器入口（新增 `web-host.js`） |
| :--- | :--- | :--- |
| 命令调用 (`invoke`) | `@tauri-apps/api/core` | WebSocket JSON-RPC 请求/响应 |
| 事件推送 (`listen`) | `@tauri-apps/api/event` | WebSocket 服务端推送事件 + 浏览器本地连接状态事件 |
| 图片/缩略图/贴纸加载 | `invoke` 返回 data URL 或 `load_viewer_image` | 同源鉴权 HTTP `GET /api/v1/media/...`（流式直出，避免大 Base64 撑爆 WS） |
| 选择/拖拽发送文件与图片 | `pick_files` / Tauri `dropcat-file-drop` 传本机路径 | `<input type="file">` + HTML5 Drag&Drop + Clipboard `paste` → HTTP 流式上传至客户端暂存区，再由客户端发起传输 |
| 文件下载/保存 | `accept_file_offer` 落盘到客户端下载目录 + `open_in_explorer` | `accept_file_offer` 仍由客户端落盘；Web 额外提供「下载到浏览器」(`GET /api/v1/files/{file_id}/download`)，**不暴露/不接受任意本机路径** |
| 图片预览 | Tauri 独立 `image-viewer` 窗口 (`open_image_viewer`) | 页内模态图片浏览器（直接复用 `mountImageViewer` 逻辑，`apps/windows/src/image-viewer.js:130`） |
| 外部链接打开 | `open_chat_url` / `open_release_url` | 浏览器 `window.open(..., '_blank', 'noopener,noreferrer')`（同样校验 `http:`/`https:`） |
| 原生专属操作 | `set_launch_at_login`、`pick_directory`、`open_in_explorer`、`set_window_layout_mode`、`download_and_open_update` | 通过 `capabilities` 能力矩阵在 Web 端自动隐藏或改为只读说明（不暴露越权接口） |

### 3.2 Web 端三大专属交互设计

#### (1) 与本地进程的连接状态（独立于「对端设备在线状态」）
- **状态机**：`connecting`（正在连接本地服务）→ `connected`（已连接）→ `reconnecting`（连接断开，指数退避重连，展示重试倒计时与「立即重试」按钮）→ `unavailable`（鉴权失效/Web 模式已关闭/服务不可达，引导回客户端或 CLI 重新唤起）。
- **UI 呈现**：顶栏常驻连接状态指示条/胶囊，明确文案区分「本地抛猫服务连接状态」与会话里的「对端设备在线状态」。
- **断线保护策略**：
  - 保留已渲染的聊天时间线、设备列表、输入框草稿与最后一次已知未读数（不清空页面、不闪烁归零）；
  - 禁用所有写操作入口（发送消息、发送文件/贴纸、发起/确认/拒绝配对、群管理、保存设置）；
  - 重连成功并完成权威快照同步后自动解锁，**绝不自动重放断线前未确认的写操作**。

#### (2) 独立的浏览器系统通知
- **权限与开关隔离**：
  - Web 设置区块提供独立开关「启用浏览器通知」（存储在浏览器 `localStorage`，不覆盖桌面端的 `message_notifications` / `file_notifications` / `pairing_notifications`）；
  - 仅在用户主动点击开启时在手势上下文内调用 `Notification.requestPermission()`（满足浏览器的 Secure Context 与手势要求，`http://127.0.0.1` 与 `https://127.0.0.1` 均属于浏览器 Secure Context）；
  - 权限被拒绝或浏览器不支持时，明确提示原因，页内提醒与标签页未读数仍正常工作。
- **防重复与免打扰**：
  - 若当前标签页处于前台可见且已聚焦（`!document.hidden && document.hasFocus()`）且正停留在目标会话/配对页，不弹系统通知；
  - 同一浏览器打开多个抛猫标签页时，通过 `BroadcastChannel('dropcat-web-tabs')`（降级 `localStorage` 锁）做通知去重，确保同一条事件（基于 `event_key`）只由单个协调标签弹一次通知；
  - 点击通知调用 `window.focus()` 并路由跳转到对应单聊/群聊、待确认配对或文件邀请；
  - **断线补齐不轰炸**：断线期间产生的新消息在重连后计入未读总数，不逐条补弹历史系统通知；
  - **端口变更提示**：修改 Web 端口会改变浏览器 Origin，导致浏览器重新要求授予通知权限，设置页在修改端口时给出明确说明。

#### (3) 浏览器标签页未读数与跨端强一致同步
- **标签标题格式**：
  - `total_unread == 0`：`抛猫`
  - `1 <= total_unread <= 99`：`({total_unread}) 抛猫`
  - `total_unread > 99`：`(99+) 抛猫`
  - 其中 `total_unread = 所有单聊未读之和 + 所有群聊未读之和`。
  - 断线期间保留断线前最后一次确认的 `total_unread`，不归零；重连同步完成后立即刷新为服务端最新值。
- **权威未读计算与已读水位同步（修复现有 Windows 前端基线局限）**：
  - 现状缺陷：`apps/windows/src/main.js:2414` 的 `syncUnreadFromDevices` 以页面首次打开时的 `incoming_count` 作为本地内存基线，无法在刷新网页、重连或跨桌面/浏览器切换时保持未读一致。
  - 新方案：
    1. **服务端（客户端 / Runtime Core）权威计算**：
       - 单聊未读数基于 `history.sqlite` 中持久化的 `conversation_read_state` 水位（`(last_read_created_at, last_read_kind, last_read_id)`），统计该水位之后未撤回的 `direction='incoming'` 消息与文件条数；
       - 群聊未读数继续复用 `group_read_state` 与 `group_unread_and_backfill_counts`（`crates/dropcat-storage/src/groups.rs:2099`）；
       - 快照与摘要返回每个单聊 `unread_count`、每个群聊 `unread` 以及权威 `total_unread`。
    2. **精确位置标记已读（防竞态吞新消息）**：
       - 界面标记已读时**上报当前实际看到并渲染的最新入站条目游标**（`cursor = { created_at_ms, kind, id }`，群聊为 `through` HLC + `seen`），而不是盲目把整个会话清零；
       - 服务端仅在提交水位严格大于已存水位时单调推进 `conversation_read_state` / `group_read_state`，推进后递增核心修订号并广播 `state_changed(topic="unread")`；
       - 因此在用户查看过程中刚到达但尚未展示的新消息不会被误清，且任一端（桌面或任一 Web 标签）读过，其余所有界面立即同步消红点并更新标签标题。
    3. **重连无竞态同步顺序**：
       - 建立 WS 连接后，服务端立即下发 `hello`（包含 `instance_id`、`revision`、`capabilities`）；
       - 客户端先进入订阅态缓冲后续推送的 `state_changed`，紧接着请求完整 `app_snapshot` + `devices_snapshot` + `groups`（或统一 `unread_summary`），拿到快照对应的 `revision_snap` 后全量替换本地未读状态，再重放/合并 `revision > revision_snap` 的变更通知。
       - 实例重启（`instance_id` 变化）或修订号出现缺口时，强制触发全量快照重同步。

---

## 4. 本地 Web 服务、安全与协议设计

### 4.1 端口管理与客户端/CLI 唤起流程
1. 配置持久化字段（存于现有设置存储，见第 5 节）：
   - `web_enabled: bool`（默认 `false`）
   - `web_port: u16`（默认 `47891`，合法范围 `1024..=65535`）
   - `web_tls_mode: "off" | "custom_pem" | "self_signed"`（默认 `"off"`）
   - `web_tls_cert_path: Option<String>` / `web_tls_key_path: Option<String>`
2. 动态修改端口：
   - 用户在桌面设置或 CLI 修改端口时，校验端口合法性并尝试先试绑定新端口 `127.0.0.1:<new_port>`（或先停旧服务再绑新端口，失败则回滚旧端口并向用户明确报错，不静默换随机端口）。
3. 唤起浏览器自动带入端口与启动码：
   - 客户端点击「在浏览器中打开」或 CLI 执行 `dropcat web open` 时，向本地 Web 模块申请一个 **32 字节随机、一次性、30 秒过期**的 `bootstrap_token`；
   - 自动拼装当前实际生效的 URL：`{http|https}://127.0.0.1:{active_port}/#bootstrap={token}` 并唤起系统默认浏览器（CLI 无桌面环境时可输出 URL 供用户复制）；
   - 使用 URL fragment (`#...`) 而非 query string (`?...`)，防止启动码出现在 HTTP 请求行、服务端日志或 `Referer` 头中；
   - 前端 `web-host.js` 启动时读取 fragment 中的 `bootstrap`，立即调用 `history.replaceState(null, '', '/')` 擦除地址栏，随后同源 `POST /api/v1/auth/exchange` 换取 `Set-Cookie: dropcat_web_sid=...; HttpOnly; SameSite=Strict; Path=/`（HTTPS 下追加 `Secure`）。

### 4.2 本机安全边界
- **严格回环监听**：只绑定 `127.0.0.1`（不绑定 `0.0.0.0`），避免局域网陌生主机扫描访问。
- **防 DNS Rebinding 与跨站 WebSocket 劫持（CSWSH）**：
  - 所有 HTTP 与 WS 升级请求强制校验 `Host` 必须严格匹配 `127.0.0.1:<active_port>`（或明确允许的 `localhost:<active_port>`）；
  - WS 升级请求与写类 HTTP 请求强制校验 `Origin` 必须严格等于当前服务同源 `{http|https}://127.0.0.1:<active_port>`，拒绝缺失或不匹配的 `Origin`；
  - 静态资源响应附带严格 CSP（`default-src 'self'; connect-src 'self' ws://127.0.0.1:<port> wss://127.0.0.1:<port>; frame-ancestors 'none'`），禁止被其他页面 `iframe` 嵌入。
- **会话与撤销**：
  - 会话表仅存内存，客户端进程重启或关闭 Web 模式自动清空；
  - 客户端设置与 CLI 提供「撤销所有 Web 会话」按钮/命令，立即使全部已签发 Cookie 失效并断开现有 WS 连接。
- **文件访问白名单隔离**：
  - Web 端**绝不接受前端传入任意本机文件路径**（如禁止 Web 直接调用带 `path` 参数的 `image_thumbnail`/`load_viewer_image`/`open_in_explorer`/`send_files`）；
  - 下载/预览只能通过服务端已入库的受控 ID（`file_id`、`sticker_hash`、`avatar_id`）访问；
  - 浏览器上传发送的文件/粘贴图片先通过 `POST /api/v1/uploads` 写入客户端受控临时目录（带单文件大小校验与发送完成后清理），返回不透明的 `upload_id`，再通过 WS 命令提交 `upload_id` 触发 `LanRuntime::send_files` / `send_images` / 群聊 `Share`。

### 4.3 可选 HTTPS / WSS 证书方案
- **模式 A：`custom_pem`（自定义 PEM 证书）**
  - 用户在设置或 CLI 指定证书链 `.pem` 与私钥 `.pem` 路径（例如通过 `mkcert 127.0.0.1 localhost ::1` 生成，浏览器天然绿锁无警告）；
  - 启用前校验文件存在、私钥与证书匹配、未过期、SAN 覆盖 `127.0.0.1` 或 `localhost`，错误给出具体中文提示。
- **模式 B：`self_signed`（一键生成本机自签证书）**
  - 复用 `crates/dropcat-core` 已有依赖 `rcgen` + `rustls`（`crates/dropcat-core/Cargo.toml:25-26`）生成独立 ECDSA P-256 证书与私钥，SAN 包含 `127.0.0.1`、`localhost`、`::1`；
  - 证书与私钥独立存放于数据目录下的 `web-tls/` 子目录（私钥文件权限 `0600` / Windows 当前用户 ACL），**与 `DeviceIdentityStore` / `identity.dpapi` / Keychain 设备身份严格隔离**；
  - 绝不静默向操作系统根证书库安装 CA；界面展示证书指纹、导出路径与浏览器首次信任说明。
- 说明：本地 Web 的 WS/WSS 仅保护浏览器 ↔ 本机客户端回环通信，**不影响设备间的 mTLS 1.3 + AEAD 端到端加密传输**。

### 4.4 WebSocket 与 HTTP 接口契约

#### HTTP 端点（全部同源）
| 端点 | 方法 | 鉴权 | 用途 |
| :--- | :--- | :--- | :--- |
| `/` 与静态资源 (`/assets/*`, `/index.html`) | `GET` | 公开（仅同机回环 + `Host` 校验） | 提供构建好的 Windows 前端静态产物 |
| `/api/v1/auth/exchange` | `POST` | 一次性 `bootstrap_token` | 校验并消费启动码，下发 `HttpOnly` 会话 Cookie |
| `/api/v1/auth/logout` | `POST` | 会话 Cookie + 同源校验 | 注销当前浏览器会话 |
| `/api/v1/ws` | `GET` (Upgrade) | 会话 Cookie + `Host`/`Origin` 校验 | 建立 WebSocket 双向通道 |
| `/api/v1/uploads` | `POST` | 会话 Cookie + 同源校验 | 流式上传浏览器选择/拖入/粘贴的文件或图片至客户端暂存区，返回 `upload_id` |
| `/api/v1/files/{file_id}/download` | `GET` | 会话 Cookie | 流式下载已接收落盘的文件（`Content-Disposition: attachment`） |
| `/api/v1/media/file/{file_id}?thumb=1` | `GET` | 会话 Cookie | 加载聊天图片原图或缩略图（受控 ID，禁止任意路径） |
| `/api/v1/media/sticker/{hash}?kind=thumb\|original` | `GET` | 会话 Cookie | 加载贴纸缩略图或原图（保留 GIF 动画且不改原件） |
| `/api/v1/media/avatar/{device_id\|local}` | `GET` | 会话 Cookie | 加载设备头像 |

#### WebSocket 协议信封（JSON，首期版本 `v = 1`）
- **连接握手（服务端主动推送）**：
  ```json
  {
    "v": 1,
    "type": "hello",
    "instance_id": "uuid-per-process-run",
    "revision": 128,
    "capabilities": {
      "native_file_picker": false,
      "open_in_explorer": false,
      "launch_at_login": false,
      "window_layout": false,
      "browser_upload": true,
      "browser_notifications": true
    }
  }
  ```
- **请求 / 响应（客户端 → 服务端 → 客户端）**：
  ```json
  // Request
  { "v": 1, "type": "req", "id": "req-42", "method": "send_message", "params": { "peer_id": "...", "text": "hello", "format": "plain" } }
  // Response (OK)
  { "v": 1, "type": "res", "id": "req-42", "ok": true, "result": "msg-hex-id", "revision": 129 }
  // Response (Error)
  { "v": 1, "type": "res", "id": "req-42", "ok": false, "error": { "code": "peer_offline", "message": "对方当前离线或未完成认证，无法发送消息。" } }
  ```
- **变更推送（服务端 → 客户端，仅在有订阅者时产生）**：
  ```json
  {
    "v": 1,
    "type": "event",
    "event": "state_changed",
    "instance_id": "uuid-per-process-run",
    "revision": 130,
    "topics": ["unread", "devices", "pairing", "discovery", "files", "groups", "relay"]
  }
  ```
- **心跳保活**：每 15 秒 WebSocket Ping/Pong（应用层超时 30 秒判定断线并触发浏览器端 `reconnecting` 状态机）。
- **核心支持方法清单**（与现有 Windows Tauri 命令语义对齐，去除任意路径与原生窗口命令）：
  - 状态与设置：`core_status`、`app_snapshot`、`devices_snapshot`、`unread_summary`、`device_avatars`、`get_settings`、`save_settings`、`get_device_relay_settings`、`update_device_relay_settings`、`test_relay_connection`、`network_addresses`、`system_hostname`
  - 设备与传输：`update_device_note`、`set_device_pinned`、`unpair_device`、`connect_paired`、`peer_paths`、`switch_peer_transport`、`reset_device_avatar`、`upload_device_avatar`（通过 `upload_id`）
  - 配对与发现：`enter_pairing_mode`、`exit_pairing_mode`、`discovery_scan_plan`、`discovered_candidates`、`connect_pairing`、`connect_pairing_via_relay`、`connect_pairing_via_device_relay`、`confirm_pairing`（强制带 `attempt_id`）、`reject_pairing`（强制带 `attempt_id`）、`clear_pairing`
  - 单聊与文件：`timeline_page`、`messages_list`、`files_list`、`mark_conversation_read`（带精确游标 `cursor`）、`send_message`、`retry_message`、`recall_message`、`recall_file`、`clear_history`、`clear_session`、`send_uploaded_files`、`send_uploaded_images`、`accept_file_offer`（不传任意目录，使用客户端有效下载目录）、`reject_file_offer`
  - 贴纸：`sticker_packs`、`send_sticker`、`delete_sticker_pack`、`import_uploaded_sticker_pack`、`add_uploaded_sticker_to_pack`
  - 群聊：`group_request`（复用 `dropcat_core::service::GroupRequest`，其中 `Share` 支持 `upload_id`，`Download` 落盘到受控下载目录并返回可下载的 `file_id`）

---

## 5. 全仓库改动点扫描清单

> 以下清单基于当前代码库实际扫描结果，按架构层级列出全部涉及改动或新增的文件与具体变更职责。

### 5.1 存储层（`crates/dropcat-storage`）

| 文件 | 现有锚点 | 改动点 |
| :--- | :--- | :--- |
| `crates/dropcat-storage/src/lib.rs` | `SCHEMA_VERSION` / `HISTORY_SCHEMA_VERSION = 12` (`:22-25`)、`ReadState` (`:282`)、`set_read_state` (`:997`)、`incoming_count` (`:1153`)、`settings()` / `save_settings()` (`:1306-1360`)、`settings` DDL (`:2301`, `:2365`) | 1. **新增单聊权威未读查询**：新增 `unread_count(conversation_id)`，依据 `conversation_read_state` 水位 `(last_read_created_at, last_read_kind, last_read_id)` 统计之后未撤回的 `direction='incoming'` 消息与文件总数；保留 `incoming_count` 仅作兼容过渡或清理。<br>2. **单调推进已读水位**：`set_read_state` 升级为单调更新（或新增 `advance_read_state`），防止多标签/桌面并发上报旧游标把已读水位回退。<br>3. **老库迁移（D4）**：升级 `HISTORY_SCHEMA_VERSION`（12 → 13），迁移时：<br>   - 为历史 `history.sqlite` 中存在入站消息/文件但缺失 `conversation_read_state` 记录的会话，按当前最新入站时间线条目补齐初始已读水位；<br>   - 在 `settings` 表新增 Web 模式配置列：`web_enabled`（默认 0）、`web_port`（默认 47891）、`web_tls_mode`（默认 `'off'`）、`web_tls_cert_path`、`web_tls_key_path`。 |
| `crates/dropcat-storage/src/groups.rs` | `group_read_state` (`:133`)、`group_unread_and_backfill_counts` (`:2099`) | 复用现有单调 `MAX(...)` 已读水位与未读计数；补充聚合查询或供 `CoreService` 直接汇总全部活跃群聊未读数，确保 `total_unread` 单聊 + 群聊口径一致。 |
| `crates/dropcat-storage/src/tests.rs` | schema 迁移与 `conversation_read_state` 测试 (`:1841`) | 新增迁移测试：验证 v12 → v13 老库历史单聊未读归零初始化、新到消息准确计未读、撤回消息自动扣减未读、旧游标不回退水位，以及 Web 设置持久化读写。 |

### 5.2 共享核心层（`crates/dropcat-core`）

| 文件 | 现有锚点 | 改动点 |
| :--- | :--- | :--- |
| `crates/dropcat-core/src/service.rs` | `ConversationSummary` (`:215`)、`ServiceState::record_change` (`:280`)、`CoreService` (`:325`)、`mark_conversation_read` (`:1344`)、`conversation_summaries` (`:1945`)、`DropCatCoreHandle` / C ABI (`:2605-2990`) | 1. **权威未读输出**：`ConversationSummary` 新增 `unread_count: u64`（由 `storage.unread_count` 计算）；新增 `unread_summary()` 汇总单聊明细、群聊明细与 `total_unread`。<br>2. **按指定游标标记已读**：`mark_conversation_read` 支持传入可选 `cursor`（实际读到的最新入站项），更新后调用 `record_change()` 递增事件序号并通知订阅者（当前实现未递增事件序号，需补齐以便跨端同步）。<br>3. **懒订阅变更通知原语**：在 `CoreService` 引入轻量 `ChangeHub`（`AtomicU64` revision + `subscriber_count: AtomicUsize` + 仅当有订阅者时触发通知回调/信号），无订阅者时零分配零转发。<br>4. **macOS FFI 扩展**：视 Web 服务挂载方式导出 `unread_count` 字段、游标版 `mark_conversation_read` 以及嵌入式 Web 服务的启停/状态/换码 C ABI 接口（同步 `apps/macos/DropCat/DropCatCore.h`）。 |
| `crates/dropcat-core/src/lan_runtime.rs` | `active_pairing_snapshot` (`:1427`)、`mark_conversation_read` (`:2576`)、`send_files` (`:2722`)、`send_images` (`:2731`)、`pending_file_offers` (`:2896`)、`accept_file_offer` (`:2923`) | 1. `mark_conversation_read` 透传精确游标，仅在水位前进时落盘并发送已读回执。<br>2. 配对阶段变更（`active_pairing`）、在线设备列表/通道切换、待确认文件请求变更、传输进度节流更新时统一触发 `ChangeHub` 通知（解决现有仅靠 `service` 序号轮询遗漏配对与发现变化的问题）。 |
| `crates/dropcat-core/src/relay_runtime.rs` | `status_snapshot` (`:910`) | 中继在线状态、中继配对候选变化时触发 `ChangeHub`（`topic = "relay"`），避免 Web 端盲轮询。 |

### 5.3 新增独立动态 Web 模块（建议新增 `crates/dropcat-web`）

| 新增模块 / 文件 | 职责说明 |
| :--- | :--- |
| `crates/dropcat-web/Cargo.toml` | 独立 Rust crate，供 Windows (`apps/windows/src-tauri`)、macOS (`crates/dropcat-core` staticlib 或独立接入) 与未来 headless `dropcat-daemon` 共用；复用 `rustls`、`rcgen`、`tungstenite`/`tokio-tungstenite` 或轻量 HTTP+WS 栈（保持交叉编译兼容 macOS universal + Windows xwin，不引入额外 OpenSSL 依赖）。 |
| `crates/dropcat-web/src/backend.rs` | 定义宿主无关的 `WebRuntimeBackend` trait（抽象快照、设备、配对、发现、单聊、群聊、文件/媒体受控读取、设置、变更订阅与上传暂存），隔离 Windows `AppState`、macOS `CoreBridge` 与未来 `RuntimeCore` 差异。 |
| `crates/dropcat-web/src/server.rs` | 动态 `WebServerModule` 生命周期管理：`start(config)` / `stop()` / `reconfigure_port_or_tls(config)` / `status()` / `create_bootstrap_url()` / `revoke_all_sessions()`；实现四态懒订阅（0 连接不订阅上游，首连订阅、末断退订）。 |
| `crates/dropcat-web/src/auth.rs` | 一次性短期 `bootstrap_token` 生成与消费、内存态会话 Cookie 管理、`Host` 与 `Origin` 严格校验、CSWSH/DNS Rebinding 防护。 |
| `crates/dropcat-web/src/tls.rs` | HTTPS/WSS 证书加载与校验（`custom_pem` 校验 SAN/过期/密钥匹配）+ 一键生成独立自签证书（`rcgen`，存储至 `data_dir/web-tls/`，展示指纹）。 |
| `crates/dropcat-web/src/ws_rpc.rs` | `v=1` JSON-RPC 路由、心跳 Ping/Pong、`hello` 握手、`state_changed` 主题合并与限频推送（如传输进度 250ms 合并）。 |
| `crates/dropcat-web/src/http_files.rs` | 静态前端资产托管（带严格 CSP）、受控上传暂存区（`POST /api/v1/uploads` + 大小限制 + 超时/发送后自动清理）、受控 ID 媒体与文件下载流接口。 |
| `crates/dropcat-web/tests/*` | 协议与安全集成测试：零连接零订阅验证、启停与动态改端口、非法 `Host`/`Origin` 拒绝、启动码一次性失效与会话撤销、WSS 自签与自定义 PEM 握手、WS 断线重连未读同步。 |

### 5.4 共享前端（`apps/windows/src/*`，同时服务 Tauri 与 Web）

| 文件 | 现有锚点 | 改动点 |
| :--- | :--- | :--- |
| `apps/windows/src/main.js` | `mountApp` (`:1712`)、`applyWindowLayout` (`:1872`)、`sendSystemNotification` (`:2332`)、`mainWindowActivityChanged` (`:2391`)、`syncUnreadFromDevices` (`:2414`)、`scheduleStateRefresh` (`:2597`)、`refreshGroups` (`:2722`)、桌面专属命令调用 (`:3096`, `:3208`, `:3602`, `:3660`, `:3717`, `:3749`, `:3775`, `:4200`)、底部自动挂载 (`:4596-4603`) | 1. **抽离宿主入口**：`mountApp` 接收 `host`（含 `mode: 'tauri' | 'web'`、`capabilities`、`connectionState`、`notify`、`pickAndUploadFiles`、`openExternalUrl`、`mediaUrl` 等），不再硬编码判断 `hostWindow.__TAURI_INTERNALS__`。<br>2. **统一权威未读**：废弃前端本地基线推算（`readIncoming` / `syncUnreadFromDevices` 改为直接消费后端返回的 `device.unread_count` 与 `group.unread`），`markActiveChatRead` 上报实际渲染的最新入站条目游标。<br>3. **标签页未读标题**：在 Web 模式下根据 `total_unread` 实时更新 `document.title`（`抛猫` / `(N) 抛猫` / `(99+) 抛猫`），断线保持最后确认值。<br>4. **本地进程连接状态栏**：新增顶栏连接状态 UI、断线禁用写操作、重连后按「先订阅再拉快照」刷新状态且不自动重放写请求。<br>5. **独立浏览器系统通知**：Web 设置区新增独立通知开关与权限状态引导；多标签通过 `BroadcastChannel` 去重；断线补齐不补弹历史通知。<br>6. **按 `capabilities` 隐藏原生操作**：Web 下隐藏开机启动、下载目录选择器、打开资源管理器、桌面窗口布局缩放、原生安装包自更新；文件选择/拖拽/粘贴走浏览器上传流；外部链接走安全新标签打开；图片查看改用页内模态复用 `mountImageViewer`。<br>7. **动态加载 Web 适配器**：入口脚本检测非 Tauri 环境时 `await import('./web-host.js')`，Tauri 桌面启动不加载任何 WS/浏览器上传模块。 |
| `apps/windows/src/web-host.js`（新增） | 新增文件 | 实现 Web 端 `invoke` / `listen` / `fetch` / `uploads` / `mediaUrl`：读取并擦除 `#bootstrap=`、换取 Cookie、管理 WS 生命周期与指数退避重连、心跳检测、`BroadcastChannel` 通知去重、浏览器 Notification 封装。 |
| `apps/windows/src/image-viewer.js` | `mountImageViewer` (`:130`)、`load_viewer_image` (`:455`, `:500`)、`open_in_explorer` (`:559`) | 支持在 Web 端以页内模态层挂载（而非新开 Tauri 窗口），图片加载支持受控 HTTP 媒体 URL，隐藏 `open_in_explorer` 改为浏览器「下载原图」。 |
| `apps/windows/src/style.css` | 顶栏、设置页、图片预览样式 | 新增本地服务连接状态栏样式、断线只读提示条、Web 通知权限状态块、页内图片预览模态样式。 |
| `apps/windows/src/boot.js` & `apps/windows/index.html` | 启动兜底卡片 (`apps/windows/src/boot.js`) | 区分桌面加载失败与 Web 会话过期/服务不可达的引导文案。 |
| `apps/windows/vite.config.js` & `apps/windows/package.json` | 构建脚本与 Vite 配置 | 确认构建产物同时满足 Tauri `frontendDist` 与 `crates/dropcat-web` 静态资产嵌入（保留代码分割，使 `web-host.js` 在 Tauri 端按需不加载）。 |
| `apps/windows/test/shell.test.mjs` | 现有前端测试 (`:600`) | 补充 Web 模式单测：连接状态切换与断线禁用写操作、重连同步权威未读与标签标题 `(N) 抛猫`、多标签通知去重、独立浏览器通知权限拒绝降级、原生能力裁剪。 |

### 5.5 Windows 客户端宿主（`apps/windows/src-tauri`）

| 文件 | 现有锚点 | 改动点 |
| :--- | :--- | :--- |
| `apps/windows/src-tauri/Cargo.toml` | `[dependencies]` | 依赖 `dropcat-web = { path = "../../../crates/dropcat-web" }`。 |
| `apps/windows/src-tauri/src/state.rs` | `AppState` (`:473`)、`AppSnapshotDto` (`:224`)、`DeviceDto` (`:249`)、`SettingsDto` (`:361`)、`shutdown` (`:654`)、`app_snapshot` (`:679`)、`devices_snapshot` (`:869`)、`mark_conversation_read` (`:1287`) | 1. `AppState` 持有动态可选 `web_server: Mutex<Option<WebServerHandle>>`（未启用为 `None`）。<br>2. 为 `Arc<AppState>` 实现 `WebRuntimeBackend` trait（直接复用 `service`、`runtime`、`relay`、`discovery`）。<br>3. `DeviceDto` 新增 `unread_count`、`AppSnapshotDto` 新增 `total_unread` 与 `web_status`（运行状态、实际协议/端口、活跃连接数、证书状态、错误信息）。<br>4. `SettingsDto` 增加 Web 配置项；保存设置时若开关/端口/TLS 变化，热启停或安全切换 Web 模块。<br>5. `discovery` 候选变更时通知 `ChangeHub`（修复当前仅按候选数量变化通知的漏洞）。<br>6. `shutdown()` 中先停止 `web_server` 再停 `relay` 与 `runtime`。 |
| `apps/windows/src-tauri/src/main.rs` | `tauri::generate_handler!` (`:1290`)、后台事件轮询线程 (`:1461-1482`)、托盘菜单 (`:1380+`)、窗口关闭处理 (`:1495-1515`) | 1. 新增 Tauri 命令：`get_web_status`、`set_web_enabled`、`update_web_config`、`generate_web_self_signed_cert`、`open_web_in_browser`（生成一次性启动码并唤起默认浏览器）、`revoke_web_sessions`。<br>2. 托盘菜单可选增加「在浏览器中打开抛猫」（Web 启用时显示）。<br>3. 将 250ms 轮询线程演进为订阅 `ChangeHub`（含配对/发现/未读/文件事件），统一桌面与 Web 的状态同步驱动。<br>4. 设置页（`apps/windows/src/main.js` 桌面端）新增「Web 模式」管理卡片（开关、端口动态修改、HTTP/WS vs HTTPS/WSS 证书配置/一键自签、当前状态、打开浏览器、撤销会话）。 |
| `apps/windows/src-tauri/tauri.conf.json` | `app.security.csp` | 确认桌面端 CSP 不放松；Web 静态产物由 `apps/windows/dist` 在编译或打包阶段提供给 `dropcat-web`。 |

### 5.6 macOS 客户端宿主（`apps/macos`）

| 文件 | 现有锚点 | 改动点 |
| :--- | :--- | :--- |
| `apps/macos/DropCat/CoreBridge.swift` | `SerialCoreHandle` (`:1636-2650`)、`CoreBridge` (`:2660`)、`syncRuntimeSnapshot` (`:3348-3470`)、`enterPairingMode` (`:2600`) | 1. **统一权威未读**：`DeviceConversationSummary` 消费核心返回的 `unreadCount` 与精确游标版 `markConversationRead`，保证 macOS 原生窗口与浏览器标签未读完全一致。<br>2. **桥接平台专属能力给 Web 模块**：将 macOS 原生的 `LanDiscoveryBrowser`（Bonjour 候选）、`AwdlTransportController`（AWDL 发现与地址改写/连接）及 `enterPairingMode` 封装成回调提供给 Rust 侧 `WebRuntimeBackend`，确保网页在 macOS 上同样可触发 Bonjour/AWDL 配对与重连。<br>3. **管理动态 Web 模块生命周期**：暴露 `@Published var webModeStatus` 及启停、动态改端口、配置自定义 PEM / 一键生成自签证书、生成唤起 URL 并用 `NSWorkspace.shared.open(...)` 打开浏览器、撤销 Web 会话等方法；在 `stop()` 中同步关闭 Web 服务。 |
| `apps/macos/DropCat/DropCatCore.h` | Rust C ABI 头文件 | 新增权威未读字段、游标版已读接口及动态 Web 模块生命周期/回调注册 C ABI 声明。 |
| `apps/macos/DropCat/RootView.swift` | `SettingsView` (`:6230`) | 在 macOS 原生设置页新增「Web 模式」分区：启用开关、端口动态修改（默认 47891）、HTTPS/WSS 证书配置（自定义 PEM 路径选择 + 一键生成自签证书与指纹展示）、「在浏览器中打开」、「撤销所有 Web 会话」以及错误/状态提示。 |
| `apps/macos/DropCat/DropCatApp.swift` | `applicationShouldTerminateAfterLastWindowClosed` (`:38`)、`applicationWillTerminate` (`:49`)、`MenuBarExtra` (`:791`) | 1. 菜单栏 `DropCatMenuBarContent` 增加「在浏览器中打开」入口（Web 启用时显示）。<br>2. 关闭主窗口且 Web 模式启用时，若 `backgroundOnClose` 为开启则保持后台运行（与现有策略一致），退出应用时在 `applicationWillTerminate` 干净停掉 Web 服务。 |
| `apps/macos/project.yml` & `apps/macos/Makefile` | `preBuildScripts` (`project.yml:55`)、`resources` (`project.yml:16`)、`Makefile` (`:13-85`) | 构建 macOS App 时新增前端静态资源构建步骤（`npm --prefix ../../apps/windows ci && npm --prefix ../../apps/windows run build`），并将 `apps/windows/dist` 复制到 `DropCat.app/Contents/Resources/web-ui`（或静态嵌入），供 macOS 内的 `dropcat-web` 托管。 |
| `.github/workflows/macos-release.yml` & `.github/workflows/windows-release.yml` | CI 构建与测试步骤 | 1. `macos-release.yml` 安装 Node.js 并在 Xcode 编译前构建共享 Web 前端产物，运行 `npm --prefix apps/windows test` 与 `cargo test --manifest-path crates/dropcat-web/Cargo.toml`。<br>2. `windows-release.yml` 增加 `crates/dropcat-web` 单元测试并验证 Web 前端构建与打包。 |

---

## 6. 后续演进：无界面后台 Runtime Core

一期落地时严格遵守 `WebRuntimeBackend` 边界，二期抽出独立后台进程（如 `crates/dropcat-daemon` / `dropcatd` + `crates/dropcat-cli`）即可平滑迁移，**浏览器前端与 WebSocket 协议零破坏性变更**。

```mermaid
flowchart LR
    CLI["dropcat CLI"] <-->|"本机用户权限 IPC\n(UDS / Named Pipe)"| Daemon["无界面 Runtime Core\n(dropcat-daemon)"]
    Browser["浏览器\n(Windows 前端)"] <-->|"WS / WSS"| WebMod["动态 Web 模块\n(按需加载于 Daemon 内)"]
    WebMod <--> Daemon
    Desktop["桌面 UI\n(Tauri / SwiftUI)"] <-->|"本机 IPC"| Daemon
    Daemon <--> Storage["history.sqlite + devices.sqlite\n+ Keychain / DPAPI"]
    Daemon <--> Net["LanRuntime / RelayRuntime\n+ 平台发现/AWDL 适配"]
```

### 6.1 分期演进顺序
1. **一期（本文档重点）**：在现有 Windows / macOS 客户端进程内落地 `crates/dropcat-web` 动态模块 + 权威未读同步 + 共享 Windows 前端 Web 入口。
2. **二期（抽象 Runtime Controller）**：将 `apps/windows/src-tauri/src/state.rs` 中的业务编排逻辑与 `CoreBridge.swift` 中的跨平台状态管理进一步下沉至共享 `crates/dropcat-runtime`（保留平台能力 trait：`IdentityProvider`、`DatabaseKeyProvider`、`DiscoveryProvider`、`AwdlProvider`）。
3. **三期（独立后台 Runtime Core + CLI）**：
   - `dropcat-daemon` 以当前登录用户身份独占运行：独占 `history.sqlite` / `devices.sqlite`、设备长期身份、P2P 监听端口与活跃传输会话；
   - 默认提供受当前用户权限保护的本地 IPC（macOS/Linux `0600` Unix Domain Socket；Windows 当前用户 SID DACL Named Pipe）供 CLI 与桌面 UI 连接；
   - 动态 Web 模块直接挂在 `dropcat-daemon` 上：未启用时零占用，启用后可通过 `dropcat web start --port 47891` / `dropcat web open` 由 CLI 直接唤起浏览器并自动代入端口与一次性启动码；
   - 桌面客户端改为检测并连接本地 `dropcat-daemon`（单实例防冲突），避免桌面端与后台 Runtime Core 各自打开数据库或抢占端口；
   - 平台安全存储与网络能力完整保留：macOS 后台服务（LaunchAgent）继续在当前用户会话内访问 Keychain、Bonjour 与 AWDL；Windows 后台进程继续在当前用户会话内使用 DPAPI（**不作为无用户会话的 SYSTEM 服务运行**，以保障 Keychain/DPAPI 可解密）。

---

## 7. 验收场景与测试矩阵

### 7.1 端到端核心验收场景
1. **跨界面配对一致性**：浏览器发起进入配对模式 → 发现/手动连接对端 → 核对 SAS 并在浏览器确认（带 `attempt_id`）→ 桌面端实时看到配对完成与新设备上线；旧页面尝试重放过期 `attempt_id` 被拒绝。
2. **无浏览器后台收发**：未打开任何网页（或关闭全部标签页）时，对端发来文字、群消息与文件邀请 → 客户端正常接收落盘并弹出桌面通知；随后打开网页，直接从历史与权威未读中看到全部消息与准确 `(N) 抛猫` 标题。
3. **断线重连防重复与未读强一致**：
   - 发送消息或文件途中断开 WS，页面显示「正在重连」、禁用写按钮、保留草稿与最后未读数；
   - 断线期间在桌面端读完原有 3 条未读，同时又收到 1 条新消息；
   - 恢复连接后，网页直接同步为 `(1) 抛猫`，不补弹历史通知，不自动重复发送断线前的写请求。
4. **未读游标竞态保护**：浏览器正在浏览某会话时恰有新消息到达，此前触发的已读标记只推进到已展示的旧条目游标，新消息保持未读。
5. **动态模块零转发验证**：Web 未启用时，以及 Web 已启用但连接数为 0 时，核心收发高频消息/传输进度时 `ChangeHub` 订阅者计数为 0，确认无 WS 序列化或任务调度开销；停用 Web 模式后端口释放且现有 WS 断开，客户端收发不受影响。
6. **动态改端口与 CLI/客户端唤起**：修改默认端口 `47891` → `47900`，旧端口释放、新端口就绪，点击「在浏览器中打开」自动带入 `47900` 与一次性启动码；修改为已被占用端口时明确报错且保持原端口可用。
7. **WS 与 WSS 双路径**：
   - 默认 `http://127.0.0.1:47891` + `ws://` 正常工作；
   - 切换自定义 PEM 证书或一键生成自签证书后 `https://127.0.0.1:<port>` + `wss://` 正常建立连接且设备身份密钥指纹未发生任何变化；
   - 跨站 `Origin`、伪造 `Host`、重复使用启动码、撤销会话后旧 Cookie 均被严格拒绝。
8. **浏览器独立通知**：仅在用户点击 Web 开关时申请权限；多标签打开仅弹 1 次通知；当前会话在前台聚焦时不弹通知；拒绝权限后降级不影响页面与标签未读数。
9. **老库平滑升级（D4）**：准备 v12 历史库 fixture（含大量历史入站消息但无 `conversation_read_state`），升级启动后初始未读为 `0`，新到达 2 条消息后桌面与 Web 同步显示 `2`。
