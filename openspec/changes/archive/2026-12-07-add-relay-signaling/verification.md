# Relay 验证报告（`add-relay-signaling`）

验证日期：2026-12-07（版本 `0.1.7`）

## 1. 自动化测试与跨平台编译结果

| 模块 | 测试 / 构建命令 | 结果 | 覆盖内容 |
|---|---|---|---|
| `dropcat-relay-proto` | `cargo test --locked` | **通过 (6/6)** | 版本协商、控制帧与二进制数据帧编解码、超长帧/未知消息/非法 `did_prefix` 与非法候选拒绝 |
| `dropcat-relay` | `cargo test --locked` | **通过 (9/9)** | 协议版本校验、单 IP/全局并发上限、同设备重连接管、双向互相订阅撮合、未配对不可见、TTL 清理、会话防劫持、单会话/设备字节预算、速率限制、并发上限、断线清理 |
| `dropcat-storage` | `cargo test --locked` | **通过 (14/14)** | SQLite v5→v6 迁移、`relay_enabled` 默认 `false`、`relay_url` 持久化与重开读取 |
| `dropcat-core` | `cargo test --locked` | **通过 (70/70)** | `relay_runtime` 进程内信令连接/断线退避重连/双向发现/关闭清理；`Relay` 回环桥接预绑定登记（零竞态、重复启停零残留）；双 `LanRuntime` 经进程内 Relay 完成 TLS 1.3 + SAS 配对、重连、6 MiB 小文件传输（背压与进度流转）与自动升级脱离 Relay；199 MiB 通过 / 200 MiB（含多文件批次与恶意接收端）拒绝；诊断状态映射（不可达/自签名 TLS 错误/版本不匹配）；FFI 读写与连接测试 |
| `apps/windows` 前端 | `npm --prefix apps/windows test` | **通过 (11/11)** | 中继设置页 URL 保存/测试连接、`中继（小文件）` 标识、200 MB 超限提示文案、无冗余令牌输入框 |
| `apps/windows` 后端 | `cargo test --locked` | **通过 (4/4)** | Windows 身份受保护存储与隔离、局域网端到端及自连接拦截 |
| Windows 交叉编译 | `cargo xwin check --locked --target x86_64-pc-windows-msvc` | **通过** | `dropcat-relay-proto`、`dropcat-relay`、`dropcat-core`、`apps/windows/src-tauri` 全部通过 |
| macOS App + XCTest | `make -C apps/macos test` | **通过 (57/57)** | Swift/Rust FFI 链接、`TransportKind.relay` 文案、AWDL/多路径端到端、核心协议版本 2.0 检查 |

## 2. 隐私载荷与日志审查

- **控制帧载荷**：`ClientMessage::Register` 仅含 `subscribed_peers`（16 位 `did_prefix`）和 `candidates`（`SocketAddr` + `"lan"`）；快照测试断言绝不包含设备名、备注、消息正文、文件名或完整 64 位设备指纹。
- **准入设计**：自部署场景无公开设备目录，URL（域名/端口/私有路径）本身即访问凭证，已移除冗余的访问令牌机制与相关凭据存储。

## 3. 服务端运维与部署验证

- **二进制模式实网验证（用户服务器 `relay.chaocc.cn:19443`）**：
  - `dropcat-relay` systemd 服务监听 `127.0.0.1:8443`（运行内存约 `616 KiB`），前置 Caddy 复用 Let's Encrypt 证书反代 `/ws` 与 `/healthz`。
  - 公网 `openssl s_client` TLS 1.3 握手校验通过（`Verify return code: 0 (ok)`），`GET /healthz` 返回 `{"status":"ok","protocol_version":1,"online_devices":0}`。
- **待补充项**：
  - 本地未安装 Docker，Task 1.5 的 `docker run` 容器冒烟待有 Docker 环境时补测；
  - Task 6.1/6.2/6.3 中的真实 Mac ↔ Windows 跨公网物理联调、服务端重启清空内存态与配额/单 IP 限流实机复测，待本次去 Token 改动重编部署后复核确认。
