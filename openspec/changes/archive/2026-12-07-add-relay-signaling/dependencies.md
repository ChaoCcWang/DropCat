# Relay 依赖锁定、许可证核查与跨平台构建记录（Task 1.1）

## 架构分层决策

- **客户端零 async 膨胀**：`dropcat-core` 保持同步 `std::thread` + `rustls (ring)` 架构，仅引入轻量共享协议 crate `dropcat-relay-proto`、纯同步 `tungstenite (handshake)`、`url` 与纯 Rust 根证书集 `webpki-roots`，**不把 `tokio` / `axum` 链接进 macOS staticlib 或 Windows 客户端二进制**。
- **服务端独立二进制**：`crates/dropcat-relay` 为独立 Rust 服务端，采用 `tokio` + `axum (http1, json, tokio, ws)` 实现高并发公网 WSS 与 `/healthz` 入口。

## 依赖与许可证清单

### 共享协议（`crates/dropcat-relay-proto`）

| Crate | 锁定版本 | 许可证 | 用途 |
|---|---|---|---|
| `serde` | `=1.0.229` | MIT OR Apache-2.0 | 线协议消息序列化 |
| `serde_json` | `=1.0.156` | MIT OR Apache-2.0 | 控制帧 JSON 编解码 |

### 客户端新增直接依赖（`crates/dropcat-core`）

| Crate | 锁定版本 | 许可证 | 用途 |
|---|---|---|---|
| `dropcat-relay-proto` | `0.1.6` (path) | MIT OR Apache-2.0 | Relay 共享线协议 |
| `tungstenite` | `=0.29.0` (`default-features = false`, `features = ["handshake"]`) | MIT OR Apache-2.0 | 同步 WebSocket 客户端 |
| `url` | `=2.5.9` | MIT OR Apache-2.0 | Relay URL 解析与安全校验 |
| `webpki-roots` | `=1.0.12` | CDLA-Permissive-2.0 | 纯 Rust Mozilla 根证书（配合既有 `rustls = "=0.23.46"`） |

> 既有依赖复用：`rustls = "=0.23.46"` (Apache-2.0 OR ISC OR MIT)、`zeroize = "=1.8.2"` (Apache-2.0 OR MIT)。

### 服务端直接依赖（`crates/dropcat-relay`）

| Crate | 锁定版本 | 许可证 | 用途 |
|---|---|---|---|
| `axum` | `=0.8.9` (`http1`, `json`, `tokio`, `ws`) | MIT | `/ws` WebSocket 升级与 `/healthz` 健康检查 |
| `tokio` | `=1.54.1` | MIT | 异步网络与定时 TTL 清理 |
| `futures-util` | `=0.3.34` | MIT OR Apache-2.0 | WebSocket 流拆分与转发 |
| `clap` | `=4.6.10` | MIT OR Apache-2.0 | CLI 参数与环境变量解析 |
| `toml` | `=1.2.3` | MIT OR Apache-2.0 | 服务端 TOML 配置解析 |
| `tracing` | `=0.1.44` | MIT | 结构化脱敏日志 |
| `tracing-subscriber` | `=0.3.23` | MIT | 日志过滤器与输出 |
| `tokio-tungstenite` (dev) | `=0.29.0` | MIT | 服务端端到端 WebSocket 测试 |

**许可证核查结论**：所有新增直接依赖均为宽松开源许可（MIT / Apache-2.0 / CDLA-Permissive-2.0），无 GPL/AGPL/LGPL 风险。

## 跨平台构建核查结果

- `dropcat-relay-proto`：`aarch64-apple-darwin` + `x86_64-pc-windows-msvc` (`cargo check`) 通过，单元测试 6/6 通过。
- `dropcat-relay`：`aarch64-apple-darwin` + `x86_64-pc-windows-msvc` (`cargo check`) 通过，单元测试与 WS 集成测试 6/6 通过，本地二进制启动 `/healthz` + `SIGTERM` 优雅退出冒烟通过。
- `dropcat-core`：`aarch64-apple-darwin` (`--lib --release`) + `x86_64-pc-windows-msvc` (`cargo xwin check --lib`) 通过，单元测试与进程内 Relay 集成测试 65/65 通过。
- `dropcat-storage`：`aarch64-apple-darwin` 通过，单元测试（含 v5→v6 迁移）14/14 通过。
- `apps/windows/src-tauri`：`aarch64-apple-darwin` + `x86_64-pc-windows-msvc` (`cargo xwin check`) 通过，后端测试 4/4、前端测试 10/10 通过。
