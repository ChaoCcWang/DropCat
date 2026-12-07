# DropCat Relay 部署与运维手册

`dropcat-relay` 是无数据库、纯内存态的 DropCat 公网信令与小文件透明中继服务端（独立 Rust 二进制）：
- 仅在已配对设备**双向互相订阅**时交换局域网候选地址并在直连失败后按需转发加密字节流，不提供陌生设备目录；
- 进程重启后所有内存状态（在线表、数据会话、预算计数）立即清空，不落盘任何消息、文件名或备注；
- 推荐运行于 443/WSS（或自定义端口 HTTPS）反向代理（Caddy 或 Nginx）之后。

自部署场景下没有公开设备目录，**Relay URL（域名 + 端口 + 路径）本身就是访问凭证**，服务端不维护账号或令牌体系。如希望进一步收口，可在反向代理中把 `/ws` 改成一段私有随机路径，并只把这串完整 URL 分发给自己的设备。

## 1. 快速构建与运行（二进制）

```bash
# 在仓库根目录编译 release 二进制
cargo build --release --locked --manifest-path crates/dropcat-relay/Cargo.toml

# 方式 A：通过配置文件启动
cp deploy/relay/relay.example.toml /etc/dropcat-relay/relay.toml
chmod 600 /etc/dropcat-relay/relay.toml
./crates/dropcat-relay/target/release/dropcat-relay --config /etc/dropcat-relay/relay.toml

# 方式 B：通过环境变量启动（适合容器）
DROPCAT_RELAY_LISTEN="0.0.0.0:8443" \
./crates/dropcat-relay/target/release/dropcat-relay
```

## 2. Docker 构建与运行

```bash
# 在仓库根目录构建镜像
docker build -f deploy/relay/Dockerfile -t dropcat-relay:latest .

# 启动容器（生产建议绑定 127.0.0.1:8443 并由宿主机 Caddy/Nginx 反代 443）
docker run -d --name dropcat-relay --restart unless-stopped \
  -p 127.0.0.1:8443:8443 \
  -e RUST_LOG="info" \
  dropcat-relay:latest
```

## 3. 健康检查与冒烟验证

```bash
# 健康检查（不暴露设备信息）
curl -s http://127.0.0.1:8443/healthz
# 返回示例：{"status":"ok","protocol_version":1,"online_devices":0}
```

客户端（或反代就绪后）使用地址：`wss://relay.example.com/ws`（本地开发允许 `ws://127.0.0.1:8443/ws`）。建议在客户端设置页点击「测试连接」确认 TLS 证书、可达性与协议版本。

## 4. 配额、限流与运维监控

- **默认配额与限流（可通过 `relay.toml` 调整）**：
  - `max_connections_total = 1000` / `max_connections_per_ip = 64`
  - `max_sessions_per_device = 4`
  - `session_budget_bytes = 256 MiB` / `daily_budget_bytes_per_device = 512 MiB`
  - `max_bytes_per_sec_per_device = 10 MiB/s`
  - `heartbeat_interval_secs = 30` / `ttl_secs = 90`（超时自动清理僵尸连接与挂起会话）
- **来源 IP**：反向代理位于本机时，服务端优先采用 `X-Real-IP` / `X-Forwarded-For` 中的真实客户端 IP 执行单 IP 并发限制；示例 Caddy/Nginx 配置均已转发该头。
- **访问收口**：URL 即凭证。可在反向代理中把 `/ws` 映射为随机私有路径，或按来源 IP/网段限制访问；修改路径后客户端只需更新完整 URL。
- **日志边界**：服务日志仅记录 `conn_id`、16 位 `did_prefix`、错误码与在线数，绝不打印明文业务数据。
- **TLS 要求**：DropCat 客户端拒绝连接非 `localhost` 的明文 `ws://` 地址，公网部署必须使用有效 CA 证书的 `wss://`；如使用外部 certbot 证书且不开 80/443，请确保 Caddy 开启 `auto_https off` 并使用 `handle` 块匹配 `/ws` 与 `/healthz`。
- **回滚与降级**：随时停止 `dropcat-relay` 服务或让客户端关闭「中继发现」开关即可回到纯局域网/AWDL/手动 IP 模式，不影响既有直连传输。
