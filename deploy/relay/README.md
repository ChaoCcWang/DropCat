# DropCat Relay 部署与运行手册（一期：信令服务）

`dropcat-relay` 是无数据库、纯内存态的 DropCat 公网信令服务端（独立 Rust 二进制）：
- 仅在已配对设备**双向互相订阅**时交换局域网候选地址，不提供陌生设备目录；
- 进程重启后所有内存状态立即清空，不落盘任何消息、文件名、备注或访问令牌；
- 推荐运行于 443/WSS 反向代理（Caddy 或 Nginx）之后。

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
DROPCAT_RELAY_TOKENS="token-current,token-next" \
./crates/dropcat-relay/target/release/dropcat-relay
```

## 2. Docker 构建与运行

```bash
# 在仓库根目录构建镜像
docker build -f deploy/relay/Dockerfile -t dropcat-relay:latest .

# 启动容器（生产建议绑定 127.0.0.1:8443 并由宿主机 Caddy/Nginx 反代 443）
docker run -d --name dropcat-relay --restart unless-stopped \
  -p 127.0.0.1:8443:8443 \
  -e DROPCAT_RELAY_TOKENS="replace-with-strong-random-token" \
  -e RUST_LOG="info" \
  dropcat-relay:latest
```

## 3. 健康检查与冒烟验证

```bash
# 健康检查（不暴露令牌或设备信息）
curl -s http://127.0.0.1:8443/healthz
# 返回示例：{"status":"ok","protocol_version":1,"online_devices":0}
```

客户端（或反代就绪后）使用地址：`wss://relay.example.com/ws`（本地开发允许 `ws://127.0.0.1:8443/ws`）。

## 4. 令牌轮换与运维注意事项

- **无中断令牌轮换**：在 `tokens`（或 `DROPCAT_RELAY_TOKENS`）中同时配置旧令牌和新令牌并重启服务，所有客户端会在 1–30s 指数退避内自动重连；待所有设备更新为新令牌后移除旧令牌并再次重启即可。
- **日志边界**：服务日志仅记录 `conn_id`、16 位 `did_prefix`、错误码与在线数，绝不打印访问令牌或明文业务数据。
- **TLS 要求**：DropCat 客户端拒绝连接非 `localhost` 的明文 `ws://` 地址，公网部署必须使用有效 CA 证书的 `wss://`。
