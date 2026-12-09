# Relay v1 → v2 更新说明

适用对象：已经部署过 DropCat Relay v1 的服务器。
本次更新只改 Relay 协议与客户端配对能力，**不需要数据库迁移**，Relay 仍是纯内存服务。

## 一、这次更新了什么

- Relay 线协议升级到 **v2**，服务端同时接受 v1 与 v2 `Hello`。
- v2 客户端在配对模式下会向 Relay 声明状态，并收到同 Relay 上其他配对模式设备的 16 位设备前缀。
- 双方都处于配对模式时，可经同一 Relay 完成首次配对；TLS 1.3 双向认证与 SAS 校对流程不变。
- v1 客户端行为不变：只发现已配对设备，不参与中继配对。
- 新增 3 个可选的配对限制配置，不配置时使用默认值。

## 二、更新前检查

```bash
systemctl status dropcat-relay
curl -s https://<你的中继域名>/healthz
```

更新前 `/healthz` 的 `protocol_version` 为 `1`。记录当前二进制位置与配置路径，便于回滚：

```bash
which dropcat-relay
sudo cp /usr/local/bin/dropcat-relay /usr/local/bin/dropcat-relay.v1
sudo cp /etc/dropcat-relay/relay.toml /etc/dropcat-relay/relay.toml.v1
```

## 三、获取并替换新二进制

```bash
cd /path/to/DropCat
cargo build --release --manifest-path crates/dropcat-relay/Cargo.toml

sudo install -m 755 crates/dropcat-relay/target/release/dropcat-relay \
  /usr/local/bin/dropcat-relay
```

## 四、更新配置（可选）

旧配置可直接使用；如需限制配对会话，在 `/etc/dropcat-relay/relay.toml` 末尾追加：

```toml
# v2 首次配对（仅转发 TLS + SAS 握手流量）
max_pairing_sessions_per_device = 2
pairing_session_max_bytes = 4194304
pairing_offer_min_interval_ms = 5000
```

说明：

- `max_pairing_sessions_per_device`：每台设备同时进行的配对会话数，默认 `2`
- `pairing_session_max_bytes`：单次配对会话字节上限，默认 `4 MiB`
- `pairing_offer_min_interval_ms`：同一设备两次发起配对的最小间隔，默认 `5000`

其余配置（监听地址、心跳、预算、速率）无需修改。

## 五、重启并验证

```bash
sudo systemctl daemon-reload   # 如果修改了 service，否则可省略
sudo systemctl restart dropcat-relay
sudo systemctl status dropcat-relay

curl -s https://<你的中继域名>/healthz
```

期望：

```json
{"status":"ok","protocol_version":2,"online_devices":0}
```

检查日志无持续重连或报错：

```bash
journalctl -u dropcat-relay -n 100 --no-pager
```

## 六、客户端发布顺序

1. **Relay 先升级完成并确认 `protocol_version: 2`。**
2. 旧客户端无需更新，已配对设备发现与数据中继继续可用。
3. 再发布新客户端。新客户端：
   - 连接 v2 服务端时启用中继配对；
   - 若遇到旧 v1 服务端，会自动降级为 v1 握手，界面显示「中继配对不可用」；
4. 客户端「设置 → 中继」中点击「测试连接」，应显示连接成功。

## 七、功能验收

两台未配对设备：

1. 分别开启「配对模式（3 分钟）」；
2. 连接同一 Relay；
3. 候选列表出现来源「中继」的设备前缀；
4. 点击「经中继发起配对」；
5. 双方核对相同 SAS 后确认；
6. 配对成功后会话自动关闭，退出配对模式仍保留信任。

## 八、兼容性

| 服务端 | 客户端 | 结果 |
| --- | --- | --- |
| v2 | v1 | 已配对发现/数据中继可用；中继配对禁用 |
| v2 | v2 | 全部功能可用 |
| v1 | v2 | 客户端自动降级；中继配对禁用 |

## 九、回滚

```bash
sudo systemctl stop dropcat-relay
sudo install -m 755 /usr/local/bin/dropcat-relay.v1 /usr/local/bin/dropcat-relay
sudo cp /etc/dropcat-relay/relay.toml.v1 /etc/dropcat-relay/relay.toml
sudo systemctl start dropcat-relay
```

回滚后：

- 新版客户端会在重连时降级为 v1；
- 中继配对不可用，但已配对设备的发现与数据中继不受影响；
- 无需回滚客户端；
- Relay 重启会清空在线表、配对列表与会话，无需清理数据。

## 十、常见问题

| 现象 | 处理 |
| --- | --- |
| `/healthz` 仍是 `protocol_version: 1` | 新二进制未生效或服务未重启 |
| 旧客户端无法连接 | 确认反向代理仍正常、TLS 证书未变 |
| 新客户端显示「协议版本不匹配」 | 确认已升级服务端，且客户端版本足够新 |
| 看不到中继候选项 | 双方是否都开启配对模式、是否连同一 Relay、`/healthz` 是否为 v2 |
| 配对提示超限 | 调整 `max_pairing_sessions_per_device` 或 `pairing_session_max_bytes` |
| 反向代理下频繁断线 | 检查 WebSocket Upgrade 头与 `proxy_read_timeout` |

## 十一、安全提醒

- 继续使用 `wss://`。
- URL 仍是唯一访问凭证，不要公开。
- `expose_observed_ip` 保持 `false`。
- 配置文件权限保持 `0600`。
