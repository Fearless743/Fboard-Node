# Tsubasa 协议

fboard-node 内置了原生 tsubasa 服务端（`internal/tsubasa/`，vendored 自
[AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa)），不需要额外的
`tsubasa-server` / `tsubasa-tun` 进程。面板添加 **Tsubasa** 类型节点即可下发配置。

## 模式

| mode | 节点端行为 | 客户端 |
|------|------------|--------|
| `server`（默认） | 等价 `tsubasa-server`：把解密后的 UDP 负载转发到 `upstream`（如 WireGuard / 游戏 UDP 服务） | `tsubasa-client` / yamabiko，本地 UDP 指向该服务 |
| `tun` | 等价 `tsubasa-tun -mode server`：TUN 网卡 + 可选 NAT 网关，承载整机 IP 流量 | yamabiko / `tsubasa-tun -mode client` |

- `tun` 模式需要 Linux root 或 `CAP_NET_ADMIN`（创建 TUN、配置路由；`gateway=true` 时还会配置 NAT）。
- `tun` 模式不支持 `transport=auto`，请使用 `udp` 或 `faketcp`。
- `faketcp` 需要 raw socket 权限（root）；`auto` 仅 `server` 模式可用，同时监听 UDP 与 fake-TCP。

## 面板配置字段

协议设置（`protocol_settings`）→ 节点下发字段（`tsubasa_*`）：

| 面板字段 | 默认值 | 说明 |
|----------|--------|------|
| `mode` | `server` | `server` / `tun` |
| `upstream` | 空 | `server` 模式必填，上游 UDP `host:port` |
| `transport` | `udp` | `udp` / `faketcp` / `auto` |
| `mtu` | `1452` | wire UDP 负载上限 |
| `window` | `auto` | 丢包窗口 `auto` 或 `LO-HI`（IPv4 total length） |
| `policy` | `auto` | `auto` / `padup` / `split` |
| `obfs` | `true` | 外层混淆 |
| `obfs_prefix` | `tls` | `tls` / `none`（`none` 无法写入订阅链接） |
| `look` | `none` | `none` / `quic`（与 `obfs` 互斥，优先） |
| `look_site` | 空 | `look=quic` 时的伪装站点 `host:port` |
| `fec` / `fec_gen` / `fec_min` / `fec_target` / `harq` | `true` / `16` / `0` / `0.001` / `true` | 前向纠错参数 |
| `cc` / `cc_compete` | `false` / `false` | Copa 拥塞控制（实验） |
| `reorder` | `true` | 重排序缓冲 |
| `idle` | `120` | 会话空闲回收秒数 |
| `workers` | `1` | SO_REUSEPORT 接收线程数（Linux） |
| `tun_name` / `tun_addr` / `tun_mtu` | `ts0` / `10.9.0.1/24` / `1380` | 仅 `tun` 模式 |
| `gateway` / `multi` / `client_to_client` | `true` / `true` / `false` | 仅 `tun` 模式 |

## 用户凭证与订阅

- 面板为每个用户稳定生成 `TSUBASA_PASSWORD`（HMAC-SHA256(用户 uuid, 物理节点 ID + APP_KEY)），
  并通过 `transform_node_user_uuid` 作为节点用户列表的 `uuid` 字段下发。
- 节点端用 `crypto.DerivePSK(凭证)`（Argon2id，与原版一致）得到 PSK，为每个用户注册一个
  `relay.Peer`，peer 名称为面板用户 ID，从而按用户统计流量、在线会话与来源 IP。
- 订阅输出 `tsubasa://PASSWORD@host:port?...#name`，可被 yamabiko 直接导入：
  - `obfs=true` + `obfs_prefix=tls` → `?obfs=tls`
  - `look=quic` → `?look=quic&sni=<look_site 的 host>`
  - `transport=faketcp` → `?transport=faketcp`；`auto` → `?transport=faketcp-auto`；`udp` 省略

## 限制

- 每个 tsubasa 节点最多 `relay.MaxClients` = 256 个活跃凭证。
- 每用户 PSK 的 Argon2id 派生首次同步约 60ms/人，节点端并发度限制为 2 并按凭证缓存。
- `tun` 模式下多客户端需各自使用互不相同的内层地址（如 `10.9.0.2/24`、`10.9.0.3/24`），
  面板分享链接不含内层地址，需要客户端自行配置。
- 节点端未启用 tsubasa 的 `streams` 模式。
- 限速/设备限制对 tsubasa 暂不生效（流量、在线会话与设备 IP 正常上报）。
- 上游 tsubasa 采用 PolyForm Noncommercial 1.0.0；商业使用需按上游 LICENSE 另行取得授权。
