# KCP-over-FakeTCP 传输（实验性）

`faketcp` 传输把 Fake-TCP + KCP（smux 多路复用、TLS 1.3 伪装、自适应 FEC、
Brutal 限速）作为 xray-core 的流传输层，上面继续运行 VLESS / VMess / Trojan，
因此用户鉴权、流量统计、限速、设备限制、在线 IP 全部沿用现有机制。

> 代码改编自 [filefox/kcp-over-tcp](https://github.com/filefox/kcp-over-tcp)（AGPL-3.0），
> 详见 `internal/xraycore/transport/internet/faketcp/NOTICE.md`。

## 使用方式（面板）

1. 节点协议选择 VLESS / VMess / Trojan。
2. 传输协议选择 `KCP-over-FakeTCP`。
3. 节点 TLS 关闭（`faketcp` 自带 TLS 1.3 伪装与 PSK AEAD，节点 TLS 设置会被忽略）。
4. 点击「网络设置」，选择内置模板 `KCP-over-FakeTCP 基础`，填写 `psk`（必填，强随机）。

最小网络设置 JSON：

```json
{
  "psk": "change-this-to-a-strong-random-key",
  "cipher": "aes-256-gcm",
  "auto_firewall": true,
  "tls": {
    "enabled": true,
    "server_names": ["www.microsoft.com"],
    "alpn": ["h2", "http/1.1"]
  },
  "kcp": {
    "mode": "brutal",
    "mtu": 1350,
    "data_shards": 10,
    "parity_shards": 3,
    "auto_fec": true,
    "bandwidth_mbps": 250,
    "max_bandwidth_mbps": 1000
  }
}
```

完整字段与 kcp-over-tcp 的 `server.example.yaml` 一致（snake_case）：

- 基础：`psk`、`cipher`（`auto` / `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`）、
  `interface`、`local_ip`、`verify_checksum`、`pending_limit`、`pending_timeout`、
  `session_timeout`、`auto_firewall`、`firewall_backend`
- `tls`：`enabled`、`server_names`、`alpn`、`fallback_addr`
- `kcp`：`mode`（`brutal`/`fast3`/`fast2`/`fast`/`normal`）、`mtu`、`sndwnd`、`rcvwnd`、
  `data_shards`、`parity_shards`、`auto_fec`、`auto_tune`、`bandwidth_mbps`、
  `max_bandwidth_mbps`、`brutal_max_loss`、`brutal_burst_kb`、`interval`、`resend`、
  `nodelay`、`nc`、`ack_nodelay`

## 运行要求

- 仅 Linux 节点可用（FreeBSD 构建可编译但不支持该传输）。
- 需要 root 或 `CAP_NET_RAW` + `CAP_NET_ADMIN`：使用 `AF_PACKET` 原始套接字并自动写入
  nftables/iptables RST 抑制规则（`auto_firewall` 默认开启）。
- 容器部署需 `network_mode: host` 并授予 `NET_RAW`、`NET_ADMIN`。
- 多节点监听不同端口时请确认防火墙规则不冲突。

## 客户端

主流客户端（Clash/mihomo、sing-box、v2rayN）不支持该传输，面板订阅会自动跳过
`faketcp` 节点。客户端需要运行 `kcp-over-tcp` 客户端（Linux/macOS 需 root/BPF 权限，
Windows 需 Npcap），由它在本地暴露 SOCKS5/HTTP/VLESS 入站给 Clash 等客户端使用。
