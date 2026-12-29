# 本地补丁说明

本目录为 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) 的随节点分发的副本
（提交 `ceb8c99`，许可证见 `LICENSE` / `NOTICE`），仅做了以下为面板对接所需的最小改动：

1. `relay/peers.go`：`MaxClients` 从 64 提高到 256，以容纳面板一个节点上超过 64 个独立凭证的用户。
2. `relay/stats.go`、`relay/relay.go`、`relay/hub.go`：为每个 peer 增加应用层上下行字节统计
   （`Server.Traffic()`）、在线会话统计（`Server.Online()`）和来源 IP 列表（`Server.PeerAddresses()`），
   供节点端向 Fboard 上报流量、在线人数与设备 IP。
   统计仅覆盖非 streams 的二进制数据包路径（UDP 转发与 TUN 模式）；节点端未启用 streams 模式。
