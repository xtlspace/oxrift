# 待办

- **自定义 ECH**。支持 V2Node 下发的 `tls_settings.ech: custom`、`ech_key` 和 `ech_config`，验证 TCP TLS 与 QUIC 服务端握手及密钥轮换。

- **按用户分流**。用认证后的节点账号匹配路由。V2Node 托管节点按当前面板绑定下的用户 ID 匹配。
- **独立 DNS 监听与路由解析**。提供可单独监听的 UDP/TCP DNS，并让路由按需查询目标地址以匹配 CIDR。
