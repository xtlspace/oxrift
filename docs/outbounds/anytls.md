# AnyTLS 出站

```yaml
outbounds:
  office:  # “office”为可自定义的出站名
    protocol: anytls
    server: "proxy.example.net"
    port: 443
    password: "replace-with-a-long-password"
    security:
      type: tls
      server_name: "proxy.example.net"
```

| 字段 | 说明 |
| --- | --- |
| `server` | 必填。服务端地址。 |
| `port` | 必填。服务端 TCP 端口。 |
| `password` | 必填。填写服务端分配的密码。 |
| `security` | 必填。选择 [TLS](../security/tls.md#出站) 或 [REALITY](../security/reality.md#出站)。使用 TLS 时，私有 CA 可通过 `security.ca_file` 配置。 |

使用 REALITY 时，将示例中的整个 `security` 块替换为 [REALITY 出站配置](../security/reality.md#出站)，填写与服务端对应的公钥、服务器名称和短 ID。

AnyTLS 会优先复用最近建立的空闲会话，空闲会话默认在 30 秒后关闭。UDP 使用 UDP over TCP v2。
