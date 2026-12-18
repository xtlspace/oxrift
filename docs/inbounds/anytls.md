# AnyTLS 入站

在代理配置文件的 `inbounds` 下配置。

```yaml
inbounds:
  edge:  # “edge”为可自定义的入站名
    protocol: anytls
    listen: "0.0.0.0:443"
    user_set: edge_users  # 引用下方同名用户集合
    security:
      type: tls
      certificate_file: "./certs/edge.crt"
      private_key:
        file: "./certs/edge.key"
    # anytls:
    #   padding_scheme: |-  # 可选，只有需要定制填充时才配置
    #     stop=3
    #     0=30-30
    #     1=100-400
    #     2=400-500

user_sets:
  edge_users:  # “edge_users”为可自定义的用户集合名
    alice:  # “alice”为可自定义的用户名
      password: "replace-with-a-long-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `anytls`。 |
| `listen` | 必填，节点监听的 TCP 地址和端口。 |
| `security` | 必填，选择 [TLS](../security/tls.md#入站) 或 [REALITY](../security/reality.md#入站)。 |
| `user_set` | 必填。引用本地用户集合。 |
| `user_sets.<集合>.<用户>.password` | 必填。填写用户密码。同一集合中每个账号使用不同密码。 |
| `anytls.padding_scheme` | 可选。使用 YAML 多行字符串填写 [AnyTLS 填充方案](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md#cmdupdatepaddingscheme)。省略时使用协议默认方案。 |

AnyTLS 使用原生 TCP，同一条连接可以承载多个流。UDP 通过 UDP over TCP v2 转发，按实际 UDP 目标匹配路由。

使用 V2Node 托管时，在面板选择 AnyTLS、TCP 和 TLS 或 REALITY。Oxrift 从面板拉取监听配置、填充方案和用户列表。订阅中的用户 UUID 用作 AnyTLS 密码。见 [V2Node](../panels/v2node.md)。
