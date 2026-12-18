# NaïveProxy 入站

NaïveProxy 用 HTTP CONNECT 转发 TCP。入站使用 TLS 和 HTTP Basic 认证，支持同一连接上的多个隧道。

```yaml
user_sets:
  naive_users:  # “naive_users”为可自定义的用户组名
    alice:  # “alice”为可自定义的客户端登录用户名
      password: "alice-proxy-password"
      # speed_limit: "100Mbps"  # 可选，用户速率上限
      # device_limit: 2  # 可选，同时在线的来源 IP 数上限
    bob:  # “bob”为可自定义的客户端登录用户名
      password: "bob-proxy-password"

inbounds:
  naive_edge:  # “naive_edge”为可自定义的入站名
    protocol: naive
    listen: "0.0.0.0:443"
    user_set: naive_users
    udp_over_tcp: true  # 可选，接受支持 UoT 的客户端
    security:
      type: tls
      certificate_file: "./certs/fullchain.pem"
      private_key: { file: "./certs/privkey.pem" }
      alpn: [h2, h3]
    naive:
      homepage: "./site"
```

| 字段 | 说明 |
| --- | --- |
| `protocol` | 填 `naive`。 |
| `listen` | 必填。监听地址和端口。 |
| `user_set` | 必填。引用 `user_sets` 中的一组用户，组内的键是登录用户名，不能含有冒号。每位用户填写 `password`，可选填 `speed_limit` 和 `device_limit`。 |
| `udp_over_tcp` | 可选。默认关闭。填写 `true` 接受 [UDP over TCP](#udp-over-tcp)。 |
| `security` | 必填。填写 [TLS](../security/tls.md) 证书和私钥。 |
| `security.alpn` | 默认 `[h2]`，监听 TCP。填 `[h3]` 时监听 UDP。两者都填时使用同一个端口号。 |
| `naive.homepage` | 可选。可以填 UTF-8 HTML 文件，或包含 `index.html` 的静态目录。路径相对于代理配置文件。省略时显示内置首页。 |

静态目录可提供 HTML、CSS、JS、图片和字体。启动时载入文件，首页最多 64 KiB，其他单文件最多 1 MiB，目录总内容最多 4 MiB。

NaïveProxy 官方客户端使用 `https://用户:密码@域名:端口` 连接 H2，使用 `quic://用户:密码@域名:端口` 连接 H3。每条 CONNECT 流都按入站所属配置的[路由](../routing.md)转发。H2 和 H3 均可承载 TCP 代理流。

## V2Node 托管

在面板选择 Naïve、TLS 和监听网络。用户名为面板数字用户 ID，密码为用户 UUID。HTTP/2 与 HTTP/3 可以分别监听，也可以共用同一个端口号。见 [V2Node 节点协议](../panels/v2node.md#节点协议)。

## UDP over TCP

启用后，同一端口同时接受普通 TCP、UoT v1 和 UoT v2 请求，包括 v2 固定目标与多目标。H2 在 TCP 上传输，H3 使用 QUIC 可靠流。客户端也需要支持对应的 UoT 版本。
