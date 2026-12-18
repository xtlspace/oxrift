# Xboard 机器模式

在 Xboard 的「服务器管理」中创建机器，将要运行的节点分配给它并启用。复制机器 ID 和 Token，在 Oxrift 的 `oxrift.yaml` 中配置。

```yaml
schema_version: 2
remote_configs:
  xboard_hk:  # “xboard_hk”为可自定义的绑定名
    interface: xbnode
    mode: machine
    url: https://panel.example.com
    machine_id: 7
    token: "填入这台机器的 Token"
```

| 字段 | 说明 |
| --- | --- |
| `interface` | 必填，填 `xbnode`。 |
| `mode` | 必填，填 `machine`。 |
| `url` | 必填，Xboard 面板的 HTTPS 基础地址。 |
| `machine_id` | 必填，服务器管理里的机器 ID。 |
| `token` | 必填，服务器管理里该机器的 Token。 |
| `max_user_staleness` | 可选，默认 `"30m"`。用户同步中断超过此时间后，节点停止接受新用户连接。 |
| `tls_certificates` | 可选，按节点 ID 指定本地 TLS 证书和私钥。 |

一个 Oxrift 进程可以连接多台 Xboard 机器，也可以同时使用 [V2Node](./v2node.md) 和本地代理配置。每个节点各自同步配置和用户，并独立统计流量。

## 同步

Oxrift 按面板设置的间隔读取机器节点列表、节点配置和用户。新绑定并启用的节点会自动监听。移除或停用节点后，下一次同步会关闭监听及其会话。面板短暂不可用时继续使用上一次有效配置。面板提供 WebSocket 时，节点、配置或用户变动会触发提前同步。WebSocket 中断期间仍可按原周期通过 HTTP 同步。

整机 CPU、内存和磁盘状态单独上报。流量、在线 IP 和设备数按节点上报。设备数限制在各节点本地执行。

## 协议与 TLS

支持 VLESS、VMess、Trojan、Shadowsocks 经典 AEAD 和 2022 AES、Hysteria2、TUIC v5、AnyTLS，以及无流量整形的 Mieru。协议、传输和安全设置需要是 Oxrift 已支持的组合。

TLS 支持面板的 `content` 和 `self` 证书模式。`content` 使用面板下发的 PEM。`self` 由 Oxrift 生成证书，后续重启复用。启用了 REALITY 的节点使用面板下发的 REALITY 参数。

面板 TLS 选择「HTTP 申请」或「DNS 申请」时，Oxrift 自动签发和续期。已有证书也可通过 `tls_certificates` 提供。路径相对于 `oxrift.yaml` 所在目录。见 [ACME 自动证书](../security/acme.md)。

```yaml
remote_configs:
  xboard_hk:  # “xboard_hk”为可自定义的绑定名
    interface: xbnode
    mode: machine
    url: https://panel.example.com
    machine_id: 7
    token: "填入这台机器的 Token"
    tls_certificates:
      "12":  # “12”为 Xboard 下发的节点 ID，换成实际节点 ID
        certificate_file: "./certs/node12/fullchain.pem"
        private_key_file: "./certs/node12/privkey.pem"
```

暂不支持 PROXY protocol、ECH、TCP 头部混淆及 Shadowsocks 插件。

## 路由

需要面板支持下发 `oxrift_routing`。在面板上给节点绑定 Oxrift 策略即可，`oxrift.yaml` 无需增加字段。策略中的[出站](../outbounds/README.md)、[路由](../routing.md)、[DNS](../dns.md) 和 [Geo 数据源](../geodata.md) 只对当前节点生效。

```yaml
outbounds:
  direct: { protocol: direct }  # “direct”为自定义出站名
  block: { protocol: reject }   # “block”为自定义出站名
routing:
  rules:
    - match:
        domain_suffixes: [ads.example.org]
      outbound: block
  default_outbound: direct
```

未绑定策略时默认直连。原版 `routes`、`custom_routes`、`custom_route_rules` 和 `custom_outbounds` 必须为空或省略。遇到 HTTP 409 时，检查节点的策略格式和绑定是否冲突。刷新失败时继续使用上一份有效配置。
