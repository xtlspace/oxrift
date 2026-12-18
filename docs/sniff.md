# 流量嗅探

嗅探从 HTTP 请求或 TLS、QUIC 握手中提取目标域名，供路由规则使用。将 `sniff` 写在本地代理配置或 [V2Node 原生策略](panels/v2node.md#路由)的 `routing` 下面。TUN、Linux REDIRECT、TPROXY 和代理入站都支持嗅探。代理入站在认证和解封装后检查业务流量。

```yaml
routing:
  sniff:
    enabled: true
    inbounds: [tun_in]  # 引用 inbounds 中自定义的入站名 tun_in
    mode: route_only
    only_missing_domain: true
    timeout: "100ms"
    protocols:
      http: [80, 8080]
      tls: [443, 8443]
      quic: [443, 8443]
    skip_destination_cidrs: ["192.168.0.0/16"]

  rules:
    - match:
        domain_suffixes: ["example.com"]
        sniffed_protocols: [tls, quic]  # 可选，限制为成功识别出的协议
      outbound: proxy  # 引用 outbounds 中自定义的代理出站名 proxy

  default_outbound: direct  # 引用 outbounds 中自定义的直连出站名 direct
```

| 字段 | 说明 |
| --- | --- |
| `enabled` | 可选，默认 `false`。 |
| `inbounds` | 可选。引用同一配置的入站名。省略或填空列表时，对所有支持嗅探的入站生效。 |
| `mode` | 可选，默认 `route_only`。需要使用嗅探域名拨号时填 `override_destination`。 |
| `only_missing_domain` | 可选，默认 `true`。入站已有域名或 TUN 已通过 Fake-IP 恢复域名时跳过嗅探。 |
| `timeout` | 可选，默认 `"100ms"`，最长 `"5s"`。这是一次嗅探的总等待时间。 |
| `protocols` | 可选，省略时使用示例中的三组端口。显式填写时只启用列出的协议。键固定为 `http`、`tls`、`quic`，各项填写目标端口或端口范围。 |
| `skip_destination_cidrs` | 可选。原始目标 IP 命中任一网段时跳过嗅探，默认空。目标只有域名时不会为此额外查询 DNS。单个 IPv4 用 `/32`，单个 IPv6 用 `/128`。 |

`http` 从 HTTP/1.x 请求读取域名，`tls` 读取 TCP 上的 TLS ClientHello，`quic` 读取 QUIC v1/v2 Initial 中的 ClientHello。REDIRECT 只接收 TCP。客户端启用 ECH 时，嗅探可能只看到外层名称。带 ECH 扩展的握手保留原拨号目标，包括携带 GREASE ECH 的握手。

## 按 SNI 拒绝访问

下面的配置会拒绝目标端口为 443 或 8443、可见 SNI 为 `example.com` 或其子域名的连接。将拒绝规则放在可能提前放行这些连接的规则之前。

```yaml
outbounds:
  direct: { protocol: direct }  # “direct”为可自定义的出站名
  block: { protocol: reject }   # “block”为可自定义的出站名

routing:
  sniff:
    enabled: true
    only_missing_domain: false
    mode: route_only
    protocols:
      tls: [443, 8443]
      quic: [443, 8443]
  rules:
    - match:
        domain_source: sni
        domain_suffixes: ["example.com"]
      outbound: block  # 引用上方的 block
  default_outbound: direct  # 引用上方的 direct
```

`domain_source: sni` 只检查可见的 SNI。没有读到 SNI 时，此规则不会命中。若还要限制客户端提交的目标域名，可以另写一条 `domain_source: original` 规则。可用来源见[路由匹配条件](routing.md#匹配条件)。

## 代理入站

要根据网站的 SNI 拒绝连接，请将 `only_missing_domain` 设为 `false`，让客户端直接提交域名的连接也参与嗅探。TLS 和 QUIC 使用内层握手的可见名称。Mux 每条子连接独立匹配。普通 HTTP 代理请求使用绝对 URI 中的主机名。

SOCKS5、HTTP CONNECT 等客户端可能要等代理确认后才发送握手。对于需要嗅探的隧道，Oxrift 会在认证后先确认请求，再读取数据并选择出站。此时命中拒绝规则或连接上游失败，客户端会看到隧道关闭。其他连接沿用原来的响应时机。

### UDP

QUIC 嗅探使用解封装后的 UDP 报文。SOCKS5 UDP、Shadowsocks、VLESS、VMess、Trojan、AnyTLS、Snell v3 及以上、Mieru、Hysteria2、TUIC 和 MASQUE 的 UDP 流量均可参与。XUDP 和 UDP over TCP 按还原后的目标处理。HTTP CONNECT 仅支持 TCP，NaïveProxy 的 UDP 需要启用 UDP over TCP。

同一个关联中的不同目标分别选路。一个目标首次选路后，后续报文复用结果，直到该转发会话结束。嗅探最多暂存 8 个 UDP 报文，TCP 最多读取 32 KiB。

## 路由和实际目标

- `route_only` 将嗅探域名交给域名规则。IP 规则和拨号继续使用原目标。
- `override_destination` 在识别到可用域名时，把目标改成该域名并保留原目标端口。走直连时由 Oxrift 解析，走 VLESS、Shadowsocks 或 SOCKS5 等代理出站时可以把域名交给远端解析。需要在本地按解析结果选路时，启用 `routing.resolve_destination`。
- 嗅探超时、无法识别协议或内存预算不足时，继续按原目标处理。已读取的 TCP 数据和已暂存的 UDP 报文会按原顺序转发。
