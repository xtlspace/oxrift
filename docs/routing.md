# 路由

路由按列表顺序检查规则，首条命中即选定出站。所有规则都未命中时，使用 `default_outbound`。在代理配置文件中省略 `routing` 时默认直连。规则和默认出站都引用同一份配置中 `outbounds` 下的键。

```yaml
outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct
  block:  # “block”为可自定义的出站名
    protocol: reject

routing:
  rules:
    - match:
        domain_suffixes: ["ads.example.org"]
      outbound: block  # 引用 outbounds 下的 block
  default_outbound: direct  # 引用 outbounds 下的 direct
```

| 字段 | 说明 |
| --- | --- |
| `sniff` | 可选。[流量嗅探](sniff.md)设置，默认关闭。 |
| `resolve_destination` | 可选，默认 `false`。开启后可[解析域名并按目标 IP 选路](#解析域名后按-ip-选路)。 |
| `rules` | 可选，按顺序检查列表中的规则。 |
| `rules[].match` | 必填，填写下方[匹配条件](#匹配条件)。 |
| `rules[].outbound` | 必填，填写命中后使用的[出站键](outbounds/README.md)。 |
| `default_outbound` | 需要配置路由时必填。填写默认的[出站键](outbounds/README.md)。 |

## 匹配条件

| `match` 字段 | 说明 |
| --- | --- |
| `domain_source` | 可选，默认 `auto`。`original` 只看原始目标域名，`sniffed` 只看嗅探域名，`sni` 只看 TLS 或 QUIC 握手中可见的 SNI，`http_host` 只看 HTTP 请求的主机名。用于同一层的域名条件、`geosite` 和 `rule_set`。指定来源没有域名时，该条件不匹配。 |
| `domains` | 精确域名列表。 |
| `domain_suffixes` | 域名后缀列表。比如 `example.org` 匹配该域名及其子域名。 |
| `domain_keywords` | 域名包含任一关键词即命中。 |
| `domain_wildcards` | 对整个域名匹配。`*` 对应零个或多个字符，`?` 对应一个字符。 |
| `domain_regexes` | Rust 正则表达式列表，默认忽略大小写。用 `^`、`$` 限定匹配范围。 |
| `ip_cidrs` | 目标 IPv4 或 IPv6 地址及 CIDR 列表。可匹配请求提供的 IP，或开启解析后匹配 DNS 返回的 IP。 |
| `source_ip_cidrs` | 连接到 Oxrift 的对端 IPv4 或 IPv6 地址及 CIDR 列表。 |
| `rule_set` | [规则提供者](rule-providers.md)的名称列表，匹配目标域名。 |
| `geosite` | [GeoSite 分类](geodata.md)，匹配目标域名。 |
| `geoip` | [GeoIP 分类](geodata.md)，按库中的分类匹配目标 IP，解析方式同 `ip_cidrs`。 |
| `source_geoip` | [GeoIP 分类](geodata.md)，匹配连接到 Oxrift 的对端 IP。 |
| `destination_ports` | 目标端口列表。支持单个端口和闭区间，例如 `[443, "5000-5010"]`。 |
| `source_ports` | 对端连接使用的源端口，写法同 `destination_ports`。 |
| `sniffed_protocols` | [流量嗅探](sniff.md)识别的协议列表，支持 `http`、`tls`、`quic`。 |
| `network` | 连接的网络类型。填 `tcp` 或 `udp`。 |
| `inbounds` | 引用同一份代理配置的[入站名称](inbounds/README.md)。 |

`domain_source: auto` 优先使用嗅探域名，缺失时使用原目标域名。握手带 ECH 扩展时优先保留原域名。`domain_source` 只控制当前层的域名条件，嵌套条件可以各自指定来源。拨号目标由 [`sniff.mode`](sniff.md#路由和实际目标) 控制。

同一列表命中任意一项即可。一条规则里的多个条件需同时命中。域名匹配忽略 ASCII 大小写和末尾的点。开启目标解析后，域名和目标 IP 可以同时参与一条规则。任一满足即可的规则可用 `or` 组合。

源地址和源端口取自 Oxrift 实际接收连接或数据报的地址。SOCKS5 UDP 使用数据报的来源，普通 VLESS UDP 和 XUDP 使用承载连接的来源，Hysteria2 和 TUIC UDP 使用该 UDP 会话建立时的 QUIC 对端地址。通过 NAT 或上游代理接入时，匹配的是 Oxrift 看到的对端地址。

## 解析域名后按 IP 选路

```yaml
routing:
  resolve_destination: true  # 需要目标 IP 时才解析域名
  rules:
    - match:
        geosite: ["geolocation-!cn"]  # GeoSite 数据库里的境外域名分类
      outbound: proxy  # 引用 outbounds 下自定义的 proxy 出站
    - match:
        geosite: ["cn"]  # GeoSite 数据库里的国内域名分类
      outbound: direct  # 引用 outbounds 下自定义的 direct 出站
    - match:
        geoip: ["cn"]  # GeoIP 数据库里的中国大陆地址分类
      outbound: direct
  default_outbound: proxy
```

- 按规则顺序判断。规则需要目标 IP 时才查询 DNS。请求已有真实 IP 时直接匹配。TUN 收到 Fake-IP 时先恢复域名。
- 解析使用当前配置的 `dns.hosts`、`dns.rules` 和 `default_nameserver`。使用默认上游时，`fallback_nameserver` 和 `fallback_filter` 照常生效。省略 `dns` 时使用系统解析器。`direct_nameserver` 用于选定直连后仍需解析域名的情况。
- DNS 返回多个 IP 时，用每个候选 IP 分别判断整条规则。第一条有候选 IP 命中的规则生效。直连 TCP 可以尝试这条规则命中的多个 IP，直连 UDP 使用首个命中的 IP。VLESS、Shadowsocks 和 SOCKS5 等代理出站继续传递原目标域名，由远端解析。远端解析出的 IP 可以和选路时的结果不同。
- 解析失败或没有可用地址时，依赖目标 IP 才能判断的规则会跳过。对目标 IP 条件使用 `not` 时同样需要可用的 IP。后续规则照常匹配，最后使用 `default_outbound`。

## 组合条件

`and` 的所有子条件都要命中，`or` 命中任一子条件即可，`not` 反转一个子条件。可嵌套使用，也可和其他字段写在同一个 `match` 中。

```yaml
routing:
  rules:
    - match:
        and:
          - network: tcp
            destination_ports: [25, "465-587"]
          - or:
              - domain_keywords: ["mail"]
              - ip_cidrs: ["192.0.2.0/24"]
        not:
          source_ip_cidrs: ["10.0.0.0/8"]
      outbound: block  # 引用 outbounds 下的 block
  default_outbound: direct  # 引用 outbounds 下的 direct
```

示例中的 `block` 和 `direct` 引用上面定义的出站。

每份本地代理配置独立填写 `outbounds` 和 `routing`。V2Node 托管节点的策略由各自面板下发。见 [V2Node 路由](panels/v2node.md#路由)。

UDP 规则可以选用支持 UDP 的代理出站。例如，Hysteria2 或 TUIC 入站可以把 UDP 转发到 Shadowsocks 或 SOCKS5 出站。QUIC 入站按数据报的目标选路，同一会话可转发到多个目标。路由选择 `reject` 时会丢弃数据报。
