# V2Node 接口

从支持 V2Node 接口的面板同步节点和用户。在 `oxrift.yaml` 的 `remote_configs` 下为每个面板连接取一个名称，再填写 `interface: v2node`。

首次部署可以通过 [Linux 一键安装](https://github.com/hajidishu/oxrift/blob/main/README.md#linux-一键安装)指定 `--interface v2node`，并传入面板地址、节点 ID 和通讯密钥。脚本会生成第一份面板配置。

```yaml
schema_version: 2

remote_configs:
  airport_a:  # “airport_a”为可自定义的面板连接名
    interface: v2node  # 接口标识
    url: "https://panel-a.example.net"
    token: AIRPORT_A_NODE_TOKEN  # 替换为实际的面板密钥
    node_ids: [12, 13]
    # trusted_proxies: ["127.0.0.1", "192.0.2.0/24"]  # 仅在需要本地覆盖时填写
    max_user_staleness: "30m"

  airport_b:  # “airport_b”为可自定义的面板连接名
    interface: v2node
    url: "https://panel-b.example.net"
    token: AIRPORT_B_NODE_TOKEN  # 替换为此面板的实际密钥
    node_ids: [12]
```

| 字段 | 说明 |
| --- | --- |
| `interface` | 必填。使用 V2Node 接口时填写 `v2node`。 |
| `url` | 必填。面板的 HTTPS 基础地址。 |
| `token` | 必填。填写面板提供的节点通讯密钥。 |
| `node_ids` | 必填。分配给本机的节点 ID 列表。每项是正整数，同一个连接内的 ID 唯一。不同面板可以有相同的节点 ID。 |
| `max_user_staleness` | 可选。面板失联后，可使用上一次同步的用户列表接受新连接的时长，例如 `"30m"`。 |
| `trusted_proxies` | 可选。覆盖该连接下所有节点的[可信代理范围](#真实-ip)。 |
| `tls_certificates` | 仅面板选择已有证书（`file`）时需要。按[节点 ID 指定本机证书](#本机证书)。 |

面板提供监听地址、端口、协议、传输、安全设置、路由、用户、限额和同步周期。后台按节点独立同步并向原面板上报。配置刷新失败时继续使用当前监听。用户数据超过时限后，该节点暂停接受新连接。面板确认撤销用户后，该用户的已有连接会关闭。

面板 TLS 选择「HTTP 申请」或「DNS 申请」时，Oxrift 使用节点的 TLS 服务名申请证书并自动续期。见 [ACME 自动证书](../security/acme.md)。

面板 TLS 选择「自签名」时，Oxrift 会为节点生成证书。证书和私钥按节点保存在 `oxrift.yaml` 同目录下的 `.oxrift-cache/certificates/`，重启时复用。首次生成会记录文件路径和证书 SHA-256，文件含私钥，请妥善备份。要使用 TLS 域名验证，在面板填写和客户端一致的服务器名称。选择「自签名（面板下发）」时，Oxrift 使用面板提供的证书和私钥。

## 本机证书

面板选择「已有受信任证书」时，在对应的面板连接下填写本机文件。Oxrift 只读取这里指定的路径。相对路径以 `oxrift.yaml` 所在目录为准。

```yaml
remote_configs:
  airport_a:  # “airport_a”为可自定义的面板连接名
    interface: v2node
    url: "https://panel-a.example.net"
    token: AIRPORT_A_NODE_TOKEN
    node_ids: [12]
    tls_certificates:
      "12":  # 必须对应上面的节点 ID
        certificate_file: "./certs/fullchain.pem"
        private_key_file: "./certs/privkey.pem"
```

## 真实 IP

有 CDN 或反向代理时，在面板为节点填写可信代理的出口 IP 或 CIDR。面板尚未提供这个字段时，可在 `oxrift.yaml` 的面板连接中填写 `trusted_proxies`。本地列表会替换面板列表，填 `[]` 表示不信任任何代理。最多 512 项，支持 IPv4 和 IPv6，不接受 `/0`。`trusted_proxies` 用于校验 HTTP 来源地址头，不限制 PROXY Protocol v2。

| 面板设置 | 作用 |
| --- | --- |
| `trusted_x_forwarded_for` | 按填写顺序读取来源地址请求头，例如 `CF-Connecting-IP`、`X-Real-IP` 或 `X-Forwarded-For`。 |
| `network_settings.acceptProxyProtocol` | TCP 监听在握手前兼容接收 PROXY Protocol v2，不需要配置可信代理。存在协议头时采用头内来源和目标地址；不带头时按直连客户端处理，也不支持 PROXY Protocol v1。任何能连接该端口的客户端都可以通过 v2 头声明来源地址。 |
| `tls_settings.xver` | REALITY 回落到目标服务器时发送 PROXY Protocol。默认 `0` 不发送，`1` 和 `2` 对应协议版本。仅在目标服务器配置了相同协议时开启。 |

WebSocket、HTTPUpgrade、HTTP/2、gRPC 和 XHTTP 支持从请求头获取地址。只填写上游代理会正确设置的头。单地址头应由反向代理覆盖。多级代理使用 `X-Forwarded-For` 时，从右向左跳过可信地址。没有可信代理时忽略转发头。

先处理 PROXY Protocol，再判断提供 HTTP 请求头的代理是否可信。最终来源 IP 用于在线统计、设备限制和来源路由。HTTP/2 和 HTTP/3 在同一连接上按请求区分来源，XHTTP 分离上下行时采用下载请求的地址。

## 拒绝未知 SNI

在面板开启「拒绝未知 SNI」后，TLS 和 QUIC 握手必须携带匹配的 SNI。优先匹配节点的 DNS 名称列表或单个域名。未指定名称时，按当前证书的域名校验。通配符仅匹配一层子域名。通过 IP 连接的客户端也需要设置正确的服务器名称。

## 在线设备和流量

面板的两个阈值分别生效，单位为 KB（1 KB = 1000 字节）。

| 面板字段 | 用途 |
| --- | --- |
| `node_report_min_traffic` | 按用户累计计费流量，未达阈值的流量留到后续上报。 |
| `device_online_min_traffic` | 按用户和来源 IP 合计本次推送周期的上下行流量。达到阈值才上报该 IP，填 0 不过滤。短连接也会统计。 |

同一个 IP 的多条连接共用一个设备名额。用户有设备上限时，节点按拉取周期从 `alivelist` 获取全局在线数量。达到上限后拒绝本节点新出现的 IP，已有连接和最近上报的 IP 可以继续使用。全局统计方式由面板决定。

面板只返回数量。多个节点同时接入时可能短时超额，跨节点切换也可能需等待面板刷新。接口异常时暂用上次结果，超过三个拉取周期（至少 120 秒）后只执行本节点限制，接口恢复后自动更新。

## 流量上报

流量批次保存在 `oxrift.yaml` 旁的 `.oxrift-cache/traffic/`。Oxrift 会重试确认未入账的批次。如果面板可能已接收但回执丢失，Oxrift 会保留 `*.unconfirmed.json` 供核对，并继续上报新流量。核对时按日志中的节点和文件定位批次，确认面板的入账情况后再补记或归档。

正常停止时，尚未上报的流量会写入待发送批次，下次启动时继续上报。

## 节点协议

[Hysteria2](../inbounds/hysteria2.md) 从面板读取 TLS、Salamander 和上下行带宽。面板的 `up_mbps` 是服务端发送带宽，`down_mbps` 是服务端接收带宽。两项均为 `0` 时，shuv2b 会通知服务端忽略客户端带宽申报，使用 BBR。

[TUIC](../inbounds/tuic.md) 从面板读取 TLS、拥塞控制和早期数据选项。面板节点的拥塞控制默认是 `cubic`。支持下发 Brutal 的面板可单独设定服务端的目标发送速率，对应客户端下载带宽，客户端仍使用订阅中的拥塞控制。改动对新建 QUIC 连接生效。Hysteria2 的密码和 TUIC 的 UUID、密码由面板用户凭据决定。两个协议都需要放行节点的 UDP 端口。

[Mieru](../inbounds/mieru.md) 从面板读取 TCP 或 UDP、MTU 和用户提示设置。客户端使用面板数字用户 ID 作为用户名，用户 UUID 作为密码。面板节点使用单个监听端口和默认流量模式。

[NaïveProxy](../inbounds/naive.md) 使用 TLS，以面板数字用户 ID 为用户名、用户 UUID 为密码。证书可选 HTTP 申请、DNS 申请或[本机证书](#本机证书)。

| 面板监听网络 | Oxrift 监听 | shuv2b 的 sing-box 订阅 |
| --- | --- | --- |
| TCP | HTTP/2 | HTTP/2 |
| UDP | HTTP/3（QUIC） | HTTP/3 |
| TCP + UDP | 同一端口号同时监听 HTTP/2 和 HTTP/3 | 默认 HTTP/2 |

切换监听网络时，保留的监听和连接继续工作，关闭的监听会断开对应连接。新增监听端口被占用时，Oxrift 保留原有配置并在下次同步时重试。

QUIC 拥塞控制支持 `bbr`（默认）、`cubic` 和 `reno`。这里的 UDP 指客户端与代理之间的 QUIC 连接，托管节点转发的是 TCP 请求。

[AnyTLS](../inbounds/anytls.md) 选择 TCP，安全性可选 TLS 或 [REALITY](../security/reality.md)。REALITY 优先使用面板指定的目标，留空时使用 SNI 和面板指定的目标端口（默认 `443`）。两种方式都支持面板填充方案。订阅中的用户 UUID 用作密码。放行节点的 TCP 端口即可承载 TCP 和 UDP 流量。

[VMess](../inbounds/vmess.md) 使用面板用户的 UUID，通过 VMess AEAD 认证。[Trojan](../inbounds/trojan.md) 使用订阅中的用户 UUID 作为密码。

支持下发 [mKCP](../transports/mkcp.md) 的面板可为 VLESS、VMess 和 Trojan 节点选择 `modern` 或 `legacy`。放行节点的 UDP 端口，并为客户端选择对应模式。修改模式、种子或包头后，需要重新建立 mKCP 连接。

[Shadowsocks](../inbounds/shadowsocks.md) 支持经典 AEAD（`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`）和 AEAD-2022 AES。经典 AEAD 使用订阅中的用户 UUID 作为密码，AEAD-2022 AES 使用节点密钥和用户密钥。两种模式都按用户统计流量，在同一端口监听 TCP 和 UDP。

支持多路复用的面板通过 `oxrift_multiplex` 为普通 VLESS 和 VMess 节点开启 sing-mux，字段见 [VLESS 入站](../inbounds/vless.md#多路复用)和 [VMess 入站](../inbounds/vmess.md#多路复用)。省略时关闭。新子流使用当前节点路由，已转发的子流沿用建立时选定的出站。

VLESS Encryption 在面板的节点设置中启用。加密模式、票据有效期、服务端填充和私钥随节点配置下发。客户端使用面板订阅中的配对参数。

## 路由

在面板「路由管理」创建 **Oxrift** 格式的策略，再通过节点原有的「路由组」绑定一份策略。下面的策略拒绝指定域名，其余流量直连。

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
      outbound: block
  default_outbound: direct
```

| 策略字段 | 配置文档 |
| --- | --- |
| `outbounds` | [出站通用字段及各协议](../outbounds/README.md)。面板出站凭据直接填写，TLS 使用内置根证书验证。 |
| `routing` | [路由匹配与默认出站](../routing.md)。 |
| `dns` | 可选，见下方[面板 DNS](#dns)。 |

同一节点可以同时绑定原版 v2node 使用的 Xray 规则，两个后端各自拉取匹配的格式。无路由绑定时默认直连。策略刷新成功后用于新的转发连接，刷新失败时继续使用上一份有效策略。遇到 HTTP 409 时检查节点是否绑定了恰好一份 Oxrift 策略。

### 按 SNI 分流

面板支持下发 `oxrift_routing.routing.sniff` 时，可直接使用[按 SNI 拒绝访问](../sniff.md#按-sni-拒绝访问)的策略。设置 `only_missing_domain: false` 后，客户端已经提交域名的连接也会读取握手。

每份策略只在当前节点生效。建议省略 `sniff.inbounds`。需要在同一策略中限定节点时，填写 `v2node/面板连接名/节点ID`，例如 `v2node/airport_a/12`，其中 `airport_a` 对应本机 `remote_configs` 下自定义的名称。

## Geo 路由

节点配置请求带有 `geodata_format=oxrift-v2`。支持该格式的面板在 `oxrift_routing` 中下发 `geodata`，与 `outbounds`、`routing` 和 `dns` 同级。下面的片段配置 GeoSite 数据源。

```yaml
geodata:
  geosite:
    url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
  refresh_interval: "24h"
```

| 策略字段 | 配置文档 |
| --- | --- |
| `geodata` | [Geo 数据源](../geodata.md)，面板填写 URL，可选 `sha256`。 |
| `routing.rules[].match` | [Geo 分类匹配](../geodata.md)，填写 `geosite`、`geoip` 或 `source_geoip`。 |

节点分别缓存各自的数据源。缓存缺少当前策略引用的分类时，Oxrift 会尝试刷新对应的数据源，然后再次校验。加载和校验通过后才切换策略。面板需要支持下发数据源才能为节点使用 Geo 规则。

## DNS

在面板的 Oxrift 路由策略中，把 `dns` 写在 `routing` 和 `outbounds` 同一级。字段同 [DNS 配置](../dns.md)。

```yaml
dns:
  default_nameserver: office
  nameserver:
    office: "udp://192.0.2.53:53"  # “office”为可自定义的上游名
```

节点从支持托管 DNS 的面板收到 `dns` 时，使用该段配置解析目标和代理节点地址。使用 `h3://` 或 `quic://` 上游时，面板也需支持保存相应地址。上游的 `via` 引用同一份策略里的出站。每个托管节点使用自己的 DNS 缓存。省略或移除 `dns` 时，节点使用系统解析器。各面板连接的配置相互独立。

DNS 随路由和出站一起校验并更新。新的连接和 UDP 会话使用更新后的配置，已建立的会话继续使用建立时的配置。

同时部署手动节点时，在 `oxrift.yaml` 添加 [`config_files`](../configuration.md) 条目。每个本地文件使用自己的路由、DNS 和 Geo 数据源。
