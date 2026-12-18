# 配置参考

`oxrift.yaml` 管理进程和配置来源，`config.yaml` 管理一份本地代理配置。每个来源独立使用自己的节点、路由、DNS 和用户。可直接部署的配置见[服务端与客户端示例](configuration-example.md)。

## oxrift.yaml

```yaml
schema_version: 2  # 固定字段，配置格式版本

logging:
  level: info  # 日志级别

limits:
  max_connections: 65536
  handshake_timeout: "5s"
  connect_timeout: "5s"
  idle_timeout: "5m"
  relay_buffer_budget: "128MiB"

relay:
  splice: false  # Linux 原始 TCP 零拷贝转发

config_files:
  personal: "./config.yaml"  # “personal”为可自定义的配置实例名

system_proxy:
  enabled: false  # Windows 上可设为 true，启用当前用户代理
  config: personal  # 引用 config_files 下的实例名
  inbound: local_http  # 引用该实例中的 HTTP 入站名

tun:
  enabled: false  # 是否启用 TUN
  config: personal  # 引用 config_files 下的实例名
  inbound: local_tun  # 引用该实例中的 TUN 入站名
  # wintun_dll: "./drivers/wintun.dll"  # 可选，Windows 的 DLL 文件路径

# acme:  # 可选。本地和托管 TLS 入站共用的自动证书设置
#   email: "ops@example.com"
#   # directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"
#   http_01:
#     listen: "0.0.0.0:80"
#     # webroot: "./www"  # 使用现有 Web 服务时替换 listen

remote_configs:
  airport_a:  # “airport_a”为可自定义的面板连接名
    interface: v2node  # 远程配置接口
    url: "https://panel-a.example.net"
    token: AIRPORT_A_NODE_TOKEN  # 替换为实际的面板密钥
    node_ids: [12, 13]
    # trusted_proxies: ["127.0.0.1", "192.0.2.0/24"]  # 覆盖面板下发的可信代理范围
    # tls_certificates: {}  # 面板选择已有证书时，按 V2Node 节点 ID 指定文件
    max_user_staleness: "30m"  # 可选，旧用户名单可用时长
  xboard_hk:  # “xboard_hk”为可自定义的连接名
    interface: xbnode
    mode: machine
    url: https://xboard.example.com
    machine_id: 7
    token: "填入 Xboard 的机器 Token"
    # max_user_staleness: "30m"
    # tls_certificates: {}  # 按 Xboard 节点 ID 配置本地证书
  ppanel_hk:  # “ppanel_hk”为可自定义的连接名
    interface: ppanel
    url: https://ppanel.example.com
    server_ids: [3]
    secret_key: "填入 PPanel 节点密钥"
    # tls_certificates: {}  # 按服务器和监听配置本地证书
```

| 字段 | 说明 |
| --- | --- |
| `schema_version` | 必填，填写 `2`。 |
| `logging.level` | 默认 `info`。可选 `error`、`warn`、`info`、`debug`、`trace`。 |
| `limits.max_connections` | 进程并发连接上限，默认 `65536`。 |
| `limits.handshake_timeout` | 入站握手超时，默认 `"5s"`。 |
| `limits.connect_timeout` | 出站连接超时，默认 `"5s"`。 |
| `limits.idle_timeout` | 连接空闲回收时间，默认 `"5m"`。 |
| `limits.relay_buffer_budget` | 进程转发缓冲总预算，默认 `"128MiB"`。 |
| `relay.splice` | 默认 `false`。设为 `true` 时，Linux 上符合条件的原始 TCP 连接使用 `splice()`。适用范围见 [TCP 转发](#tcp-转发)。 |
| `config_files` | 可选。键为自定义实例名，值为[本地代理配置文件](#configyaml)的路径。 |
| `system_proxy.enabled` | 默认 `false`，Windows 上可开启[系统代理](system-proxy.md)。 |
| `system_proxy.config`、`system_proxy.inbound` | 启用时必填，分别引用本地实例和其中的 HTTP 入站。 |
| `tun.enabled` | 默认 `false`，用于启用选中的 [TUN 入站](inbounds/tun.md)。 |
| `tun.config`、`tun.inbound` | 启用时必填，分别引用本地实例和其中的 TUN 入站。 |
| `tun.wintun_dll` | 可选，Windows DLL 路径。省略时使用 `oxrift.exe` 同目录下的 `wintun.dll`。 |
| `acme` | 可选。配置 CA、联系邮箱和 HTTP 验证方式。见 [ACME 自动证书](security/acme.md)。 |
| `remote_configs` | 可选，键为自定义连接名，每项填写接口和连接参数。 |
| `remote_configs.<连接名>.interface` | 必填，接口标识。接口配置见 [V2Node](panels/v2node.md)、[Xboard 机器模式](panels/xbnode.md) 和 [PPanel](panels/ppanel.md)。 |
| `remote_configs.<连接名>.url` | 面板的 HTTPS 基础地址。 |
| `remote_configs.<连接名>.token` | V2Node 节点通讯密钥或 Xboard 机器 Token。 |
| `remote_configs.<连接名>.trusted_proxies` | 可选。此 V2Node 连接下所有节点信任的代理 IP 或 CIDR。省略时使用各节点的面板设置，填 `[]` 清空。见[真实 IP](panels/v2node.md#真实-ip)。 |
| `remote_configs.<连接名>.node_ids` | V2Node 分配给本机的节点 ID 列表。 |
| `remote_configs.<连接名>.mode` | Xboard 必填，填 `machine`。 |
| `remote_configs.<连接名>.machine_id` | Xboard 服务器管理里的机器 ID，节点由面板分配。 |
| `remote_configs.<连接名>.server_ids` | PPanel 服务器 ID 列表。 |
| `remote_configs.<连接名>.secret_key` | PPanel 节点密钥。 |
| `remote_configs.<连接名>.tls_certificates` | 可选，配置本机证书和私钥路径。键格式见 [V2Node](panels/v2node.md#本机证书)、[Xboard](panels/xbnode.md#协议与-tls) 和 [PPanel](panels/ppanel.md#支持的配置)。 |
| `remote_configs.<连接名>.max_user_staleness` | 可选，面板同步中断后，旧用户列表还能用于接受新连接的最长时间。 |

`config_files` 和 `remote_configs` 可以分别填写，也可以同时使用。两项均省略或为空时，Oxrift 记录一条 WARN 并继续运行。每张表内的名称须唯一。

相对路径从声明它的 YAML 文件所在目录算起。

### TCP 转发

`relay.splice` 适用于两端都是原始 TCP 套接字的 REDIRECT、TPROXY、SOCKS5 和 HTTP CONNECT 转发。RAW + TLS/REALITY 的 VLESS Vision 在对应方向完成切换并排空已读取的数据后，也可在原始 TCP 套接字之间使用。每个方向先缓冲转发 32 KiB，再尝试创建管道。零拷贝管道使用转发缓冲预算。资源不足、需要协议处理或限速的会话使用普通缓冲转发。

## config.yaml

文件名可自定，在 `oxrift.yaml` 的 `config_files` 中引用。下面各段放在同一文件中。被注释的配置需要按实际协议、文件或使用场景启用。

### 入站、用户和出站

```yaml
inbounds:
  local_http:  # “local_http”为可自定义的入站名
    protocol: http
    listen: "127.0.0.1:7890"
  local_tun:  # “local_tun”为可自定义的入站名
    protocol: tun
    tun:
      device: Oxrift  # 可自定义的网卡名称
      addresses: ["172.30.255.1/30", "fd7a:9d2c:1f00::1/126"]
      mtu: 1500
      auto_route: true
      dns_mode: hijack  # 也可填 native 或 disabled
      route_exclude: ["192.168.1.0/24"]
  # edge:  # “edge”为可自定义的入站名
  #   protocol: vless
  #   listen: "0.0.0.0:10443"
  #   user_set: node_users
  #   transport: { type: raw }
  #   security:
  #     type: tls
  #     certificate_file: "./certs/fullchain.pem"
  #     private_key: { file: "./certs/privkey.pem" }
  #   decryption: none
  #   udp_over_tcp: false
  #   multiplex:
  #     enabled: false
  #     protocols: [h2mux, smux, yamux]
  #     max_streams_per_connection: 16
  #     require_padding: false

# user_sets:
#   node_users:  # “node_users”为可自定义的集合名，供 user_set 引用
#     alice:  # “alice”为可自定义的用户名
#       uuid: "4b39503a-89ba-4e56-912b-99a97345983a"  # VLESS、VMess、TUIC 用户
#       # password: "replace-with-your-password"  # 密码认证协议使用，TUIC 同时填写 uuid
#       # key: "replace-with-your-base64-key"  # Shadowsocks 2022 AES 多用户
#       # flow: xtls-rprx-vision  # 可选，仅 VLESS 用户
#       speed_limit: "100Mbps"
#       device_limit: 2

outbounds:
  direct:  # “direct”为可自定义的出站名
    protocol: direct
    # sendThrough: ["2001:db8::10", "203.0.113.10"]  # 使用本机出口地址
    # sendThrough: origin  # 使用入站实际接收地址，也可单独填 srcip
  block: { protocol: reject }  # “block”为可自定义的出站名
  proxy:  # “proxy”为可自定义的出站名
    name: "我的代理节点"
    protocol: vless
    server: "proxy.example.net"
    port: 443
    uuid: "4b39503a-89ba-4e56-912b-99a97345983a"
    transport: { type: raw }
    security:
      type: tls
      server_name: "proxy.example.net"
    encryption: none
    packet_encoding: native  # 可设为 xudp，启用 UoT 时省略
    # flow: xtls-rprx-vision  # Vision 使用 xudp，关闭 sing-mux 和 UoT
    # udp_over_tcp: { version: 2 }  # 也可用 true，启用时省略 packet_encoding
    multiplex:
      enabled: false
      protocol: h2mux
      max_connections: 2
      max_streams_per_connection: 8
      idle_timeout: "30s"
      padding: false
```

| 位置 | 字段和用途 |
| --- | --- |
| `inbounds.<名称>` | `protocol` 选择协议，`listen` 指定监听地址和端口，`user_set` 引用用户集合。TUN 使用 `tun` 块。见[入站通用字段](inbounds/README.md)。 |
| `outbounds.<名称>.sendThrough` | 可选。指定源 IP、CIDR、地址列表或单独填写 `origin`、`srcip`。见[绑定出站源 IP](outbounds/README.md#绑定出站源-ip)。 |
| `user_sets.<集合名>.<用户名>` | `uuid`、`password`、`key` 是认证凭据。`flow` 用于 VLESS Vision。`speed_limit`、`device_limit` 分别控制速率和同时在线的来源 IP 数。见[用户集合](inbounds/README.md#用户集合)。 |
| `outbounds.<名称>` | `name` 是可选显示名称，`protocol` 选择协议，`server`、`port` 指定远端节点。路由和 DNS 引用映射键。见[出站通用字段](outbounds/README.md)。 |
| `transport`、`security` | 入站和出站的[传输类型及子字段](transports/README.md)与[安全类型及子字段](security/README.md)按协议选择。 |

| 协议 | 在通用字段之外可配置的选项 |
| --- | --- |
| TUN、REDIRECT、TPROXY | `tun` 管网卡、地址、MTU、自动路由、排除网段和 DNS。`tproxy.network` 选 TCP 或 UDP。[TUN](inbounds/tun.md) · [REDIRECT](inbounds/redirect.md) · [TPROXY](inbounds/tproxy.md) |
| HTTP | 入站用 `user_set` 启用 Basic 认证。出站通过 CONNECT 转发 TCP，可用 `username`、`password` 认证，并可启用 TLS。[入站](inbounds/http.md) · [出站](outbounds/http.md) |
| SOCKS5 | `udp_over_tcp` 两端可选。入站通过 `user_set` 认证，出站可用 `username`、`password` 认证。[入站](inbounds/socks5.md) · [出站](outbounds/socks5.md) |
| VLESS | 入站 `decryption`、出站 `encryption` 配置协议加密。`flow`、`packet_encoding` 控制 Vision 和 UDP 封装，两端均可配置 `multiplex`、`udp_over_tcp`。[入站](inbounds/vless.md) · [出站](outbounds/vless.md) |
| VMess | 出站 `cipher`、`packet_encoding`，两端均可配置 `multiplex`、`udp_over_tcp`。[入站](inbounds/vmess.md) · [出站](outbounds/vmess.md) |
| Trojan | 入站通过用户集合配置密码，出站通过 `password` 认证。[入站](inbounds/trojan.md) · [出站](outbounds/trojan.md) |
| Shadowsocks | `cipher` 选择算法，`password` 或 `server_key` 提供凭据，`udp_over_tcp` 两端可选。2022 AES 入站可关联用户集合。[入站](inbounds/shadowsocks.md) · [出站](outbounds/shadowsocks.md) |
| AnyTLS | 使用原生 TCP，安全性可选 TLS 或 [REALITY](security/reality.md)。入站 `anytls.padding_scheme` 控制填充，出站 `password` 用于认证。[入站](inbounds/anytls.md) · [出站](outbounds/anytls.md) |
| Hysteria2 | `hysteria2.bandwidth` 的 `up_mbps`、`down_mbps` 配上下行速率，`hysteria2.obfs` 的 `type`、`password` 配混淆。入站 `ignore_client_bandwidth` 控制协商，出站 `ports`、`hop_interval` 控制跳跃端口。[入站](inbounds/hysteria2.md) · [出站](outbounds/hysteria2.md) |
| TUIC | `tuic.congestion_control` 选择拥塞控制，Brutal 使用 `brutal_mbps`。入站 `zero_rtt_handshake`、出站 `udp_relay_mode`。[入站](inbounds/tuic.md) · [出站](outbounds/tuic.md) |
| Mieru | `mieru.network`、`mieru.mtu` 配网络类型和 UDP MTU，入站可要求 `require_user_hint`，出站用 `username`、`password`。[入站](inbounds/mieru.md) · [出站](outbounds/mieru.md) |
| Snell | `snell.psk`、`snell.version`、`snell.mode` 配密钥和模式。[入站](inbounds/snell.md) · [出站](outbounds/snell.md) |
| MASQUE | `masque.username`、`masque.password`、`masque.path` 配认证和路径，出站额外支持 `host`、`headers`、`remote_nameserver`。[入站](inbounds/masque.md) · [出站](outbounds/masque.md) |
| NaïveProxy | [V2Node 托管](panels/v2node.md#节点协议)可选 HTTP/2、HTTP/3 或两者同时监听。本地入站 `naive.homepage` 配站点首页，出站用 `username`、`password`。两端均可配置 `udp_over_tcp`。[入站](inbounds/naive.md) · [出站](outbounds/naive.md) |
| 直连、拒绝 | 使用 `protocol: direct` 或 `protocol: reject`。[直连](outbounds/direct.md) · [拒绝](outbounds/reject.md) |

### DNS

```yaml
dns:
  default_nameserver: local
  direct_nameserver: local
  proxy_server_nameserver: local
  bootstrap_nameserver: ["udp://223.5.5.5:53"]
  nameserver:
    local: system  # “local”为可自定义的上游名
    public:  # “public”为可自定义的上游名
      address: "https://1.1.1.1/dns-query"
      via: proxy  # 可选，引用代理出站
  # fallback_nameserver: public  # 与 fallback_filter 一起填写
  # fallback_filter:
  #   ip_cidrs: ["127.0.0.0/8"]
  #   geoip: ["private"]
  hosts:
    intranet.example.net: ["192.168.1.10"]  # 键填写要覆盖解析结果的实际域名
  rules:
    - domains: ["example.net"]
      nameserver: public
    # 下面按需选择 DNS 匹配条件，同一规则中的各项须同时成立
    # - domain_suffixes: ["example.org"]
    #   domain_keywords: ["keyword"]
    #   domain_wildcards: ["*.example.org"]
    #   domain_regexes: ['^service[0-9]+[.]example[.]org$']
    #   geosite: ["cn"]
    #   rule_set: [office]
    #   nameserver: [local, public]
  cache:
    max_entries: 4096
  fake_ip:
    enabled: false  # 启用需选择 TUN 并开启自动路由及 DNS
    ipv4_range: "198.18.0.0/16"
    ipv6_range: "fd7a:9d2c:2f00::/96"
    ttl: "60s"
    max_entries: 4096
    exclude:
      domains: ["intranet.example.net"]
      # domain_suffixes: ["home.arpa"]
      # domain_keywords: ["lan"]
      # domain_wildcards: ["*.local"]
      # domain_regexes: ['^printer[0-9]+[.]local$']
```

`nameserver` 定义上游，`default_nameserver`、`direct_nameserver`、`proxy_server_nameserver`、`fallback_nameserver` 和 `rules[].nameserver` 引用这些名称。`bootstrap_nameserver` 用于解析上游自身的域名。`hosts` 覆盖地址，`cache` 控制缓存，`fake_ip` 服务于 TUN DNS。匹配条件及并发、回退行为见 [DNS 配置](dns.md)。

### 路由和规则数据

```yaml
routing:
  resolve_destination: true  # 需要目标 IP 时才解析域名，默认 false
  sniff:
    enabled: false
    inbounds: []  # 空列表适用所有支持嗅探的入站，也可引用 inbounds 下的 tun_in
    mode: route_only  # 可改为 override_destination，允许使用嗅探域名拨号
    only_missing_domain: true
    timeout: "100ms"
    protocols:
      http: [80, 8080]
      tls: [443, 8443]
      quic: [443, 8443]
    skip_destination_cidrs: []
  rules:
    - match:
        domains: ["ads.example.net"]
      outbound: block
    # 下面按需选择路由匹配条件，同一规则中的各项须同时成立
    # - match:
    #     domain_suffixes: ["example.org"]
    #     domain_source: auto  # 可选 original、sniffed、sni 或 http_host
    #     domain_keywords: ["keyword"]
    #     domain_wildcards: ["*.example.org"]
    #     domain_regexes: ['^service[0-9]+[.]example[.]org$']
    #     geosite: ["cn"]
    #     rule_set: [office]
    #     ip_cidrs: ["192.0.2.0/24"]
    #     geoip: ["cn"]
    #     source_ip_cidrs: ["192.168.0.0/16"]
    #     source_geoip: ["private"]
    #     destination_ports: [443, "8000-8080"]
    #     source_ports: ["1024-65535"]
    #     network: tcp  # 或 udp
    #     sniffed_protocols: [tls, quic]  # 匹配嗅探识别出的协议
    #     inbounds: [local_http]
    #     and: [{ network: tcp }, { destination_ports: [443] }]
    #     or: [{ domains: ["one.example.org"] }, { domains: ["two.example.org"] }]
    #     not: { source_ip_cidrs: ["192.168.1.100/32"] }
    #   outbound: direct
  default_outbound: proxy

# geodata:
#   geosite:
#     url: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
#     # sha256: "replace-with-the-64-digit-sha256"  # 可选，仅远程文件
#     # file: "./geosite.dat"  # 使用本地文件时替换 url 和 sha256
#   geoip:
#     file: "./geoip.dat"  # 也可用 url 和可选的 sha256
#   refresh_interval: "24h"

# rule_providers:
#   office:  # “office”为可自定义的规则集名，供 DNS 和路由引用
#     format: native_yaml
#     file: "./rules/office.yaml"
#     # url: "https://rules.example.net/office.yaml"  # 远程方式替换 file
#     # refresh_interval: "24h"  # 仅远程方式可填
```

| 字段 | 说明 |
| --- | --- |
| `routing` | `rules` 按顺序匹配，`resolve_destination` 控制目标解析，`default_outbound` 指定兜底。各匹配条件见[路由](routing.md)，`sniff` 的用法见[流量嗅探](sniff.md)。 |
| `geodata` | `geosite` 和 `geoip` 选择本地文件或远程数据，`refresh_interval` 控制更新周期。见 [GeoSite 和 GeoIP](geodata.md)。 |
| `rule_providers` | 具名的本地或远程域名规则集。`format` 填 `native_yaml`，自定义规则文件字段见[规则提供者](rule-providers.md)。 |

规划中的功能见[代理提供者](proxy-providers.md)和[出站组](outbound-groups.md)。

## 检查与启动

```sh
oxrift check --config oxrift.yaml
oxrift run --config oxrift.yaml
```

`check` 会检查各本地代理文件中重复或重叠的监听地址。实际端口是否空闲，以及面板节点的监听地址，由 `run` 检查。
