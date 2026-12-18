# PPanel

在 PPanel 的「维护 → 服务器」中添加服务器，启用要运行的入站，再将订阅节点关联到相应的入站。复制服务器 ID 和节点密钥，在 `oxrift.yaml` 中配置。

```yaml
schema_version: 2
remote_configs:
  ppanel_hk:  # “ppanel_hk”为可自定义的连接名
    interface: ppanel
    url: https://panel.example.com
    server_ids: [3]
    secret_key: "填入 PPanel 节点密钥"
```

| 字段 | 说明 |
| --- | --- |
| `interface` | 必填，填 `ppanel`。 |
| `url` | 必填，填 PPanel 管理端生成的节点 API 基础地址。 |
| `server_ids` | 必填，填一个或多个服务器 ID。Oxrift 自动加载每台服务器下启用的监听。 |
| `secret_key` | 必填，填面板提供的节点密钥。 |
| `max_user_staleness` | 可选，默认 `"30m"`。用户同步中断超过此时间后，停止接受新的用户连接。 |
| `tls_certificates` | 可选，配置本机已有的证书和私钥。 |

## 监听与用户

支持 PPanel 2.1 的兼容模式和监听实例模式。兼容模式按协议识别入口。监听实例模式使用面板分配的监听 UUID，允许同一服务器运行多个 VLESS 等同协议入口。不同入口各自同步用户和统计流量。

同步使用 PPanel 的 JSON 接口。监听列表或配置更新后，Oxrift 会重新创建该服务器的监听，原有连接需要重连。设备数由面板按订阅统一判定。有限额的订阅首次从一个 IP 接入时会申请租约，有效期内可复用。

监听实例的流量批次保存到 `oxrift.yaml` 旁的 `.oxrift-cache/ppanel/`。重报沿用原监听、原配置修订号和批次 ID。确认结果后清除该批次。兼容模式下，送出后无法确认的批次会保留在本机以供核对。

## 支持的配置

支持 VLESS、VMess、Trojan、Shadowsocks 经典 AEAD 和 2022 AES、Hysteria2、TUIC v5、AnyTLS 和 Mieru。传输和安全设置需使用 Oxrift 支持的组合。支持面板的域名 DNS 规则、域名拦截和常用的结构化代理出站。

TLS 可以选择 PPanel 的自签模式。Oxrift 在本机保存证书，并把证书指纹回报给面板。使用现有证书时，键填 `服务器 ID/监听 UUID`。兼容模式下用 `服务器 ID/协议名`。相对路径以 `oxrift.yaml` 所在目录为准。

```yaml
remote_configs:
  ppanel_hk:  # “ppanel_hk”为可自定义的连接名
    interface: ppanel
    url: https://panel.example.com
    server_ids: [3]
    secret_key: "填入 PPanel 节点密钥"
    tls_certificates:
      "3/6681a48f-6d42-4b71-93bf-1d2637db9874":  # 换成实际的服务器 ID 和监听 UUID
        certificate_file: "./certs/fullchain.pem"
        private_key_file: "./certs/privkey.pem"
      # "3/vless":  # 兼容模式下使用服务器 ID 和协议名
      #   certificate_file: "./certs/fullchain.pem"
      #   private_key_file: "./certs/privkey.pem"
```

面板 TLS 选择「HTTP 申请」或「DNS 申请」时，Oxrift 使用对应监听的 SNI 自动签发和续期。见 [ACME 自动证书](../security/acme.md)。

面板下发的 ECH、PROXY protocol 或原生核心出站 JSON 等暂未适配的配置会产生配置错误。
