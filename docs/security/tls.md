# TLS

TLS 配置放在入站或出站的 `security` 下，`type` 填写 `tls`。

## 入站

```yaml
security:
  type: tls
  certificate_file: "./certs/edge.crt"
  private_key:
    file: "./certs/edge.key"
```

| 字段 | 说明 |
| --- | --- |
| `certificate_file` | 使用本机证书时必填。PEM 证书链文件路径。 |
| `private_key` | 使用本机证书时必填。`file` 填写 PEM 私钥文件路径。 |
| `acme` | 可选。自动签发和续期，与证书文件配置二选一。见 [ACME 自动证书](acme.md)。 |
| `alpn` | 可选。允许协商的协议列表。省略时按选定传输使用默认值。 |

## 出站

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
  fingerprint: chrome
```

| 字段 | 说明 |
| --- | --- |
| `server_name` | 可选。用于服务器身份校验和 SNI 的域名。省略时按出站 `server` 校验证书身份。 |
| `ca_file` | 可选。用于信任私有证书颁发机构的 PEM 文件。 |
| `pinned_peer_cert_sha256` | 可选。固定服务端叶证书的 SHA-256，可填 64 位十六进制或 OpenSSL 的冒号分隔形式。和 `ca_file` 二选一。 |
| `alpn` | 可选。客户端提供的协议列表。值需与传输及服务端协商设置一致。 |
| `fingerprint` | 可选。默认 `rustls`。可选 `chrome`、`firefox`。用于流式 TLS、QUIC 和 XHTTP H3 出站。 |

出站默认验证证书链和服务器身份。WebSocket 和 HTTPUpgrade 使用 `http/1.1`，HTTP/2 和 gRPC 使用 `h2`。XHTTP 按[所选 HTTP 版本](../transports/xhttp.md#http-版本)配置。

连接自签节点时，可以把可信来源提供的证书指纹写入 `pinned_peer_cert_sha256`。启用后，出站以叶证书指纹匹配和 TLS 握手签名为依据建立信任，`server_name` 仍用于 SNI。节点更换证书时需更新指纹。

```yaml
security:
  type: tls
  server_name: "proxy.example.net"
  pinned_peer_cert_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"  # 替换为节点的证书 SHA-256
```

流式 TLS 使用 Chrome 133 或 Firefox 148 的 uTLS 模板。QUIC 使用 Chromium 156（关闭 Trust Anchor IDs）或 Firefox 148 的 HTTP/3 ClientHello。QUIC 传输参数由 Quinn 生成，HTTP/3 帧由 Oxrift 的 HTTP/3 实现处理。Hysteria2 和 TUIC 使用各自的原生 QUIC 握手。

NaïveProxy 出站的 `chrome` 指纹使用独立的握手配置。选择 H2 时可回退到 HTTP/1.1，选择 H3 时使用 NaïveProxy 的 QUIC 会话参数。Chrome 指纹会随握手发送已知且受信任的根证书标识。使用证书指纹校验时，按所填指纹验证。

使用浏览器指纹时，RAW 和 mKCP 出站默认提供 `h2` 和 `http/1.1`，可用 `alpn` 自定义。QUIC 和 XHTTP 的 HTTP/3 模式使用各自的握手配置。

`firefox` 使用完整 TLS 握手。HTTP 传输仍可复用已建立的连接。
