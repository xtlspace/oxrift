# ACME 自动证书

Oxrift 可为本地 TLS 入站，以及 V2Node、Xboard 和 PPanel 托管的 TLS 入站自动签发和续期证书。默认使用 Let's Encrypt。签发的证书和私钥保存在 `oxrift.yaml` 旁的 `.oxrift-cache/acme/`，重启时复用。

## HTTP 验证

在本地代理配置的入站中填写：

```yaml
security:
  type: tls
  acme:
    domains: ["edge.example.com"]  # 客户端使用的证书域名，可填写多个
    challenge: http_01
```

托管入站在面板选「HTTP 申请」，填写节点证书域名。Oxrift 会按需启动共用的验证监听。域名的 A 和 AAAA 记录应指向可以访问验证路径的服务器，公网 TCP 80 必须可达。

80 端口由 Nginx 等 Web 服务使用时，在 `oxrift.yaml` 中填写该服务的站点目录。Oxrift 写入 `.well-known/acme-challenge/` 下的验证文件，Web 服务通过现有的 80 端口对外提供。

```yaml
acme:
  email: "ops@example.com"  # 可选，ACME 账号联系邮箱
  http_01:
    webroot: "./www"  # Web 服务的站点目录，Oxrift 需有写权限
```

| 全局字段 | 说明 |
| --- | --- |
| `acme.email` | 可选。ACME 账号联系邮箱。 |
| `acme.directory_url` | 可选。CA 的 ACME 目录地址，默认用 Let's Encrypt 正式环境。 |
| `acme.http_01.listen` | 可选。指定验证监听地址，例如 `"127.0.0.1:8080"`。使用内部端口时，公网 80 要转发验证请求到此地址。 |
| `acme.http_01.webroot` | 可选。现有 Web 服务的站点目录。相对路径从 `oxrift.yaml` 所在目录算起。与 `listen` 二选一。 |

## DNS 验证

DNS 验证支持 Cloudflare API Token，可用于公网 80 不可用或需要通配符证书的情况。在本地代理配置的入站中填写：

```yaml
security:
  type: tls
  acme:
    domains: ["*.example.com"]
    challenge: dns_01
    dns:
      provider: cloudflare
      api_token: "填入 Cloudflare API Token"
      # zone_api_token: "分开授权时填写用于查询区域的 Token"
```

Token 需要对应域名的 Zone Read 和 DNS Edit 权限。分开授权时，`zone_api_token` 用于查询区域，`api_token` 用于管理验证 TXT 记录。托管入站在面板选「DNS 申请」和 Cloudflare，并填写 DNS API Token。

## 启动和续期

`security.acme` 适用于 TLS 入站，与 `certificate_file`、`private_key` 二选一。首次签发前，该入站等待证书，其他入站照常启动。续期由 Oxrift 在后台处理，新握手使用续期后的证书，已有连接继续运行。
