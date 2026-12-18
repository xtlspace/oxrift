# REALITY

REALITY 配置放在入站或出站的 `security` 下，`type` 填写 `reality`。VLESS 可搭配 [RAW](../transports/raw.md)、[gRPC](../transports/grpc.md) 或 [XHTTP 的 HTTP/2 模式](../transports/xhttp.md#http-版本)。

[AnyTLS 入站](../inbounds/anytls.md)和[出站](../outbounds/anytls.md)使用原生 TCP，可直接搭配 REALITY。

## 入站

```yaml
security:
  type: reality
  target: "www.example.net:443"
  server_names: ["www.example.net"]
  private_key: { file: "./certs/reality.key" }
  short_ids: ["0123456789abcdef"]
```

| 字段 | 说明 |
| --- | --- |
| `target` | 必填。握手目标地址，格式为 `主机:端口`。 |
| `server_names` | 必填。允许客户端使用的服务器名称列表。 |
| `private_key` | 必填。`file` 填写保存 REALITY 私钥字符串的文件路径。 |
| `short_ids` | 必填。短 ID 列表。每项至多 16 个十六进制字符，长度为偶数。 |

## 出站

```yaml
security:
  type: reality
  server_name: "www.example.net"
  public_key: "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"  # 替换为服务端公钥
  short_id: "0123456789abcdef"
  fingerprint: chrome
```

| 字段 | 说明 |
| --- | --- |
| `server_name` | 必填。填写入站 `server_names` 中的一项。 |
| `public_key` | 必填。填写服务端公钥。 |
| `short_id` | 必填。填写入站 `short_ids` 中的一项。 |
| `fingerprint` | 可选。默认 `rustls`。也可选 `chrome` 或 `firefox`，版本见 [TLS 出站字段](tls.md#出站)。 |

握手字段见 [REALITY 上游示例](https://github.com/XTLS/REALITY)。
