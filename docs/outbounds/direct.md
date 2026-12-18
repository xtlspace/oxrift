# 直连出站

```yaml
outbounds:
  direct:  # 键名“direct”可自定义，协议值 direct 表示直连
    protocol: direct
    # sendThrough: origin  # 可选，使用入站实际到达的本机 IP
```

`protocol` 填写 `direct`。Oxrift 直接连接目标地址，需要解析域名时使用 [DNS 配置](../dns.md)。可用 [`sendThrough`](README.md#绑定出站源-ip) 指定源地址。
