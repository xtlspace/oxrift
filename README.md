# Oxrift

Oxrift 是一个用 Rust 编写特化多用户性能和单节点多实例功能的代理核心，支持包括vless、anytls在内的多种代理协议。

| 功能 | 配置文档 |
| --- | --- |
| 代理协议 | SOCKS5、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Mieru、Hysteria2、TUIC、Snell、MASQUE、NaïveProxy。见[入站](docs/inbounds/README.md)和[出站](docs/outbounds/README.md)。 |
| 传输与安全 | RAW (TCP)、WebSocket、HTTPUpgrade、HTTP/2、gRPC、QUIC、XHTTP、mKCP，以及 TLS 和 REALITY。各协议支持的组合见[传输](docs/transports/README.md)和[安全设置](docs/security/README.md)。 |
| 本机接入 | [HTTP 和 Windows 系统代理](docs/system-proxy.md)、[Windows/Linux TUN](docs/inbounds/tun.md) 和 [Fake-IP](docs/dns.md#tun-dns-和-fake-ip)。 |
| 路由与 DNS | 按域名、IP、来源和端口分流，支持规则组合、GeoSite、GeoIP 和自定义 DNS 上游。见[路由](docs/routing.md)、[Geo 数据](docs/geodata.md)和 [DNS](docs/dns.md)。 |
| 面板托管 | 通过 [V2Node](docs/panels/v2node.md) 、[Xboard 机器模式](docs/panels/xbnode.md) 或 [PPanel](docs/panels/ppanel.md) 同步节点和用户，并上报流量。 |

## Linux 一键安装

适用于运行 systemd 的 x86_64 和 ARM64 Linux，要求 glibc 2.35 或更新版本，并已安装 `curl`。用 root 用户执行其中一条。

**安装或更新 Oxrift**

```bash
curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh && bash oxrift-install.sh
```

**安装并接入 V2Node 面板**

```bash
curl -fsSLo oxrift-install.sh https://raw.githubusercontent.com/hajidishu/oxrift/main/scripts/install.sh && bash oxrift-install.sh --interface v2node --api-host 'https://panel.example.com' --node-id '12' --api-key '你的节点通讯密钥'
```

`--interface` 指定面板 API 接口，目前支持 `v2node`。把示例中的地址、ID 和密钥换成面板提供的值。一个面板有多个节点时，可以写 `--node-id '12,13'`。脚本会生成 `/etc/oxrift/oxrift.yaml` 并启动开机自启的 `oxrift.service`，节点和用户由面板下发。更新时会保留原有配置。更换面板或接入多个面板的写法见 [V2Node 配置](docs/panels/v2node.md)。

用 `journalctl -u oxrift -f` 查看同步日志。需要手动添加节点时，参见[本地配置](docs/configuration.md)，保存后运行 `systemctl restart oxrift`。

## 手动运行

从 v0.0.2 起，可以在 [GitHub Releases](https://github.com/hajidishu/oxrift/releases) 直接下载对应系统的可执行文件。Linux 下载后要赋予执行权限，例如 `chmod +x oxrift-linux-amd64`。Windows 使用 `oxrift-windows-amd64.exe`。项目和第三方许可证可在发布页单独下载。

也可以在仓库根目录用 Rust 1.92 或更新版本编译。

```sh
cargo build --release --locked -p oxrift
```

在同一目录创建下面两个文件。`oxrift.yaml` 指定配置来源，`config.yaml` 定义代理行为。

**`oxrift.yaml`**

```yaml
schema_version: 2
config_files:
  personal: "./config.yaml"  # “personal”为可自定义的配置实例名
```

**`config.yaml`**

```yaml
inbounds:
  local:  # “local”为可自定义的入站名
    protocol: socks5
    listen: "127.0.0.1:1080"
```

在配置文件所在目录运行程序。例如在 Linux x86_64 上运行 `./oxrift-linux-amd64 run --config oxrift.yaml`，在 Windows PowerShell 中运行 `.\oxrift-windows-amd64.exe run --config oxrift.yaml`。如果是从源码编译，仓库根目录下的可执行文件路径如下。

```sh
./target/release/oxrift run --config oxrift.yaml
```

把应用的 SOCKS5 代理地址设为 `127.0.0.1:1080`。此示例的流量默认直连。要经远程代理转发，在 `config.yaml` 中添加[出站](docs/outbounds/README.md)，并在[路由](docs/routing.md)中将其设为默认出站。

## 配置文档

- [在线文档](https://hajidishu.github.io/oxrift/)
- [配置参考](docs/configuration.md) · [服务端与客户端示例](docs/configuration-example.md)
- [V2Node 面板接入](docs/panels/v2node.md) · [Xboard 机器模式](docs/panels/xbnode.md) · [PPanel 接入](docs/panels/ppanel.md) · [VLESS](docs/inbounds/vless.md) · [VMess](docs/inbounds/vmess.md)
- [待办功能](docs/TODO.md)
