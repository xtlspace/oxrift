#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Oxrift 安装失败：%s\n' "$*" >&2
    exit 1
}

version=
panel_interface=
api_host=
api_key=
node_ids=
while (($#)); do
    case $1 in
        --interface|--api-host|--api-key|--node-id)
            [[ -n ${2:-} ]] || fail "$1 需要填写值。"
            case $1 in
                --interface) panel_interface=$2 ;;
                --api-host) api_host=$2 ;;
                --api-key) api_key=$2 ;;
                --node-id) node_ids=$2 ;;
            esac
            shift 2
            ;;
        -h|--help)
            printf '用法：bash install.sh [版本号] [--interface v2node --api-host URL --node-id ID[,ID] --api-key KEY]\n'
            exit 0
            ;;
        --*) fail "未知选项：$1" ;;
        *)
            [[ -z $version ]] || fail '只接受一个版本号。'
            version=$1
            shift
            ;;
    esac
done

case $panel_interface in
    '')
        [[ -z $api_host && -z $api_key && -z $node_ids ]] || fail '使用面板参数时请填写 --interface v2node。'
        ;;
    v2node)
        [[ -n $api_host && -n $api_key && -n $node_ids ]] || fail '接入 V2Node 时需要同时填写 --api-host、--node-id 和 --api-key。'
        [[ $node_ids =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]] || fail '节点 ID 必须是正整数，多个 ID 用英文逗号分隔。'
        [[ $api_host != *[[:cntrl:]]* && $api_key != *[[:cntrl:]]* ]] || fail '面板地址和密钥不能包含控制字符。'
        ;;
    *) fail '不支持指定的面板接口。当前可用接口为 v2node。' ;;
esac

yaml_string() {
    local value=${1//\\/\\\\}
    value=${value//\"/\\\"}
    printf '"%s"' "$value"
}

write_config() {
    printf 'schema_version: 2\n'
    case $panel_interface in
        v2node)
            printf '\nremote_configs:\n  panel:\n    interface: %s\n' "$panel_interface"
            printf '    url: %s\n' "$(yaml_string "$api_host")"
            printf '    token: %s\n' "$(yaml_string "$api_key")"
            printf '    node_ids: [%s]\n' "${node_ids//,/, }"
            ;;
    esac
}

[[ $EUID -eq 0 ]] || fail '请用 root 用户运行。'
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || fail '需要运行 systemd 的 Linux 系统。'

case $(uname -m) in
    x86_64) asset=oxrift-linux-amd64 ;;
    aarch64) asset=oxrift-linux-arm64 ;;
    *) fail '支持 x86_64 和 aarch64。' ;;
esac

for command in curl sha256sum systemctl useradd runuser flock; do
    command -v "$command" >/dev/null || fail "缺少命令 $command。"
done

repository=https://github.com/hajidishu/oxrift
if [[ -z $version ]]; then
    latest=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "$repository/releases/latest")
    version=${latest##*/}
fi
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] || fail '版本格式应为 v0.0.1 或 v0.0.1-aaa。'
release_url="$repository/releases/download/$version"

work_dir=$(mktemp -d)
staged_binary=
staged_config=
cleanup() {
    rm -rf -- "$work_dir"
    if [[ -n $staged_binary ]]; then
        rm -f -- "$staged_binary"
    fi
    if [[ -n $staged_config ]]; then
        rm -f -- "$staged_config"
    fi
}
trap cleanup EXIT

curl -fsSL --retry 3 "$release_url/SHA256SUMS" -o "$work_dir/SHA256SUMS"
expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
if [[ -z $expected && $version == v0.0.1 ]]; then
    command -v tar >/dev/null || fail '安装旧版压缩包需要 tar。'
    asset+=.tar.gz
    expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$work_dir/SHA256SUMS")
fi
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "找不到 $asset 的 SHA-256。"
download="$work_dir/$asset"
curl -fsSL --retry 3 "$release_url/$asset" -o "$download"
(cd "$work_dir" && printf '%s  %s\n' "$expected" "$asset" | sha256sum --check --status) \
    || fail '下载文件的 SHA-256 校验失败。'
if [[ $asset == *.tar.gz ]]; then
    tar --no-same-owner -xzf "$download" -C "$work_dir" oxrift
    download="$work_dir/oxrift"
else
    chmod u+x "$download"
fi
[[ $("$download" --version) == "oxrift ${version#v}" ]] || fail '无法运行当前版本的二进制文件。'

config_dir=/etc/oxrift
config="$config_dir/oxrift.yaml"
unit=/etc/systemd/system/oxrift.service
binary=/usr/local/bin/oxrift

exec 9>/run/lock/oxrift-install.lock
flock -n 9 || fail '另一个安装进程正在运行。'

create_config=false
if [[ ! -e $config && ! -L $config ]]; then
    create_config=true
elif [[ -n $panel_interface ]] && ! cmp -s "$config" <(write_config); then
    if [[ ! -L $config ]] && cmp -s "$config" <(printf 'schema_version: 2\n'); then
        create_config=true
    else
        fail "已有配置 $config，请在文件的 remote_configs 下修改或添加面板。"
    fi
fi

if ! id oxrift >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin oxrift
fi
if [[ ! -d $config_dir ]]; then
    install -d -m 0750 -o root -g oxrift "$config_dir"
fi
if [[ ! -d $config_dir/.oxrift-cache ]]; then
    install -d -m 0750 -o oxrift -g oxrift "$config_dir/.oxrift-cache"
fi
config_to_check=$config
if [[ $create_config == true ]]; then
    staged_config=$(mktemp "$config_dir/.oxrift.yaml.XXXXXXXX")
    write_config > "$staged_config"
    chgrp oxrift "$staged_config"
    chmod 0640 "$staged_config"
    config_to_check=$staged_config
fi

install -d "${binary%/*}"
staged_binary=$(mktemp "${binary}.XXXXXXXX")
install -m 0755 "$download" "$staged_binary"
runuser -u oxrift -- "$staged_binary" check --config "$config_to_check"
if [[ -n $staged_config ]]; then
    mv -fT -- "$staged_config" "$config"
fi
mv -fT -- "$staged_binary" "$binary"

if [[ ! -e $unit && ! -L $unit ]]; then
    cat > "$work_dir/oxrift.service" <<'UNIT'
[Unit]
Description=Oxrift proxy core
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
User=oxrift
Group=oxrift
WorkingDirectory=/etc/oxrift
ExecStart=/usr/local/bin/oxrift run --config /etc/oxrift/oxrift.yaml
Restart=on-failure
RestartSec=3s
LimitNOFILE=262144
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
    install -m 0644 "$work_dir/oxrift.service" "$unit"
fi

systemctl daemon-reload
systemctl enable oxrift.service
systemctl restart oxrift.service
systemctl is-active --quiet oxrift.service
printf 'Oxrift %s 已安装并启动。配置文件：%s\n' "$version" "$config"
