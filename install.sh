#!/bin/sh
set -eu

DEN_REPO="${DEN_REPO:-stuinx/den}"
DEN_REF="${DEN_REF:-main}"
DEN_INSTALL_DIR="${DEN_INSTALL_DIR:-/opt/den}"
DEN_MIRROR_PREFIX="${DEN_MIRROR_PREFIX:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "错误：请以 root 权限运行此脚本" >&2
    exit 1
fi

install_deps() {
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
    else
        echo "错误：无法读取 /etc/os-release" >&2
        exit 1
    fi
    case "${ID:-}" in
        debian|ubuntu)
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
                bash jq curl unzip openssl nftables iproute2 ca-certificates qrencode
            ;;
        alpine)
            apk add --no-cache \
                bash jq curl unzip openssl nftables iproute2 ca-certificates
            ;;
        *)
            echo "错误：暂不支持的系统 ${ID:-unknown}（支持 Debian / Alpine）" >&2
            exit 1
            ;;
    esac
}

fetch_archive() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "错误：需要 curl 或 wget" >&2
        exit 1
    fi
}

install_deps

tmp="$(mktemp -d "${TMPDIR:-/tmp}/den-install.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT

archive_url="${DEN_MIRROR_PREFIX}https://github.com/${DEN_REPO}/archive/refs/heads/${DEN_REF}.tar.gz"
echo "正在下载 ${archive_url} ..."
fetch_archive "$archive_url" "$tmp/den.tar.gz"
mkdir -p "$tmp/src"
tar -xzf "$tmp/den.tar.gz" -C "$tmp/src" --strip-components=1

if [ ! -f "$tmp/src/den" ] || [ ! -f "$tmp/src/lib/common.sh" ]; then
    echo "错误：下载内容缺少 den 或 lib/common.sh" >&2
    exit 1
fi

parent="$(dirname "$DEN_INSTALL_DIR")"
mkdir -p "$parent" /usr/local/bin /usr/local/lib
stage="$(mktemp -d "${parent}/.den-stage.XXXXXXXX")"
cp -R "$tmp/src/." "$stage/"
chmod 755 "$stage/den"
if [ -d "$DEN_INSTALL_DIR" ]; then
    backup="${DEN_INSTALL_DIR}.bak.$$"
    mv "$DEN_INSTALL_DIR" "$backup"
    if mv "$stage" "$DEN_INSTALL_DIR"; then
        rm -rf "$backup"
    else
        mv "$backup" "$DEN_INSTALL_DIR"
        echo "错误：替换 ${DEN_INSTALL_DIR} 失败，已恢复旧目录" >&2
        exit 1
    fi
else
    mv "$stage" "$DEN_INSTALL_DIR"
fi

ln -sf "${DEN_INSTALL_DIR}/den" /usr/local/bin/den
ln -sfn "${DEN_INSTALL_DIR}/lib" /usr/local/lib/den

if [ "$#" -gt 0 ]; then
    exec /usr/local/bin/den "$@"
fi

if [ "${DEN_NO_INTERACTIVE:-0}" != 1 ] && [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then
    if [ -f "${DEN_STATE_FILE:-/etc/den/state.json}" ]; then
        exec /usr/local/bin/den menu </dev/tty
    else
        exec /usr/local/bin/den install --wizard </dev/tty
    fi
fi

echo "已安装 $(/usr/local/bin/den version) 到 ${DEN_INSTALL_DIR}"
echo "后续步骤："
echo "  den install --wizard   # 交互式向导安装"
echo "  den install --role server  --endpoint srv.example.com --cf-token \"<TOKEN>\"   # 需先装 nginx"
echo "  den install --role landing --domain land.example.com --listen-port 14443 --public-port 24443 --cert /path/fullchain.pem --key /path/privkey.pem"
echo "  den install --role relay   --engine auto"
echo "  den install --role client  --lan-iface eth0 --lan-cidr 10.0.0.0/24"
echo "  den menu"
