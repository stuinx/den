#!/usr/bin/env bash

den_client_perf_flowtable_set() {
    [[ $# == 3 && ( $2 == true || $2 == false ) ]] || return 1
    _den_client_edit "$1" "$3" --argjson enabled "$2" '.client.perf.flowtable=$enabled'
}

den_client_perf_cake_set() {
    [[ ( $# == 3 || $# == 4 ) && ( $2 == true || $2 == false ) ]] || return 1
    local bandwidth=null
    if [[ $# == 4 && $2 == true ]]; then bandwidth=$(jq -n --arg rate "$3" '$rate') || return 1; fi
    _den_client_edit "$1" "${!#}" --argjson enabled "$2" --argjson bandwidth "$bandwidth" '
        .client.perf.cake=$enabled |
        if $bandwidth!=null then .client.perf.cakeBandwidth=$bandwidth else . end'
}

den_client_perf_status() {
    jq -r '.client.perf |
        def flag: if .==true then "on" else "off" end;
        "性能调优: flowtable=\(.flowtable|flag), cake=\(.cake|flag)" +
        (if .cake==true and (.cakeBandwidth // "")!="" then " (\(.cakeBandwidth))" else "" end)' "$1"
}

den_perf_probe_flowtable() (
    local iface=${1:-lo} probe
    if [[ -n ${DEN_PERF_FLOWTABLE_PROBE_CMD:-} ]]; then
        "$DEN_PERF_FLOWTABLE_PROBE_CMD" "$iface"
        return
    fi
    [[ $(uname -s) == Linux && $iface =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$ ]] || return 1
    probe=$(mktemp "${TMPDIR:-/tmp}/den-flowtable.XXXXXXXX") || return 1
    trap 'rm -f "$probe"' EXIT
    cat > "$probe" <<EOF || return 1
table inet den_flowtable_probe_$$ {
    flowtable den_ft {
        hook ingress priority filter;
        devices = { "$iface" };
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip protocol { tcp, udp } ct state established flow add @den_ft
    }
}
EOF
    "${DEN_NFT_BIN:-nft}" -c -f "$probe"
)

den_perf_probe_cake() {
    local tc=${DEN_TC_BIN:-tc} help
    if [[ -n ${DEN_PERF_CAKE_PROBE_CMD:-} ]]; then
        "$DEN_PERF_CAKE_PROBE_CMD"
        return
    fi
    [[ $(uname -s) == Linux ]] && command -v "$tc" >/dev/null || return 1
    modinfo sch_cake >/dev/null 2>&1 && return 0
    grep -q '^sch_cake ' /proc/modules 2>/dev/null && return 0
    help=$("$tc" qdisc help 2>&1 || true)
    grep -qi cake <<< "$help"
}

_den_kernel_virt() {
    local virt='' cmd=${DEN_VIRT_CMD:-systemd-detect-virt}
    if command -v "$cmd" >/dev/null; then
        virt=$("$cmd" "$@" 2>/dev/null || true)
    fi
    if [[ -z ${DEN_VIRT_CMD:-} ]]; then
        if [[ -f /.dockerenv ]]; then virt=docker
        elif [[ -f /run/.containerenv ]]; then virt=podman
        elif [[ -r /proc/1/environ && ( -z $virt || $virt == none ) ]]; then
            virt=$(tr '\000' '\n' < /proc/1/environ 2>/dev/null |
                awk -F= '$1=="container" && !seen++ {print $2}' || true)
        fi
    fi
    printf '%s\n' "${virt:-none}"
}

den_kernel_status() (
    local os arch kernel virt qdisc cc
    local dir=${DEN_APT_SOURCES_DIR:-/etc/apt/sources.list.d} zabbly=无 xanmod=无
    if den_detect_os kernel 2>/dev/null; then os="$DEN_OS $DEN_OS_VERSION"
    else os=$("${DEN_UNAME_CMD:-uname}" -s 2>/dev/null || true); fi
    if den_detect_arch 2>/dev/null; then arch=$DEN_ARCH
    else arch=$("${DEN_UNAME_CMD:-uname}" -m 2>/dev/null || true); fi
    kernel=$("${DEN_UNAME_CMD:-uname}" -r 2>/dev/null || true)
    virt=$(_den_kernel_virt)
    qdisc=$("${DEN_SYSCTL_CMD:-sysctl}" -n net.core.default_qdisc 2>/dev/null || true)
    cc=$("${DEN_SYSCTL_CMD:-sysctl}" -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
    if [[ -f $dir/zabbly-kernel-stable.sources ]] ||
        grep -Eq 'https://pkgs\.zabbly\.com/kernel/' "$dir"/*.sources "$dir"/*.list 2>/dev/null; then zabbly=有; fi
    if [[ -f $dir/xanmod-release.list ]] ||
        grep -Eq 'https://deb\.xanmod\.org([ /]|$)' "$dir"/*.sources "$dir"/*.list 2>/dev/null; then xanmod=有; fi
    printf '系统: %s\n架构: %s\n当前内核: %s\n虚拟化/容器: %s\ndefault_qdisc: %s\ntcp_congestion_control: %s\nZabbly 源: %s\nXanMod 源: %s\n' \
        "${os:-未知}" "${arch:-未知}" "${kernel:-未知}" "$virt" "${qdisc:-未知}" "${cc:-未知}" "$zabbly" "$xanmod"
)

den_kernel_install() (
    local kind=${1:-} variant=${2:-} codename virt work
    local keydir=${DEN_APT_KEYRING_DIR:-/etc/apt/keyrings} sources=${DEN_APT_SOURCES_DIR:-/etc/apt/sources.list.d}
    local apt=${DEN_APT_CMD:-apt-get} key source url package
    [[ ${DEN_OS:-} == debian ]] || { den_log_error '自定义内核仅支持 Debian'; return 1; }
    virt=$(_den_kernel_virt --container)
    case $virt in
        lxc*|docker|podman|container*|systemd-nspawn|openvz|wsl|proot|rkt|pouch|chroot)
            den_log_error "容器环境禁止安装自定义内核（${virt}）"; return 1 ;;
    esac
    if [[ -z ${DEN_VIRT_CMD:-} && $virt != none ]]; then
        den_log_error "容器环境禁止安装自定义内核（${virt}）"
        return 1
    fi
    codename=$(awk -F= '$1=="VERSION_CODENAME" {print $2; exit}' "${DEN_OS_RELEASE_FILE:-/etc/os-release}" 2>/dev/null) || codename=''
    codename=${codename#\"}
    codename=${codename%\"}
    codename=${codename#\'}
    codename=${codename%\'}
    if [[ -z $codename ]]; then
        case ${DEN_OS_VERSION:-} in
            13) codename=trixie ;; 12) codename=bookworm ;; 11) codename=bullseye ;;
        esac
    fi
    [[ $codename =~ ^[a-z][a-z0-9-]*$ ]] || { den_log_error '无法确定 Debian codename'; return 1; }
    case $kind in
        zabbly)
            [[ ${DEN_ARCH:-} == amd64 || ${DEN_ARCH:-} == arm64 ]] || { den_log_error 'Zabbly 仅支持 amd64 和 arm64'; return 1; }
            [[ -z $variant ]] || { den_log_error 'Zabbly 不接受 --variant'; return 1; }
            key=$keydir/zabbly.asc
            source=$sources/zabbly-kernel-stable.sources
            url=https://pkgs.zabbly.com/key.asc
            package=linux-zabbly ;;
        xanmod)
            [[ ${DEN_ARCH:-} == amd64 ]] || { den_log_error 'XanMod 仅支持 amd64'; return 1; }
            variant=${variant:-x64v3}
            case $variant in x64v1|x64v2|x64v3|x64v4) ;; *) den_log_error 'XanMod variant 无效'; return 1 ;; esac
            key=$keydir/xanmod-archive-keyring.gpg
            source=$sources/xanmod-release.list
            url=https://dl.xanmod.org/archive.key
            package=linux-xanmod-$variant ;;
        *) den_log_error '未知内核发行方'; return 1 ;;
    esac
    command -v "$apt" >/dev/null || { den_log_error '找不到 apt-get'; return 1; }
    work=$(mktemp -d "${TMPDIR:-/tmp}/den-kernel.XXXXXXXX") || return 1
    trap 'rm -rf "$work"' EXIT
    if ! den_fetch_url "$url" "$work/download"; then
        den_log_error "下载 $kind 公钥失败"; return 1
    fi
    if [[ $kind == zabbly ]]; then
        mv "$work/download" "$work/key" || return 1
        cat > "$work/source" <<EOF || return 1
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/kernel/stable
Suites: $codename
Components: main
Architectures: $DEN_ARCH
Signed-By: $key
EOF
    else
        if [[ -n ${DEN_GPG_CMD:-} ]]; then
            "$DEN_GPG_CMD" --dearmor < "$work/download" > "$work/key" || return 1
        elif command -v gpg >/dev/null; then
            gpg --no-options --batch --homedir "$work" --dearmor < "$work/download" > "$work/key" || return 1
        else
            den_log_error '缺少 gpg，无法转换 XanMod 公钥'; return 1
        fi
        printf 'deb [signed-by=%s] https://deb.xanmod.org releases main\n' "$key" > "$work/source" || return 1
    fi
    [[ -s $work/key ]] || { den_log_error '公钥文件为空'; return 1; }
    (umask 022; mkdir -p "$keydir" "$sources") &&
        den_atomic_write_file "$key" "$work/key" 0644 &&
        den_atomic_write_file "$source" "$work/source" 0644 || return 1
    "$apt" update && "$apt" install -y "$package" || return 1
    printf '已安装 %s。请手动重启后运行 uname -r 核验。\n' "$package"
)
