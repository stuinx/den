#!/usr/bin/env bash

_den_wg_key_check() {
    local LC_ALL=C
    [[ $1 =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]
}

den_wg_genkey() (
    set +x
    local key
    key=$("${DEN_WG_BIN:-wg}" genkey 2>/dev/null) && _den_wg_key_check "$key" || return 1
    printf '%s\n' "$key"
)

den_wg_pubkey() (
    local key
    key=$("${DEN_WG_BIN:-wg}" pubkey 2>/dev/null) && _den_wg_key_check "$key" || return 1
    printf '%s\n' "$key"
)

den_wg_save_key() (
    set +x
    local key=$1 file=$2 tmp
    _den_wg_key_check "$key" && [[ ! -L $file ]] || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-wg.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    printf '%s\n' "$key" > "$tmp" && den_atomic_write_file "$file" "$tmp" 0600
)

_den_wg_read_key() (
    set +x
    local file=$1 key
    [[ -f $file && ! -L $file && -r $file && $(_den_file_mode "$file") == 600 ]] || return 1
    key=$(jq -Rser 'sub("\n$";"") | select(test("\\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\\z"))' < "$file" 2>/dev/null) || return 1
    printf '%s\n' "$key"
)

_den_wg_subnet() {
    LC_ALL=C DEN_WG_SUBNET_ARG="$1" DEN_WG_ADDRESS_ARG="${3:-}" awk -v mode="$2" '
        function ipnum(ip, octets, i, n) {
            if (split(ip, octets, /[.]/) != 4) return -1
            n = 0
            for (i = 1; i <= 4; i++) {
                if (octets[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || octets[i] + 0 > 255) return -1
                n = 256 * n + octets[i]
            }
            return n
        }
        function dotted(n) {
            return sprintf("%d.%d.%d.%d", int(n/16777216), int(n/65536)%256, int(n/256)%256, n%256)
        }
        function peer(ip, fields, n) {
            if (split(ip, fields, "/") != 2 || fields[2] !~ /^32$/) return -1
            n = ipnum(fields[1])
            return (n > network && n < broadcast && n != server) ? n : -1
        }
        BEGIN {
            if (split(ENVIRON["DEN_WG_SUBNET_ARG"], parts, "/") != 2 || parts[2] !~ /^([89]|[12][0-9]|30)$/) exit 1
            prefix = parts[2] + 0
            server = ipnum(parts[1])
            size = 2 ^ (32-prefix)
            network = int(server / size) * size
            broadcast = network + size - 1
            if (server < 0 || server <= network || server >= broadcast) exit 1
            if (mode == "info") {
                printf "%s/%d|%s|%s|%s|%d\n", dotted(network), prefix, dotted(server), dotted(network+1), dotted(broadcast-1), prefix
                exit
            }
            if (mode == "check") exit (peer(ENVIRON["DEN_WG_ADDRESS_ARG"]) < 0)
        }
        mode == "next" && (n = peer($0)) >= 0 { used[sprintf("%.0f", n)] = 1 }
        END {
            if (mode == "next" && server > network && server < broadcast) {
                for (n = network+1; n < broadcast; n++) {
                    if (n != server && !(sprintf("%.0f", n) in used)) {
                        printf "%s/32\n", dotted(n)
                        exit
                    }
                }
                exit 1
            }
        }'
}

den_wg_subnet_info() { _den_wg_subnet "$1" info </dev/null; }
den_wg_ip_in_subnet() { _den_wg_subnet "$2" check "$1" </dev/null; }

den_wg_next_peer_ip() {
    local subnet
    subnet=$(jq -er '.client.wireguard | .subnetCidr' < "$1") || return 1
    jq -r '.client.wireguard.peers[].address' < "$1" | _den_wg_subnet "$subnet" next ||
        { den_log_error 'WireGuard 网段没有可用的 Peer 地址'; return 1; }
}

den_client_wg_enable() {
    local addresses address
    addresses=$(jq -r '.client.wireguard.peers[]?.address' < "$1") || return 1
    while IFS= read -r address; do
        [[ -n $address ]] || continue
        den_wg_ip_in_subnet "$address" "$5" ||
            { den_log_error '已有 WireGuard Peer 地址与所选网段不兼容'; return 1; }
    done <<< "$addresses"
    _den_client_edit "$1" "${10}" --arg endpointHost "$2" --argjson listenPort "$3" --argjson publicPort "$4" \
        --arg subnetCidr "$5" --argjson mtu "$6" --arg interface "$7" --arg privateKeyFile "$8" --arg publicKey "$9" '
        .client.wireguard = {enabled:true,$interface,$endpointHost,$listenPort,$publicPort,$subnetCidr,
            $mtu,$privateKeyFile,$publicKey,peers:(.client.wireguard.peers // [])}'
}

den_client_wg_disable() {
    _den_client_edit "$1" "$2" '.client.wireguard.enabled=false'
}

den_client_wg_peer_add() {
    local subnet
    subnet=$(jq -er '.client.wireguard | select(.enabled==true) | .subnetCidr' < "$1") || return 1
    den_wg_ip_in_subnet "$3" "$subnet" ||
        { den_log_error 'WireGuard Peer 地址不在可分配范围内'; return 1; }
    _den_client_edit "$1" "$6" --arg name "$2" --arg address "$3" --arg publicKey "$4" --arg privateKeyFile "$5" '
        .client.wireguard.peers += [{ $name,$address,$publicKey } +
            (if $privateKeyFile=="" then {} else {$privateKeyFile} end)]'
}

den_client_wg_peer_del() {
    _den_client_edit "$1" "$3" --arg name "$2" '
        select(any(.client.wireguard.peers[]?; .name==$name)) |
        .client.wireguard.peers |= map(select(.name!=$name))'
}

den_client_wg_peer_list() {
    jq -r '.client.wireguard.peers[]? | [.name,.address,.publicKey] | join("|")' < "$1"
}

den_client_wg_status() {
    jq -r '.client.wireguard |
        if .enabled==true then "WireGuard: on (\(.interface), UDP \(.listenPort), Peers \(.peers|length))"
        else "WireGuard: off" end' < "$1"
}

den_client_wg_peer_show() (
    set +x
    local state=$1 name='' qr=0 peer address file key='<YOUR_PRIVATE_KEY>' config
    local network server first last prefix endpoint port mtu public subnet
    shift
    if [[ $# -gt 0 && $1 != --qr ]]; then name=$1; shift; fi
    if [[ $# -eq 1 && $1 == --qr ]]; then qr=1; shift; fi
    [[ $# == 0 ]] || return 1
    peer=$(jq -cer --arg name "$name" '
        (.client.wireguard.peers // []) | map(select($name=="" or .name==$name)) | first // empty' < "$state") ||
        { den_log_error '找不到 WireGuard Peer'; return 1; }
    address=$(jq -er .address <<< "$peer") || return 1
    file=$(jq -r '.privateKeyFile // ""' <<< "$peer") || return 1
    if [[ -n $file && ( -e $file || -L $file ) ]]; then
        key=$(_den_wg_read_key "$file") || { den_log_error 'WireGuard Peer 私钥文件无效'; return 1; }
    fi
    config=$(jq -er '.client.wireguard | [.subnetCidr,.endpointHost,.publicPort,.mtu,.publicKey] | join("|")' < "$state") || return 1
    IFS='|' read -r subnet endpoint port mtu public <<< "$config"
    config=$(den_wg_subnet_info "$subnet") || return 1
    IFS='|' read -r network server first last prefix <<< "$config"
    if [[ $endpoint == *:* ]]; then endpoint="[$endpoint]"; fi

    config=$(printf '[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\nMTU = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s:%s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n' \
        "$key" "$address" "$server" "$mtu" "$public" "$endpoint" "$port") || return 1
    if [[ $qr == 1 ]] && command -v "${DEN_QRENCODE_BIN:-qrencode}" >/dev/null; then
        printf '%s\n' "$config" | "${DEN_QRENCODE_BIN:-qrencode}" -t UTF8 2>/dev/null
    else
        printf '%s\n' "$config"
    fi
)

den_client_wg_render() (
    set +x
    umask 077
    local state=$1 stage=$2 manifest=$3 cfg iface listen subnet mtu key_file key value
    local conf=${DEN_WG_CONF:-$DEN_ETC_DIR/wg0.conf} script=${DEN_WG_SCRIPT:-$DEN_ETC_DIR/wg-route.sh}
    local ip=${DEN_IP_BIN:-ip} wg=${DEN_WG_BIN:-wg} unit_dir unit mode
    cfg=$(jq -er '.client.wireguard | [.interface,.listenPort,.subnetCidr,.mtu] | join("|")' < "$state") || return 1
    IFS='|' read -r iface listen subnet mtu <<< "$cfg"
    key_file=$(jq -er '.client.wireguard.privateKeyFile' < "$state") || return 1
    key=$(_den_wg_read_key "${DEN_WG_STAGE_PRIVKEY:-$key_file}") ||
        { den_log_error 'WireGuard 服务端私钥文件无效'; return 1; }
    case ${DEN_INIT:-} in
        systemd) unit_dir=${DEN_CLIENT_UNIT_DIR_SYSTEMD:-/etc/systemd/system}; unit=den-wg.service; mode=0644 ;;
        openrc) unit_dir=${DEN_CLIENT_UNIT_DIR_OPENRC:-/etc/init.d}; unit=den-wg; mode=0755 ;;
        *) return 1 ;;
    esac
    for value in "$conf" "$script" "$unit_dir/$unit"; do
        [[ $value =~ ^/[a-zA-Z0-9_./+-]+$ ]] || return 1
        [[ $value != "$key_file" ]] || return 1
        if awk -F'|' -v dest="$value" '$2==dest {found=1} END {exit !found}' "$manifest"; then return 1; fi
    done
    [[ $conf != "$script" && $conf != "$unit_dir/$unit" && $script != "$unit_dir/$unit" &&
        $ip =~ ^[a-zA-Z0-9_./+-]+$ && $wg =~ ^[a-zA-Z0-9_./+-]+$ ]] || return 1
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n' "$key" "$listen" &&
            jq -r '.client.wireguard.peers[] | "\n[Peer]\nPublicKey = \(.publicKey)\nAllowedIPs = \(.address)"' < "$state"
    } > "$stage/wg0.conf" || return 1
    cat > "$stage/wg-route.sh" <<EOF_SCRIPT || return 1
#!/bin/sh
set +x
set -eu
case "\$1" in
    start)
        if ! $ip link show dev $iface >/dev/null 2>&1; then
            $ip link add dev $iface type wireguard
        fi
        if ! ( $ip link set dev $iface mtu $mtu &&
            $ip addr replace $subnet dev $iface &&
            { $wg setconf $iface "$conf" >/dev/null 2>&1 || { echo 'WireGuard setconf failed' >&2; exit 1; }; } &&
            $ip link set dev $iface up ); then
            "\$0" stop
            exit 1
        fi
        ;;
    stop)
        if $ip link show dev $iface >/dev/null 2>&1; then
            $ip link del dev $iface || ! $ip link show dev $iface >/dev/null 2>&1
        fi
        ;;
    *) exit 2 ;;
esac
EOF_SCRIPT
    if [[ $DEN_INIT == systemd ]]; then
        cat > "$stage/$unit" <<EOF_UNIT || return 1
[Unit]
Description=den WireGuard
After=network-online.target den-tproxy.service
Wants=den-tproxy.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$script start
ExecStop=$script stop

[Install]
WantedBy=multi-user.target
EOF_UNIT
    else
        cat > "$stage/$unit" <<EOF_UNIT || return 1
#!/sbin/openrc-run
depend() { need net den-tproxy; }
start() { "$script" start; }
stop() { "$script" stop; }
EOF_UNIT
    fi
    chmod 0600 "$stage/wg0.conf" && chmod 0755 "$stage/wg-route.sh" &&
        chmod "$mode" "$stage/$unit" &&
        printf 'wg0.conf|%s|0600\nwg-route.sh|%s|0755\n%s|%s/%s|%s\n' \
            "$conf" "$script" "$unit" "$unit_dir" "$unit" "$mode" >> "$manifest"
)
