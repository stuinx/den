#!/usr/bin/env bash

_den_landing_check() {
    den_state_validate "$1" && jq -e '.role=="landing" and
        all(.landing.users[].id; test("\\S") and (test("[[:cntrl:]]")|not))' "$1" >/dev/null
}

den_landing_build_state() (
    local ep path tmp dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}
    ep=$(den_server_parse_endpoint "$1") || return 1
    path=${4:-$(den_server_default_path "$3")} || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-landing.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -n --arg domain "${ep%|*}" --argjson listenPort "${ep#*|}" --arg public "${7:-${ep#*|}}" \
        --arg id "$2" --arg uuid "$3" --arg path "$path" --arg connectHost "${8:-}" --arg cp "${9:-}" \
        --arg certFile "${5:-$dir/fullchain.pem}" --arg keyFile "${6:-$dir/privkey.pem}" '
        def number: select(test("\\A[0-9]+\\z"))|tonumber;
        {schemaVersion:1,role:"landing",landing:({$domain,$listenPort,publicPort:($public|number),
        $path,users:[{$id,$uuid}],cert:{$certFile,$keyFile}} +
        (if $connectHost=="" then {} else {$connectHost} end) +
        (if $cp=="" then {} else {connectPort:($cp|number)} end))}' > "$tmp" &&
        _den_landing_check "$tmp" && cat "$tmp"
)

den_landing_user_add() { _den_user_add landing "$@"; }
den_landing_user_del() { _den_user_edit landing "$1" "$2" '' "$3"; }
den_landing_user_list() { _den_landing_check "$1" && jq -r '.landing.users[].id' "$1"; }
den_landing_cert_import() { _den_cert_replace landing 0 "$@"; }
den_landing_cert_issue() { _den_cert_issue landing "$@"; }
den_landing_cert_renew_hook() { _den_cert_renew_with_sync landing "$@"; }

den_landing_share_info() {
    local state=$1 id='' qr=0 bin=${DEN_QRENCODE_BIN:-qrencode} domain listen public host port uuid path link
    shift
    if [[ $# -gt 0 && $1 != --qr ]]; then id=$1; shift; fi
    if [[ ${1:-} == --qr ]]; then qr=1; shift; fi
    [[ $# == 0 ]] && _den_landing_check "$state" || return 1
    IFS='|' read -r domain listen public host port <<< "$(jq -r '.landing |
        [.domain,.listenPort,.publicPort,(.connectHost//.domain),(.connectPort//.publicPort)]|join("|")' "$state")"
    path=$(jq -r .landing.path "$state") || return 1
    [[ -n $id ]] || id=$(jq -er '.landing.users[0].id' "$state") || return 1
    uuid=$(jq -er --arg id "$id" '.landing.users[]|select(.id==$id)|.uuid' "$state") || return 1
    link="vless://$uuid@$host:$port?encryption=none&security=tls&type=xhttp&sni=$domain&path=$(den_server_url_encode "$path")#$(den_server_url_encode "$id")"
    printf 'Address: %s\nDomain: %s\nListenPort: %s\nPublicPort: %s\nConnectHost: %s\nConnectPort: %s\nUUID: %s\nPath: %s\nTLS: tls\nSNI: %s\nTransport: xhttp\nDoH: none\nLink: %s\n' \
        "$(den_format_endpoint "$host" "$port")" "$domain" "$listen" "$public" "$host" "$port" "$uuid" "$path" "$domain" "$link"
    if [[ $qr == 1 ]] && command -v "$bin" >/dev/null; then "$bin" -t UTF8 -s 1 -m 1 "$link"; fi
}

_den_xray_unit() {
    local stage=$1 manifest=$2 conf=$3 units=$4 bin=${DEN_XRAY_BIN:-xray} unit mode
    if [[ $bin != /* ]]; then bin=$(command -v "$bin" || :); fi
    [[ $bin == /* ]] || bin=${DEN_BIN_DIR:-/usr/local/bin}/xray
    [[ $bin =~ ^/[a-zA-Z0-9_./+-]+$ && $conf =~ ^/[a-zA-Z0-9_./+-]+$ ]] || return 1
    case ${DEN_INIT:-} in
        systemd)
            unit=den-xray.service; mode=0644
            cat > "$stage/$unit" <<EOF || return 1
[Unit]
After=network.target
[Service]
ExecStart=$bin run -config $conf
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
            ;;
        openrc)
            unit=den-xray; mode=0755
            cat > "$stage/$unit" <<EOF || return 1
#!/sbin/openrc-run
command="$bin"
command_args="run -config $conf"
command_background=yes
pidfile="/run/den-xray.pid"
depend() { need net; }
EOF
            ;;
        *) return 1 ;;
    esac
    chmod "$mode" "$stage/$unit" && printf '%s|%s/%s|%s\n' "$unit" "$units" "$unit" "$mode" >> "$manifest"
}

den_landing_ipv6_set() { _den_ipv6_set landing "$@"; }
den_landing_ipv6_status() { _den_ipv6_status landing "$@"; }

den_landing_render() (
    local stage=$2 manifest=$3 conf=${DEN_LANDING_XRAY_CONF:-$DEN_ETC_DIR/xray-landing.json}
    local units=${DEN_LANDING_UNIT_DIR_SYSTEMD:-${DEN_SERVER_UNIT_DIR_SYSTEMD:-/etc/systemd/system}}
    if [[ ${DEN_INIT:-} == openrc ]]; then units=${DEN_LANDING_UNIT_DIR_OPENRC:-${DEN_SERVER_UNIT_DIR_OPENRC:-/etc/init.d}}; fi
    umask 077
    _den_landing_check "$1" || return 1
    jq '.landing | {inbounds:[{listen:(if .ipv6 then "::" else "0.0.0.0" end),port:.listenPort,protocol:"vless",
        settings:{decryption:"none",clients:[.users[]|{id:.uuid}]},
        streamSettings:{network:"xhttp",security:"tls",tlsSettings:{alpn:["h2","http/1.1"],
        certificates:[{certificateFile:.cert.certFile,keyFile:.cert.keyFile}]},xhttpSettings:{path:.path}}}],outbounds:[{protocol:"freedom"}]}' \
        "$1" > "$stage/xray-landing.json" || return 1
    den_render_bbr > "$stage/99-den-bbr.conf" && chmod 0644 "$stage/99-den-bbr.conf" &&
        chmod 0600 "$stage/xray-landing.json" || return 1
    cat > "$manifest" <<EOF || return 1
xray-landing.json|$conf|0600
99-den-bbr.conf|${DEN_LANDING_SYSCTL_CONF:-${DEN_SERVER_SYSCTL_CONF:-/etc/sysctl.d/99-den-bbr.conf}}|0644
EOF
    _den_xray_unit "$stage" "$manifest" "$conf" "$units"
)

den_landing_validate() (
    umask 077
    local conf=$2/xray-landing.json
    _den_landing_check "$1" && [[ -s $3 ]] && ! grep -Eq 'nginx|mosdns' "$3" &&
        jq -se 'length==1 and (.[0]|type=="object")' "$conf" >/dev/null || return 1
    if [[ -f $2/fullchain.pem ]]; then
        jq --arg c "$2/fullchain.pem" --arg k "$2/privkey.pem" \
            '.inbounds[0].streamSettings.tlsSettings.certificates=[{certificateFile:$c,keyFile:$k}]' \
            "$conf" > "$2/test.json" || return 1
        conf=$2/test.json
    fi
    "${DEN_XRAY_BIN:-xray}" run -test -config "$conf" >/dev/null 2>&1
)
