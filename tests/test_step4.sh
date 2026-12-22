#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.step4.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp" DEN_ETC_DIR="$tmp/etc" DEN_RUN_DIR="$tmp/run"
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N DEN_MOSDNS_VALIDATE_CMD
for lib in common platform service state txn server; do source "$root/lib/$lib.sh"; done
cd "$tmp"
DEN_NGINX_CONF=$tmp/nginx
DEN_SERVER_SYSCTL_CONF=$tmp/bbr
DEN_SERVER_WWW_DIR=$tmp/www
DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/systemd
DEN_SERVER_UNIT_DIR_OPENRC=$tmp/openrc
DEN_SERVER_XRAY_SOCK=$tmp/run/x.sock
DEN_SERVER_MOSDNS_PORT=1153
DEN_SERVER_UPSTREAM_DNS=9.9.9.9
DEN_CERT_DIR=$tmp/ssl
DEN_CF_TOKEN_FILE=$tmp/token
DEN_SERVER_XRAY_CONF=$tmp/etc/xray.json
DEN_SERVER_MOSDNS_CONF=$tmp/etc/mos.yaml
DEN_XRAY_BIN=mock_xray
DEN_MOSDNS_BIN=mock_mos
DEN_NGINX_BIN=mock_nginx
DEN_QRENCODE_BIN=mock_qr
DEN_ACME_BIN=mock_acme
DEN_OPENSSL_BIN=mock_ssl
DEN_SVC_RUNNER=mock_service
fail=''
passed=0
check() {
    if "$@"; then passed=$((passed+1)); else
        printf 'FAIL line %s (%d passed)\n' "${BASH_LINENO[0]}" "$passed" >&2
        exit 1
    fi
}
reject() { ! "$@" >/dev/null 2>&1; }
mock_xray() {
    [[ $* == "run -test -config "* && -s $4 && $fail != xray ]]
}
mock_mos() {
    [[ $1 == start && $2 == -c ]] && grep -Fq '127.0.0.1:0"' "$3" &&
        touch "$tmp/mos-called" && [[ $fail != mos ]]
}
mock_nginx() {
    [[ $1 == -t && $fail != nginx ]] || return 1
    if [[ $# -gt 1 ]]; then
        [[ $2 == -c ]] && grep -Fq "include \"${3%/*}/nginx.conf\";" "$3"
    fi
}
mock_qr() {
    [[ $* == "-t UTF8 -s 1 -m 1 vless://"* ]] && printf '%s' "$7" > qr
}
mock_service() {
    [[ $* == 'systemctl reload nginx' ]] && touch reload && [[ $fail != reload ]]
}
mock_ssl() {
    case "$*" in
        *-checkend*) [[ $fail != expired ]] ;;
        pkey*) if [[ $fail == mismatch ]]; then echo other; else echo pub; fi ;;
        x509*) echo pub ;;
        *) return 1 ;;
    esac
}
mock_acme() {
    [[ $CF_Token == "$fixture" ]] || return 1
    case "$*" in
        "--issue --dns dns_cf -d *.srv.example.com -d *.example.com -d example.com") touch issued ;;
        "--install-cert -d *.srv.example.com "*".next"*--reloadcmd*den_server_cert_renew_hook*) test -f issued ;;
        *) return 1 ;;
    esac
}
host=srv.example.com
check test "$(den_server_parse_endpoint "$host")" = "$host|443"
check test "$(den_server_parse_endpoint "$host:8443")" = "$host|8443"
for bad in '' ':443' 'a b' https://srv.example.com "$host/path" "$host:" "$host:0" "$host:65536" "$host:abc"; do
    check reject den_server_parse_endpoint "$bad"
done
u=$(den_server_gen_uuid)
v=$(den_server_gen_uuid)
check grep -Eq '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' <<< "$u"
check den_server_build_state "$host" one "$u" > a
check test "$(jq -r .server.path a)" = "/${u: -6}"
check den_server_user_add a 'two +2' "$v" b
check test "$(_den_file_mode b)" = 600
check test "$(den_server_user_list b)" = $'one\ntwo +2'
check reject den_server_user_add b one c
check reject den_server_user_add b three "$u" c
check reject den_server_user_add b '' c
check reject den_server_user_add b three bad c
check den_server_user_del b one c
check test "$(den_server_user_list c)" = 'two +2'
check test "$(_den_file_mode c)" = 600
check reject den_server_user_del c missing d
check den_server_user_add c three d
check reject den_server_share_info c one
fixture="dummy-$RANDOM-$RANDOM"
check den_server_save_cf_token "$fixture" > log 2>&1
check test "$(_den_file_mode token)" = 600
check test "$(cat token)" = "CF_Token='$fixture'"
check reject den_server_save_cf_token ''
check reject den_server_save_cf_token $'bad\nvalue'
check reject den_server_save_cf_token "bad'quote"
check den_server_cert_issue "$host" token >> log 2>&1
chmod 644 token
check reject den_server_cert_issue "$host" token
chmod 600 token
check reject grep -Fq "$fixture" log
for port in 443 8443; do
    endpoint=$host
    if [[ $port == 8443 ]]; then endpoint=$host:8443; fi
    jq --argjson p "$port" '.server.port=$p | .server.path="/x+y/sub"' b > candidate
    check den_server_share_info candidate 'two +2' --qr > share
    check grep -Fxq "Address: $endpoint" share
    check grep -Fxq "DoH: https://$endpoint/dq" share
    check grep -Fxq "Link: vless://$v@$host:$port?encryption=none&security=tls&type=xhttp&sni=$host&path=%2Fx%2By%2Fsub#two%20%2B2" share
    check test "$(cat qr)" = "$(sed -n 's/^Link: //p' share)"
    check reject grep -Fq "$fixture" share
done
check den_server_share_info b > share
check grep -Fxq "UUID: $u" share
mkdir stage
for path in / /dq /dq/sub '/foo;bar'; do
    jq --arg path "$path" '.server.path=$path' b > bad
    check reject den_server_render bad stage stage/manifest
done
apply() { den_txn_apply "$1" den_server_render den_server_validate true; }
for DEN_INIT in systemd openrc; do
    check apply candidate
    check cmp -s candidate "$DEN_STATE_FILE"
    check test -f mos-called
    rm mos-called
    check jq -e --slurpfile s candidate --arg sock "$DEN_SERVER_XRAY_SOCK" '
        .inbounds[0] | .listen==$sock and .protocol=="vless" and .streamSettings.network=="xhttp" and
        .streamSettings.xhttpSettings.path==$s[0].server.path and
        ([.settings.clients[].id]==[$s[0].server.users[].uuid])' "$DEN_SERVER_XRAY_CONF" >/dev/null
    for item in 'listen 8443 ssl;' 'http2 on;' "grpc_pass grpc://unix:$DEN_SERVER_XRAY_SOCK;" \
        'upstream den_doh {' 'server 127.0.0.1:1153;' 'keepalive 16;' 'proxy_set_header Connection "";' \
        'ssl_session_cache shared:DEN_SSL:10m;' 'ssl_buffer_size 4k;' 'ssl_session_tickets off;' \
        'client_max_body_size 0;' 'grpc_socket_keepalive on;' 'grpc_buffer_size 16k;' \
        'location = /dq' 'proxy_pass http://den_doh/dq;' 'location / {' 'Host $host;' 'X-Real-IP $remote_addr;'; do
        check grep -Fq "$item" nginx
    done
    check grep -Fq 'listen: "127.0.0.1:1153"' etc/mos.yaml
    check grep -Fq 'path: "/dq"' etc/mos.yaml
    check grep -Fq 'addr: "9.9.9.9"' etc/mos.yaml
    check reject grep -Eq '(cert|key):' etc/mos.yaml
    check grep -Fxq net.core.default_qdisc=fq bbr
    for item in net.ipv4.tcp_congestion_control=bbr net.ipv4.tcp_slow_start_after_idle=0 \
        net.core.rmem_max=8388608 net.ipv4.tcp_fastopen=3 net.ipv4.tcp_notsent_lowat=131072; do
        check grep -Fxq "$item" bbr
    done
    for file in etc/mos.yaml etc/xray.json etc/state.json; do check test "$(_den_file_mode "$file")" = 600; done
    for name in den-xray den-mosdns; do
        if [[ $DEN_INIT == systemd ]]; then
            check grep -q '^ExecStart=' "systemd/$name.service"
            check test "$(_den_file_mode "systemd/$name.service")" = 644
        else
            check /bin/sh -n "openrc/$name"
            check test "$(_den_file_mode "openrc/$name")" = 755
        fi
    done
done
snapshot() { cksum etc/* nginx bbr systemd/* openrc/*; }
snapshot > before
for fail in xray nginx mos; do
    check reject apply a
    snapshot > after
    check cmp -s before after
done
fail=''
check reject den_txn_apply a den_server_render den_server_validate false
snapshot > after
check cmp -s before after
DEN_INIT=systemd
echo first > cert
echo second > key
echo replacement > newcert
echo updated > newkey
renew() { den_server_cert_renew_hook newcert newkey cert key; }
for fail in nginx mismatch expired reload; do
    check reject renew
    check grep -Fxq first cert
    check grep -Fxq second key
    if [[ $fail != reload ]]; then check test ! -e reload; fi
done
rm reload
fail=''
check renew
check test -f reload
check cmp -s newcert cert
check cmp -s newkey key
check test "$(_den_file_mode cert)" = 644
check test "$(_den_file_mode key)" = 600
printf 'step4: %d passed\n' "$passed"
