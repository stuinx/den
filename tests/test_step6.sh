#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.step6.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cli=$root/den
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N DEN_FORCE_INTERACTIVE
export TMPDIR=$tmp DEN_RUN_DIR=$tmp/run DEN_ETC_DIR=$tmp/server DEN_OS_RELEASE_FILE=$tmp/os
export DEN_ARCH_OVERRIDE=amd64 DEN_INIT_OVERRIDE=systemd DEN_OFFLINE_DIR=$tmp/offline DEN_DOWNLOAD_CMD=false
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_NGINX_CONF=$tmp/nginx.conf DEN_SERVER_SYSCTL_CONF=$tmp/server.conf DEN_CLIENT_SYSCTL_CONF=$tmp/client.conf
export DEN_SERVER_XRAY_CONF=$tmp/server/xray-server.json DEN_SERVER_MOSDNS_CONF=$tmp/server/mosdns-server.yaml
export DEN_CLIENT_XRAY_CONF=$tmp/client/xray-client.json DEN_CLIENT_MOSDNS_CONF=$tmp/client/mosdns-client.yaml
export DEN_CLIENT_NFT_CONF=$tmp/client/nft.conf DEN_CLIENT_TPROXY_SCRIPT=$tmp/client/route.sh DEN_RULES_DIR=$tmp/rules
export DEN_XRAY_BIN=true DEN_NGINX_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_MOSDNS_BIN=true
export DEN_NFT_BIN=true DEN_IP_BIN=true DEN_TPROXY_PROBE_CMD=true DEN_SYSCTL_CMD=$tmp/runner
export DEN_SVC_RUNNER=$tmp/runner DEN_CLIENT_PING_CMD=$tmp/ping DEN_QRENCODE_BIN=$tmp/qr
export DEN_CF_TOKEN_FILE=$tmp/token DEN_CERT_DIR=$tmp/ssl DEN_ACME_BIN=$tmp/acme
printf 'ID=debian\nVERSION_ID=13\n' > os
mkdir offline
source "$root/lib/assets.sh"
source "$root/lib/txn.sh"
for name in geoip.dat geosite.dat; do
    echo fixture > "offline/$name"
    printf '%s  %s\n' "$(den_sha256_file "offline/$name")" "$name" > "offline/$name.sha256sum"
done
echo example.cn > offline/direct-list.txt
echo 1.0.1.0/24 > offline/cn.txt
cat > runner <<'EOF'
#!/bin/sh
echo "$*" >> "$TMPDIR/services"
if [ "$*" = 'systemctl restart den-mosdns' ] && [ -f "$TMPDIR/fail" ]; then
    rm "$TMPDIR/fail"
    exit 1
fi
EOF
printf '%s\n' '#!/bin/sh' 'echo "QR: $7"' > qr
printf '%s\n' '#!/bin/sh' 'echo "15 ms"' > ping
printf '%s\n' '#!/bin/sh' 'test "$CF_Token" = fixture-secret' > acme
chmod 755 runner qr ping acme
echo certificate > cert
echo fixture-private-key > key
passed=0
check() {
    if ! "$@"; then echo "失败 行 ${BASH_LINENO[0]} ($1)" >&2; exit 1; fi
    passed=$((passed+1))
}
run() {
    local expected=$1 rc=0
    shift
    /bin/bash "$cli" "$@" >out 2>err || rc=$?
    cat err >>logs
    if [[ $rc != "$expected" ]]; then cat err >&2; return 1; fi
    ! grep -Eq 'fixture-secret|fixture-private-key' out err
}
clean() { ! grep -Eq 'fixture-secret|fixture-private-key|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}' "$@"; }
uuid=01234567-89ab-4def-8123-456789abcdef
state=$DEN_ETC_DIR/state.json
check run 1 menu
check grep -q 'den install' err
check run 0 install --role server --endpoint srv.example.com --cert "$tmp/cert" --key "$tmp/key" --skip-assets
check grep -Fxq 'Address: srv.example.com' out
check grep -Fq '@srv.example.com:443?' out
uri=$(sed -n 's/^Link: //p' out)
check run 1 node list
check run 0 user add guest "$uuid"
cp "$state" added
check run 0 user list
check grep -Fxq guest out
check clean out
check run 0 user show guest --qr
check grep -Fq "QR: vless://$uuid@" out
check run 0 user del guest
cp "$state" deleted
server_menu() { printf 'x\n4\nguest\n%s\n2\n3\nguest\n0\n' "$uuid" | run 0 menu; }
check server_menu
check grep -q '非法选项' err
check grep -Fq "QR: vless://$uuid@" out
check cmp added "$state"
check run 0 menu <<<'5
guest
0'
check cmp deleted "$state"
check run 0 status
check clean out
check run 0 install --role server --endpoint srv.example.com:8443 --cf-token fixture-secret --skip-assets
check test "$(_den_file_mode "$DEN_CF_TOKEN_FILE")" = 600
check clean services
check grep -Fxq 'Address: srv.example.com:8443' out
check grep -Fq 'https://srv.example.com:8443/dq' out
check run 0 user show --qr
check grep -q '^QR: vless://' out
export DEN_ETC_DIR=$tmp/client
state=$DEN_ETC_DIR/state.json
install=(install --role client --lan-iface eth0 --lan-cidr 192.168.1.0/24 --skip-assets)
DEN_TPROXY_PROBE_CMD=false check run 1 "${install[@]}"
check grep -q TPROXY err
check test ! -e "$state"
check run 0 "${install[@]}"
check run 1 user list
check run 0 node import first "$uri"
check run 0 node add second b.example:8443 "$uuid" /second
check run 0 node list
check grep -Fxq 'first|*|srv.example.com|https://srv.example.com/dq' out
check clean out
switched() {
    jq -e '.client.primaryTag=="second"' "$state" >/dev/null &&
        jq -e '.routing.rules[-1].balancerTag=="proxy-failover" and .routing.balancers[0].selector==["second"] and .routing.balancers[0].fallbackTag=="first"' "$DEN_CLIENT_XRAY_CONF" >/dev/null &&
        grep -Fq https://b.example:8443/dq "$DEN_CLIENT_MOSDNS_CONF" &&
        grep -q 'restart den-xray' services && grep -q 'restart den-mosdns' services
}
cp "$state" before
touch fail
check run 1 node use second
check cmp before "$state"
check grep -Fq https://srv.example.com/dq "$DEN_CLIENT_MOSDNS_CONF"
: >services
check run 0 node use second
check switched
cp "$state" selected
check run 0 node ping first
check grep -Fxq '15 ms' out
check cmp selected "$state"
check run 2 node del second
check cmp selected "$state"
check run 0 node del second first
check run 0 node del first
check jq -e '.client.primaryTag==""' "$state" >/dev/null
check jq -e '.routing.rules[-1].outboundTag=="block"' "$DEN_CLIENT_XRAY_CONF" >/dev/null
check grep -q 'reject 2' "$DEN_CLIENT_MOSDNS_CONF"
client_menu() {
    printf '3\nfirst\n%s\nn\n4\nsecond\nb.example:8443\n%s\n/second\n\nn\n0\n' "$uri" "$uuid" | run 0 menu
}
check client_menu
check cmp before "$state"
: >services
DEN_FORCE_INTERACTIVE=1 check run 0 <<<'5
second
0'
check switched
check cmp selected "$state"
check run 0 status
check clean out
check run 0 apply
: >services
check run 0 rules update
check test -s rules/rules-manifest.json
check switched
check run 0 menu <<<'6
first
7
second
first
7
first

0'
check grep -Fxq '15 ms' out
check jq -e '.client.nodes==[] and .client.primaryTag==""' "$state" >/dev/null
check run 0 "${install[@]}" --uri "$uri" --tag first
check run 0 node add second b.example:8443 "$uuid" /second --primary
check cmp selected "$state"
check clean logs services out
printf '通过 %d，失败 0\n' "$passed"
