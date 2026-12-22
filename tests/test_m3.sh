#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.m3.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cli=$root/den
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N DEN_FORCE_INTERACTIVE
export TMPDIR=$tmp DEN_RUN_DIR=$tmp/run DEN_OS_RELEASE_FILE=$tmp/os
export DEN_ARCH_OVERRIDE=amd64 DEN_INIT_OVERRIDE=systemd DEN_OFFLINE_DIR=$tmp/offline DEN_DOWNLOAD_CMD=false
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_NGINX_CONF=$tmp/nginx.conf DEN_SERVER_SYSCTL_CONF=$tmp/server.conf
export DEN_LANDING_SYSCTL_CONF=$tmp/landing.conf DEN_RELAY_SYSCTL_CONF=$tmp/relay.conf DEN_CLIENT_SYSCTL_CONF=$tmp/client.conf
export DEN_RULES_DIR=$tmp/rules DEN_XRAY_BIN=true DEN_NGINX_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_MOSDNS_BIN=true
export DEN_NFT_BIN=true DEN_IP_BIN=true DEN_TPROXY_PROBE_CMD=true DEN_RELAY_NFT_PROBE_CMD=true
export DEN_SYSCTL_CMD=$tmp/runner DEN_SVC_RUNNER=$tmp/runner DEN_QRENCODE_BIN=$tmp/qr DEN_OPENSSL_BIN=$tmp/ssl
export DEN_RELAY_RESOLVE_CMD=$tmp/resolve DEN_BIN=/usr/local/bin/den
printf 'ID=debian\nVERSION_ID=13\n' > os
mkdir offline
printf '%s\n' '#!/bin/sh' 'echo "$*" >> "$TMPDIR/services"' \
    'if [ -f "$TMPDIR/fail" ] && [ "$1" = systemctl ] && [ "$2" = restart ]; then exit 1; fi' > runner
printf '%s\n' '#!/bin/sh' 'echo "QR: $7"' > qr
printf '%s\n' '#!/bin/sh' 'if [ "$1" = x509 ] && [ "$5" = -checkend ]; then exit 0; fi' 'cat "$3"' > ssl
printf '%s\n' '#!/bin/sh' 'echo 192.0.2.10' > resolve
chmod 755 runner qr ssl resolve
echo cert-a > cert
echo cert-a > key
echo cert-b > cert2
echo cert-b > key2
passed=0
check() {
    if ! "$@"; then echo "失败 行 ${BASH_LINENO[0]} ($1)" >&2; exit 1; fi
    passed=$((passed+1))
}
run() {
    local expected=$1 rc=0
    shift
    /bin/bash "$cli" "$@" >out 2>err || rc=$?
    if [[ $rc != "$expected" ]]; then cat err >&2; return 1; fi
}
clean() { ! grep -Eq 'cert-a|cert-b|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}' "$@"; }
uuid=01234567-89ab-4def-8123-456789abcdef
uuid2=11234567-89ab-4def-8123-456789abcdef

# 1. Server menu cert import & redacted status
export DEN_ETC_DIR=$tmp/server DEN_CERT_DIR=$tmp/server/ssl
export DEN_SERVER_XRAY_CONF=$tmp/server/xray-server.json DEN_SERVER_MOSDNS_CONF=$tmp/server/mosdns-server.yaml
cp "$tmp/cert" "$tmp/srv-cert" && cp "$tmp/key" "$tmp/srv-key"
check run 0 install --role server --endpoint srv.example.com --cert "$tmp/srv-cert" --key "$tmp/srv-key" --skip-assets
check run 0 menu <<<$'7\n'"$tmp/cert2"$'\n'"$tmp/key2"$'\n1\n0\n'
check cmp "$tmp/cert2" "$tmp/srv-cert" || { cat err >&2; exit 1; }
check clean out

# 2. Landing menu equivalence (status/user add/list/show/del/cert import/apply)
export DEN_ETC_DIR=$tmp/landing DEN_CERT_DIR=$tmp/landing/ssl DEN_LANDING_XRAY_CONF=$tmp/landing/xray-landing.json
state=$DEN_ETC_DIR/state.json
check run 0 install --role landing --domain land.example.com --listen-port 14443 --public-port 24443 \
    --connect-host relay.example.com --connect-port 30443 --cert "$tmp/cert" --key "$tmp/key" --skip-assets
check run 0 user add peer "$uuid"
cp "$state" landing-added
check run 0 user del peer
cp "$state" landing-base
check run 0 menu <<<$'4\npeer\n'"$uuid"$'\n2\n3\npeer\n6\n'"$tmp/cert2"$'\n'"$tmp/key2"$'\n7\n1\n0\n'
check cmp landing-added "$state"
check grep -q 'DoH: none' out
check grep -q 'QR: vless://' out
check cmp "$tmp/cert2" "$DEN_CERT_DIR/fullchain.pem"
check run 0 menu <<<$'5\npeer\n0\n'
check cmp landing-base "$state"
check run 0 status
check clean out

# 3. Relay menu equivalence (L4 forwards + refresh + RproxyS submenu + cert import + rollback)
export DEN_ETC_DIR=$tmp/relay DEN_CERT_DIR=$tmp/relay/ssl
export DEN_RELAY_XRAY_CONF=$tmp/relay/xray-relay.json DEN_RELAY_NFT_CONF=$tmp/relay/nft-relay.conf
export DEN_RELAY_NFT_SCRIPT=$tmp/relay/relay-nft.sh DEN_RELAY_RUNTIME_FILE=$tmp/relay/relay-runtime.json
export DEN_RELAY_DNS_CACHE=$tmp/relay/relay-dns-cache.tsv
state=$DEN_ETC_DIR/state.json
check run 0 install --role relay --engine auto --skip-assets
check run 0 forward add dom 30443 land.example.com 24443 --proto tcp --public-port 30444
check run 0 rproxy enable --endpoint r.example.com:20443 --uuid "$uuid" --security tls --cert "$tmp/cert" --key "$tmp/key"
check run 0 rproxy add home 21443 --proto tcp --tag fwd0
cp "$state" relay-expected
rm -rf "$DEN_ETC_DIR"
check run 0 install --role relay --engine auto --skip-assets
check run 0 menu <<<$'3\ndom\n30443\nland.example.com\n24443\ntcp\n30444\n2\n5\n6\n1\nr.example.com:20443\n\ntls\n'"$uuid"$'\n'"$tmp/cert"$'\n'"$tmp/key"$'\n5\nhome\n21443\ntcp\nfwd0\n4\n3\n0\n7\n'"$tmp/cert2"$'\n'"$tmp/key2"$'\n8\n1\n0\n'
check cmp relay-expected "$state"
check grep -q 'RproxyS:' out
check cmp "$tmp/cert2" "$DEN_CERT_DIR/rproxy-fullchain.pem"
check run 0 status
check clean out
# Rollback via menu on activation failure
cp "$state" relay-before-fail
touch fail
check run 0 menu <<<$'4\ndom\n0\n'
rm fail
check cmp relay-before-fail "$state"
check run 0 menu <<<$'6\n6\nhome\n2\n0\n4\ndom\n0\n'
check jq -e '.relay.forwards==[] and .relay.rproxyS.enabled==false' "$state" >/dev/null

# 4. Client menu equivalence (10 landing no-DoH, 11 RproxyC, 12 FWD0, 13 cert import)
export DEN_ETC_DIR=$tmp/client DEN_CERT_DIR=$tmp/client/ssl
export DEN_CLIENT_XRAY_CONF=$tmp/client/xray-client.json DEN_CLIENT_MOSDNS_CONF=$tmp/client/mosdns-client.yaml
export DEN_CLIENT_NFT_CONF=$tmp/client/nft.conf DEN_CLIENT_TPROXY_SCRIPT=$tmp/client/route.sh
state=$DEN_ETC_DIR/state.json
check run 0 install --role client --lan-iface eth0 --lan-cidr 10.0.0.0/24 --skip-assets
uri="vless://$uuid@10.0.0.241:30443?encryption=none&security=tls&type=xhttp&sni=dec.example.com&path=%2Fland#land1"
check run 0 node import land1 "$uri" --no-doh --primary
check run 0 rproxy enable --server 10.0.0.240:20443 --uuid "$uuid" --security tls --sni r.example.com
check run 0 rproxy add home 21443 127.0.0.1 18443 --proto tcp --tag fwd0
check run 0 fwd0 enable --domain home.example.com --public-host 10.0.0.240 --public-port 21443 \
    --listen-port 18443 --path /home --user u1 --uuid "$uuid" --cert "$tmp/cert" --key "$tmp/key"
check run 0 fwd0 user add u2 "$uuid2"
cp "$state" client-expected
rm -rf "$DEN_ETC_DIR"
check run 0 install --role client --lan-iface eth0 --lan-cidr 10.0.0.0/24 --skip-assets
check run 0 menu <<<$'10\n1\nland1\n'"$uri"$'\ny\n11\n1\n10.0.0.240:20443\n'"$uuid"$'\ntls\nr.example.com\n4\nhome\n21443\n127.0.0.1\n18443\ntcp\nfwd0\n3\n0\n12\n1\nhome.example.com\n10.0.0.240\n21443\n18443\n/home\nu1\n'"$uuid"$'\n'"$tmp/cert"$'\n'"$tmp/key"$'\n4\nu2\n'"$uuid2"$'\n3\n6\nu2\n0\n13\n'"$tmp/cert2"$'\n'"$tmp/key2"$'\n1\n0\n'
check cmp client-expected "$state"
check grep -q 'QR: vless://' out
check grep -q 'FWD0:' out
check grep -q 'RproxyC:' out
check cmp "$tmp/cert2" "$DEN_CERT_DIR/fwd0-fullchain.pem"
check run 0 status
check clean out
# Invalid submenu choice and delete via menu
check run 0 menu <<<$'10\n9\n11\n5\nhome\n2\n0\n12\n5\nu2\n2\n0\n0\n'
check jq -e '.client.rproxyC.enabled==false and .client.fwd0.enabled==false and (.client.nodes[0].hasDoH==false)' "$state" >/dev/null

# 5. Interactive install wizard (den install --wizard --skip-assets, including Enter defaults = 1)
export DEN_ETC_DIR=$tmp/wiz-relay
check run 0 install --wizard --skip-assets <<<$'4\n\n'
check jq -e '.role=="relay" and .relay.engine=="auto"' "$DEN_ETC_DIR/state.json" >/dev/null
export DEN_ETC_DIR=$tmp/wiz-land DEN_CERT_DIR=$tmp/wiz-land/ssl DEN_LANDING_XRAY_CONF=$tmp/wiz-land/xray-landing.json
check run 0 install --wizard --skip-assets <<<$'3\nland.example.com\n14443\n24443\n\n\n'"$tmp/cert"$'\n'"$tmp/key"$'\n\n'
check jq -e '.role=="landing" and .landing.listenPort==14443 and .landing.publicPort==24443 and .landing.users[0].id=="main"' "$DEN_ETC_DIR/state.json" >/dev/null
export DEN_ETC_DIR=$tmp/wiz-srv DEN_CERT_DIR=$tmp/wiz-srv/ssl
export DEN_SERVER_XRAY_CONF=$tmp/wiz-srv/xray-server.json DEN_SERVER_MOSDNS_CONF=$tmp/wiz-srv/mosdns-server.yaml
check run 0 install --wizard --skip-assets <<<$'\nsrv.example.com:2087\n2\n'"$tmp/cert"$'\n'"$tmp/key"$'\n\n'
check jq -e '.role=="server" and .server.port==2087 and .server.users[0].id=="main"' "$DEN_ETC_DIR/state.json" >/dev/null
check run 0 install --wizard --skip-assets <<<$'0\n'
check run 1 install --wizard --skip-assets <<<$'9\n'

# 6. Two-level wildcard multi-SAN cert request (a.b.c.com -> *.a.b.c.com + *.b.c.com + b.c.com)
printf '%s\n' '#!/bin/sh' 'echo "$*" >> "$TMPDIR/acme-args"' > "$tmp/acme-mock"
chmod 755 "$tmp/acme-mock"
printf "CF_Token='fixture-token'\n" > "$tmp/cf-tok"
chmod 600 "$tmp/cf-tok"
source "$root/lib/common.sh"
source "$root/lib/state.sh"
source "$root/lib/txn.sh"
source "$root/lib/server.sh"
DEN_ACME_BIN="$tmp/acme-mock" DEN_CERT_DIR="$tmp/wc-ssl" check den_server_cert_issue a.b.c.com "$tmp/cf-tok"
check grep -Fxq -- '--issue --dns dns_cf -d *.a.b.c.com -d *.b.c.com -d b.c.com' "$tmp/acme-args"
check grep -Fq -- '--install-cert -d *.a.b.c.com ' "$tmp/acme-args"
printf 'm3: %d passed, 0 failed\n' "$passed"
