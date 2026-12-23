#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.m4.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cli=$root/den
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N DEN_FORCE_INTERACTIVE DEN_ACME_BIN
export TMPDIR=$tmp DEN_RUN_DIR=$tmp/run DEN_OS_RELEASE_FILE=$tmp/os DEN_EUID_OVERRIDE=0
export DEN_ARCH_OVERRIDE=amd64 DEN_INIT_OVERRIDE=systemd DEN_OFFLINE_DIR=$tmp/offline DEN_DOWNLOAD_CMD=false
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_NGINX_CONF=$tmp/nginx.conf DEN_SERVER_SYSCTL_CONF=$tmp/server.conf
export DEN_LANDING_SYSCTL_CONF=$tmp/landing.conf DEN_RELAY_SYSCTL_CONF=$tmp/relay.conf DEN_CLIENT_SYSCTL_CONF=$tmp/client.conf
export DEN_RULES_DIR=$tmp/rules DEN_XRAY_BIN=true DEN_NGINX_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_MOSDNS_BIN=true
export DEN_NFT_BIN=true DEN_IP_BIN=true DEN_TPROXY_PROBE_CMD=true DEN_RELAY_NFT_PROBE_CMD=true
export DEN_SYSCTL_CMD=$tmp/runner DEN_SVC_RUNNER=$tmp/runner DEN_QRENCODE_BIN=true DEN_OPENSSL_BIN=$tmp/ssl
export DEN_RELAY_RESOLVE_CMD=$tmp/resolve DEN_BIN=$tmp/bin/den
printf 'ID=debian\nVERSION_ID=13\n' > os
mkdir -p offline acme-home
printf '%s\n' '#!/bin/sh' 'exit 0' > runner
printf '%s\n' '#!/bin/sh' 'if [ "$1" = x509 ] && [ "$5" = -checkend ]; then exit 0; fi' 'cat "$3"' > ssl
printf '%s\n' '#!/bin/sh' 'echo 192.0.2.10' > resolve
printf '%s\n' '#!/bin/sh' 'echo "$*" >> "$TMPDIR/acme-calls"' 'if [ "$1" = --install-cert ]; then cert=""; key=""; while [ $# -gt 0 ]; do case "$1" in --fullchain-file) cert="${2%.next}"; shift 2;; --key-file) key="${2%.next}"; shift 2;; *) shift;; esac; done; echo cert-ok > "$cert"; echo cert-ok > "$key"; chmod 600 "$cert" "$key"; fi' > acme-home/acme.sh
chmod 755 runner ssl resolve acme-home/acme.sh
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
uuid=01234567-89ab-4def-8123-456789abcdef
uuid2=11234567-89ab-4def-8123-456789abcdef
uuid3=21234567-89ab-4def-8123-456789abcdef

# 1. den_ensure_acme auto-resolves $DEN_ACME_HOME/acme.sh without DEN_ACME_BIN
export DEN_ACME_HOME=$tmp/acme-home DEN_ETC_DIR=$tmp/srv DEN_CERT_DIR=$tmp/srv/ssl
export DEN_SERVER_XRAY_CONF=$tmp/srv/xray.json DEN_SERVER_MOSDNS_CONF=$tmp/srv/mos.yaml
check run 0 install --role server --endpoint srv.example.com --cf-token fixture-tok --skip-assets
check grep -Fq -- '--issue --dns dns_cf -d *.srv.example.com -d *.example.com -d example.com' "$tmp/acme-calls"
check grep -Fq -- '--install-cert -d *.srv.example.com ' "$tmp/acme-calls"
check grep -Fq 'den_server_cert_renew_hook' "$tmp/acme-calls"

# 2. client cert issue + FWD0 auto-reuse + menu 14/15 + SSH cert sync + renew hook + client wizard + 3-node observatory
export DEN_ETC_DIR=$tmp/client DEN_CERT_DIR=$tmp/client/ssl DEN_CERT_SYNC_FILE=$tmp/client/cert-sync.tsv
export DEN_CLIENT_XRAY_CONF=$tmp/client/xray.json DEN_CLIENT_MOSDNS_CONF=$tmp/client/mos.yaml
export DEN_CLIENT_NFT_CONF=$tmp/client/nft.conf DEN_CLIENT_TPROXY_SCRIPT=$tmp/client/route.sh
printf '%s\n' '#!/bin/sh' 'echo "$*" >> "$TMPDIR/ssh-calls"' 'if [ -f "$TMPDIR/ssh-fail" ]; then exit 1; fi' 'mkdir -p "$TMPDIR/ssh-recv"' 'tar -xf - -C "$TMPDIR/ssh-recv"' > "$tmp/ssh-mock"
chmod 755 "$tmp/ssh-mock"
export DEN_SSH_BIN=$tmp/ssh-mock
check run 0 install --role client --lan-iface eth0 --lan-cidr 10.0.0.0/24 --skip-assets
: > "$tmp/acme-calls"
check run 0 cert issue --domain home.example.com --cf-token fixture-tok
check grep -Fq -- '--issue --dns dns_cf -d *.home.example.com -d *.example.com -d example.com' "$tmp/acme-calls"
check grep -Fq 'den_client_cert_renew_hook' "$tmp/acme-calls"
check test -s "$DEN_CERT_DIR/fullchain.pem"
check run 0 fwd0 enable --domain home.example.com --public-host 10.0.0.2 --public-port 21443
check jq -e --arg c "$DEN_CERT_DIR/fullchain.pem" --arg k "$DEN_CERT_DIR/privkey.pem" \
    '.client.fwd0.cert.certFile==$c and .client.fwd0.cert.keyFile==$k' "$DEN_ETC_DIR/state.json" >/dev/null
: > "$tmp/acme-calls"
check run 0 menu <<<$'14\nhome2.example.com\nfixture-tok\n0\n'
check grep -Fq -- '--issue --dns dns_cf -d *.home2.example.com -d *.example.com -d example.com' "$tmp/acme-calls"
# SSH cert sync add/list/run/menu 15/del + renew hook push (non-fatal on SSH failure)
check run 0 cert sync add relay1 root@192.0.2.20 --port 2222
check run 0 cert sync list
check grep -Fxq 'relay1|root@192.0.2.20|2222' out
: > "$tmp/ssh-calls"
rm -rf "$tmp/ssh-recv"
check run 0 cert sync run relay1
check grep -Fq -- '-p 2222 -- root@192.0.2.20 ' "$tmp/ssh-calls"
check grep -Fq 'den cert import --cert' "$tmp/ssh-calls"
check cmp "$DEN_CERT_DIR/fullchain.pem" "$tmp/ssh-recv/fullchain.pem"
check cmp "$DEN_CERT_DIR/privkey.pem" "$tmp/ssh-recv/privkey.pem"
: > "$tmp/ssh-calls"
source "$root/lib/common.sh"
source "$root/lib/platform.sh"
source "$root/lib/service.sh"
source "$root/lib/state.sh"
source "$root/lib/txn.sh"
source "$root/lib/server.sh"
echo renewed-cert > "$tmp/new-c"
echo renewed-cert > "$tmp/new-k"
touch "$tmp/ssh-fail"
check env DEN_INIT=systemd bash -c 'source "$1/lib/common.sh"; source "$1/lib/platform.sh"; source "$1/lib/service.sh"; source "$1/lib/state.sh"; source "$1/lib/txn.sh"; source "$1/lib/server.sh"; den_client_cert_renew_hook "$2" "$3" "$4" "$5"' _ "$root" "$tmp/new-c" "$tmp/new-k" "$DEN_CERT_DIR/fullchain.pem" "$DEN_CERT_DIR/privkey.pem"
rm "$tmp/ssh-fail"
check cmp "$tmp/new-c" "$DEN_CERT_DIR/fullchain.pem"
check grep -Fq -- 'root@192.0.2.20' "$tmp/ssh-calls"
check run 0 menu <<<$'15\n1\n3\nrelay1\n0\n0\n'
check run 0 cert sync list
check test ! -s out
# relay rejects cert issue and cert sync
export DEN_ETC_DIR=$tmp/relay-no-cf DEN_CERT_DIR=$tmp/relay-no-cf/ssl
export DEN_RELAY_XRAY_CONF=$tmp/relay-no-cf/xray.json DEN_RELAY_NFT_CONF=$tmp/relay-no-cf/nft.conf
export DEN_RELAY_NFT_SCRIPT=$tmp/relay-no-cf/relay-nft.sh DEN_RELAY_RUNTIME_FILE=$tmp/relay-no-cf/runtime.json
export DEN_RELAY_DNS_CACHE=$tmp/relay-no-cf/dns.tsv
check run 0 install --role relay --engine auto --skip-assets
check run 1 cert issue --domain r.example.com --cf-token fixture-tok
check run 2 cert sync list
# client wizard optional SSL cert step
export DEN_ETC_DIR=$tmp/wiz-client DEN_CERT_DIR=$tmp/wiz-client/ssl
export DEN_CLIENT_XRAY_CONF=$tmp/wiz-client/xray.json DEN_CLIENT_MOSDNS_CONF=$tmp/wiz-client/mos.yaml
export DEN_CLIENT_NFT_CONF=$tmp/wiz-client/nft.conf DEN_CLIENT_TPROXY_SCRIPT=$tmp/wiz-client/route.sh
: > "$tmp/acme-calls"
check run 0 install --wizard --skip-assets <<<$'2\neth0\n10.0.0.0/24\n\nn\ny\nwiz.example.com\nfixture-tok\n'
check grep -Fq -- '--issue --dns dns_cf -d *.wiz.example.com -d *.example.com -d example.com' "$tmp/acme-calls"
export DEN_ETC_DIR=$tmp/client DEN_CERT_DIR=$tmp/client/ssl
check run 0 node add n1 n1.example.com:443 "$uuid" /n1 --no-doh --primary
check run 0 node add n2 n2.example.com:443 "$uuid2" /n2 --no-doh
check run 0 node add n3 n3.example.com:443 "$uuid3" /n3 --no-doh
check jq -e '
    [.outbounds[:3][].tag]==["n1","n2","n3"] and
    .observatory.subjectSelector==["n1","n2","n3"] and
    .routing.balancers==[{tag:"proxy-failover",selector:["n1","n2","n3"],strategy:{type:"leastPing"},fallbackTag:"n1"}] and
    .routing.rules[-1].balancerTag=="proxy-failover" and
    (.routing.rules[]|select(.inboundTag==["socks-dns"]).balancerTag=="proxy-failover")' "$DEN_CLIENT_XRAY_CONF" >/dev/null
check run 0 status
check grep -Fxq '自动故障转移: observatory (3 节点)' out

# 3. den update (atomic swap from local tarball, keeps /etc/den) & den uninstall
export DEN_INSTALL_DIR=$tmp/opt-den DEN_BIN_LINK=$tmp/usr-bin/den DEN_LIB_LINK=$tmp/usr-lib/den
export DEN_UPDATE_ARCHIVE_FILE=$tmp/den-pkg.tar.gz DEN_ETC_DIR=$tmp/uninst-etc DEN_RUN_DIR=$tmp/uninst-run
export DEN_RELAY_CRON_FILE=$tmp/crontab
mkdir -p pkg/den-main/lib "$DEN_INSTALL_DIR/lib" "$DEN_ETC_DIR" "$DEN_RUN_DIR" "$tmp/usr-bin" "$tmp/usr-lib" "$tmp/units"
printf '#!/usr/bin/env bash\necho "den 9.9.9-test"\n' > pkg/den-main/den
echo '# ok' > pkg/den-main/lib/common.sh
chmod 755 pkg/den-main/den
tar -czf "$DEN_UPDATE_ARCHIVE_FILE" -C pkg den-main
echo keep-me > "$DEN_ETC_DIR/state.json"
check run 0 update
check test "$("$DEN_BIN_LINK" version)" = 'den 9.9.9-test'
check grep -Fxq keep-me "$DEN_ETC_DIR/state.json"
echo keep-other > "$tmp/other-nginx.conf"
printf '0 0 * * * echo keep\n# den-relay-dns begin\n*/5 * * * * den forward refresh\n# den-relay-dns end\n' > "$DEN_RELAY_CRON_FILE"
touch "$tmp/units/den-xray.service" "$tmp/units/den-mosdns.service" "$DEN_NGINX_CONF" "$DEN_SERVER_SYSCTL_CONF"
check run 1 uninstall </dev/null
check test -d "$DEN_INSTALL_DIR"
check run 0 uninstall --yes
check test ! -e "$DEN_INSTALL_DIR"
check test ! -e "$DEN_BIN_LINK"
check test ! -e "$DEN_LIB_LINK"
check test ! -e "$DEN_ETC_DIR"
check test ! -e "$DEN_RUN_DIR"
check test ! -e "$DEN_NGINX_CONF"
check test ! -e "$tmp/units/den-xray.service"
check test ! -e "$DEN_SERVER_SYSCTL_CONF"
check test -f "$tmp/other-nginx.conf"
check grep -Fxq '0 0 * * * echo keep' "$DEN_RELAY_CRON_FILE"
check bash -c "! grep -q 'den-relay-dns' '$DEN_RELAY_CRON_FILE'"
printf 'm4: %d passed, 0 failed\n' "$passed"