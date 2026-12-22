#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "$root/tests/.m1.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export TMPDIR=$tmp DEN_RUN_DIR=$tmp/run DEN_ETC_DIR=$tmp/landing DEN_OS_RELEASE_FILE=$tmp/os
export DEN_ARCH_OVERRIDE=amd64 DEN_INIT_OVERRIDE=systemd DEN_INIT=systemd DEN_BIN=$root/den
export DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_SYSCTL_CONF=$tmp/bbr
export DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units DEN_RELAY_UNIT_DIR_OPENRC=$tmp/init DEN_RELAY_SYSCTL_CONF=$tmp/sys
export DEN_RELAY_CRON_FILE=$tmp/cron DEN_RELAY_NFT_PROBE_CMD=true DEN_RELAY_RESOLVE_CMD=$tmp/resolve
export DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_SYSCTL_CONF=$tmp/client-sys
export DEN_XRAY_BIN=$tmp/xray DEN_NFT_BIN=$tmp/nft DEN_OPENSSL_BIN=$tmp/ssl DEN_SVC_RUNNER=$tmp/runner
export DEN_SYSCTL_CMD=true DEN_MOSDNS_VALIDATE_CMD=true DEN_IP_BIN=true DEN_TPROXY_PROBE_CMD=true
export DEN_CLIENT_PING_CMD=$tmp/ping DEN_QRENCODE_BIN=true DEN_NGINX_BIN=true
for m in common platform service state txn server landing relay client; do source "$root/lib/$m.sh"; done
printf 'ID=debian\nVERSION_ID=13\n' > os
cat > ssl <<'EOF'
#!/bin/sh
case "$*" in
    *checkend*) ! grep -q expired "$3" ;;
    *) head -n 1 "$3" ;;
esac
EOF
cat > runner <<'EOF'
#!/bin/sh
echo "$*" >> services
case "$*" in
    *is-active*|*is-enabled*|*status*) exit 1 ;;
    *restart*) if test -e fail; then exit 1; fi ;;
esac
exit 0
EOF
cat > nft <<'EOF'
#!/bin/sh
echo "$*" >> nft-log
if test "$1" = -f; then test ! -f reject-load; else test -s "$3"; fi
EOF
printf '%s\n' '#!/bin/sh' 'test ! -f reject-xray && test -s "$4"' > xray
printf '%s\n' '#!/bin/sh' 'cat "$1.ips"' > resolve
printf '%s\n' '#!/bin/sh' 'echo "$1"' > ping
chmod 755 runner ssl nft resolve xray ping
passed=0
check() {
    if ! "$@" >out 2>err; then
        printf '失败 行 %s (%s), %s passed, 1 failed\n' "${BASH_LINENO[0]}" "$1" "$passed" >&2
        den_redact <err >&2
        exit 1
    fi
    passed=$((passed+1))
}
reject() { if "$@"; then return 1; fi; }
cli() { "$root/den" "$@" >response; }
invalid() { jq "$2" "$1" >bad && reject den_state_validate bad; }
mode() { [[ $(den_client_resolve_dns_mode "$1") == "$2" ]]; }
uuid=$(den_server_gen_uuid)
den_server_build_state a.example main "$uuid" /abc '' '' >server
check den_state_validate server
check den_server_save_cf_token fixture "$tmp/cf"
mock_acme() {
    case "$*" in
        "--issue --dns dns_cf -d edge.example -d *.edge.example") return 0 ;;
        "--install-cert "*den_landing_cert_renew_hook*) return 0 ;;
        *) return 1 ;;
    esac
}
DEN_ACME_BIN=mock_acme check den_landing_cert_issue edge.example "$tmp/cf"
chmod 644 cf
DEN_ACME_BIN=mock_acme check reject den_landing_cert_issue edge.example "$tmp/cf"
den_landing_build_state edge.example:9443 main "$uuid" /a+b '' '' 7443 relay.example 443 >landing-state
check den_state_validate landing-state
for expr in '.landing.domain="a:45"' '.landing.path="/dq/a"' '.landing.path="/a..b"' \
    '.landing.connectHost="256.1.1.1"' '.landing.publicPort=0' '.landing.connectPort=4.1' \
    '.landing.users += [(.landing.users[0]|.id="two"|.uuid|=ascii_upcase)]'; do
    check invalid landing-state "$expr"
done
mkdir stage
check den_landing_render landing-state stage stage/manifest
check reject grep -E 'nginx|mosdns' stage/manifest
check jq -e '.inbounds[0]|.port==9443 and .streamSettings.security=="tls" and
    .streamSettings.tlsSettings.alpn==["h2","http/1.1"] and
    (.streamSettings.tlsSettings.certificates[0]|has("certificateFile") and has("keyFile") and (has("certFile")|not))' stage/xray-landing.json
check den_landing_validate landing-state stage stage/manifest
echo 'nginx.conf|/unused|0644' >>stage/manifest
check reject den_landing_validate landing-state stage stage/manifest
check test "$(_den_file_mode stage/xray-landing.json)" = 600
check den_landing_user_add landing-state extra two
check den_landing_user_del two extra one
check cmp landing-state one
den_landing_share_info one >share
check grep -Fx 'DoH: none' share
check grep -Fx 'PublicPort: 7443' share
check grep -F '@relay.example:443?encryption=none&security=tls&type=xhttp&sni=edge.example&path=%2Fa%2Bb' share
uri=$(sed -n 's/^Link: //p' share)
echo first >cert; echo first >key
export DEN_FORCE_INTERACTIVE=1
check cli install --domain edge.example --listen-port 9443 --public-port 7443 --cert cert --key key --skip-assets <<<3
unset DEN_FORCE_INTERACTIVE
check cli user add second
check cli user del second
check cli status
check grep -F '公网端口: 7443' response
echo next >new; echo expired >expired
check cli cert import --cert new --key new
check cmp new landing/ssl/fullchain.pem
check test "$(_den_file_mode landing/ssl/fullchain.pem)" = 600
check test "$(_den_file_mode landing/ssl/privkey.pem)" = 600
check reject cli cert import --cert expired --key expired
check reject cli cert import --cert cert --key new
touch reject-xray
check reject cli cert import --cert cert --key key
check cmp new landing/ssl/privkey.pem
rm reject-xray
cp landing/state.json before
touch fail
check reject cli user add broken
check cmp before landing/state.json
check reject cli cert import --cert cert --key key
check cmp new landing/ssl/fullchain.pem
rm fail
check den_server_cert_import cert key "$tmp/sc" "$tmp/sk"
check test "$(_den_file_mode sc)" = 644

export DEN_ETC_DIR=$tmp/relay
den_relay_build_state >empty
check den_relay_is_ipv4 0.255.10.1
check reject den_relay_is_ipv4 1.2.3.256
check reject den_relay_is_ipv4 10.0.00.1
check den_relay_forward_add empty web 444 target.example 443 tcp,udp 8443 rules
check reject den_relay_forward_add rules other 444 192.0.2.1 80 udp conflict
check reject den_relay_forward_add rules web 445 192.0.2.1 80 conflict
check reject den_relay_forward_add rules other 445 01.2.3.4 80 conflict
check den_relay_forward_add rules other 445 192.0.2.1 80 mixed
check den_relay_forward_del mixed other single
check cmp rules single
check test "$(den_relay_resolve_engine rules)" = 'nft|auto'
check reject den_relay_render rules stage stage/manifest
export DEN_RELAY_NFT_PROBE_CMD=false
den_relay_build_state nft >forced
check reject den_relay_resolve_engine forced
check den_relay_render rules stage stage/manifest
check jq -e '.effectiveEngine=="xray"' stage/relay-runtime.json
check jq -e '.inbounds[0]|.protocol=="dokodemo-door" and .settings.network=="tcp,udp"' stage/xray-relay.json
check den_relay_validate rules stage stage/manifest
export DEN_RELAY_NFT_PROBE_CMD=true
printf '192.0.2.3\n192.0.2.2\n192.0.2.3\nbad\n' >target.example.ips
DEN_FORCE_INTERACTIVE=1 check cli install --skip-assets <<<4
check cli forward add web 444 target.example 443 --proto tcp,udp --public-port 8443
check cli forward list
check grep -Fx 'web|tcp,udp|444|8443|target.example|443' response
check grep -F 'table inet den_relay' relay/nft-relay.conf
check reject grep -F 'flush ruleset' relay/nft-relay.conf
check grep -F 'ct status dnat ip daddr 192.0.2.2 udp dport 443 masquerade' relay/nft-relay.conf
check grep -F 'OnUnitActiveSec=5min' units/den-relay-dns.timer
check grep -F '192.0.2.2,192.0.2.3' relay/relay-dns-cache.tsv
: >nft-log
mkdir run/apply.lock
check cli forward refresh
check test ! -s nft-log
rmdir run/apply.lock
echo 192.0.2.4 >target.example.ips
check cli forward refresh
check grep -F 'dnat ip to 192.0.2.4:443' relay/nft-relay.conf
check grep -q '^-f ' nft-log
cp relay/nft-relay.conf saved; cp relay/relay-dns-cache.tsv cache
: >target.example.ips
check cli forward refresh
check cmp cache relay/relay-dns-cache.tsv
echo 192.0.2.5 >target.example.ips
touch reject-load
check reject cli forward refresh
check cmp saved relay/nft-relay.conf
check cmp cache relay/relay-dns-cache.tsv
rm reject-load
export DEN_INIT_OVERRIDE=openrc
printf 'ID=alpine\nVERSION_ID=3.22\n' >os
echo unrelated >cron
check cli apply
check cli apply
check test "$(grep -c 'forward refresh' cron)" = 1
check grep -F '*/5 * * * *' relay/relay-dns.cron
check cli forward del web
check test "$(cat cron)" = unrelated
check cli forward add static 444 192.0.2.10 443
check cli install --role relay --engine xray --skip-assets
check jq -e '.inbounds[0].settings.address=="192.0.2.10"' relay/xray-relay.json
check cli forward del static
check cli install --role relay --engine xray --skip-assets
check jq -e '.inbounds==[]' relay/xray-relay.json

export DEN_ETC_DIR=$tmp/client DEN_INIT_OVERRIDE=systemd
printf 'ID=debian\nVERSION_ID=13\n' >os
den_client_build_state eth0 192.168.1.0/24 223.5.5.5 >legacy
check den_state_validate legacy
check mode legacy 'none||'
for tag in direct block rproxy-bridge fwd0 socks-dns; do
    check reject den_client_build_node "$tag" a.example "$uuid" /a
done
check reject cli install --role client --lan-iface eth0 --lan-cidr 192.168.1.0/24 --no-doh --skip-assets
check reject cli install --role relay --endpoint a.example --skip-assets
check cli install --role client --lan-iface eth0 --lan-cidr 192.168.1.0/24 --uri "$uri" --tag initial --no-doh --skip-assets
check mode client/state.json 'socks|https://1.1.1.1/dns-query|initial'
check cli install --role client --lan-iface eth0 --lan-cidr 192.168.1.0/24 --fallback-doh https://dns.example/query --skip-assets
check cli node import --no-doh edge "$uri"
state=client/state.json
xc=client/xray-client.json
mc=client/mosdns-client.yaml
check mode "$state" 'socks|https://dns.example/query|edge'
check invalid "$state" '.client.nodes[0].hasDoH=null'
check invalid "$state" '.client.fallbackDoh="http://bad"'
check jq -e '.inbounds[1].listen=="127.0.0.1" and .inbounds[1].protocol=="socks" and
    .routing.rules[0].inboundTag==["socks-dns"] and .routing.rules[0].outboundTag=="edge"' "$xc"
check grep -F 'socks5: "127.0.0.1:10808"' "$mc"
check reject grep bootstrap "$mc"
check cli node list
check grep -Fx 'edge|*|relay.example|-' response
cp "$state" before
check cli node ping edge
check grep -Fx 'tls://relay.example:443?sni=edge.example' response
check cmp "$state" before
printf '%s\n' '#!/bin/sh' 'echo "$*" >args' 'echo "$TIME_TLS"' 'exit "$CODE"' >curl
chmod 755 curl
export DEN_CURL_BIN=$tmp/curl
DEN_CLIENT_PING_CMD='' TIME_TLS=0.024 CODE=0 check cli node ping edge
check grep -Fx '24.0 ms' response
check grep -F -- '--connect-to edge.example:443:relay.example:443' args
DEN_CLIENT_PING_CMD='' TIME_TLS=0 CODE=0 check reject cli node ping edge
DEN_CLIENT_PING_CMD='' TIME_TLS=0.024 CODE=60 check reject cli node ping edge
jq 'del(.client.fallbackDoh)' "$state" >default
check mode default 'socks|https://1.1.1.1/dns-query|edge'
jq '.client|=(.nodes[0].tag="socks-dns"|.primaryTag="socks-dns"|.nodes+=[(.nodes[0]|.tag="den-socks-dns")])' "$state" >collision
check den_client_render collision stage stage/manifest
check jq -e '.inbounds[1].tag=="den-socks-dns_1"' stage/xray-client.json
DEN_CLIENT_SOCKS_DNS_PORT=12345 check reject den_client_render collision stage stage/manifest
check cli node add --primary alt relay.example "$uuid" --no-doh /abc old.example --sni new.example
check jq -e '.client.nodes[1]|.sni=="new.example" and .hasDoH==false' "$state"
check cli node add std standard.example "$uuid" /a
check mode "$state" 'borrowed|https://standard.example/dq|std'
check jq -e '.inbounds|length==1' "$xc"
check grep bootstrap "$mc"
check cli node use std
check mode "$state" 'primary|https://standard.example/dq|std'
check cli status
check grep -F '国外 DNS: primary' response
cp "$state" before
touch fail
check reject cli node del std edge
check cmp before "$state"
check jq -e '.inbounds|length==1' "$xc"
printf 'm1: %s passed, 0 failed\n' "$passed"
