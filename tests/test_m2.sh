#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "$root/tests/.m2.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export TMPDIR=$tmp DEN_RUN_DIR=$tmp/run DEN_ETC_DIR=$tmp/relay DEN_OS_RELEASE_FILE=$tmp/os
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
reject() { ! "$@"; }
cli() { "$root/den" "$@" >response; }
invalid() { jq "$2" "$1" >bad && reject den_state_validate bad; }
uuid=$(den_server_gen_uuid)
private() { [[ $(ls -ld "$1" | cut -c1-10) == -rw------- ]]; }
echo pair >cert
echo pair >key
s=$DEN_ETC_DIR/state.json
x=$DEN_ETC_DIR/xray-relay.json
r=$DEN_ETC_DIR/relay-runtime.json
check cli install --role relay --engine nft --skip-assets
check reject cli rproxy enable --listen-port 20443
check reject cli rproxy enable --endpoint r.example --cert cert
check reject cli rproxy add home 443
check cli rproxy enable --endpoint r.example:20443 --uuid "$uuid" --cert cert --key key
check jq -e '.rproxyS and .needXray and (.needNft|not)' "$r"
check jq -e '.inbounds[0]|.settings.clients[0].reverse.tag=="portal" and .streamSettings.tlsSettings.certificates[0].certificateFile!=null' "$x"
check invalid "$s" 'del(.relay.rproxyS.domain)'
check invalid "$s" 'del(.relay.rproxyS.cert)'
check cli cert import --cert cert --key key
for f in "$s" "$x" "$DEN_ETC_DIR"/ssl/rproxy-*.pem; do check private "$f"; done
check reject cli rproxy add bad 20443 --proto tcp,udp
check cli rproxy add home 443 --proto tcp,udp
check reject cli rproxy add other 443 --proto udp
check reject cli rproxy add other 445 --tag home
check reject cli forward add dup 443 127.0.0.1 80 --proto udp
check reject cli forward add dup 20443 127.0.0.1 80
: > services
check cli forward add web 8888 127.0.0.1 80
check jq -e '.needNft and .needXray' "$r"
check grep -q 'restart den-xray' services
check grep -q 'restart den-relay-nft' services
check jq -e '(.inbounds|length)==2 and .routing.rules[0].outboundTag=="portal"' "$x"
check cli install --role relay --engine xray --skip-assets
check jq -e '[.inbounds[].tag]==["fwd-web","rps-tunnel","rps-map-home"]' "$x"
check cli rproxy enable --listen-port 20443 --security none
check jq -e '.inbounds[1].streamSettings|.security=="none" and (has("tlsSettings")|not)' "$x"
check cli rproxy list
check grep -qx 'home|tcp,udp|443|home' response
check cli rproxy show
check cli status
check grep -q RproxyS response
check reject grep -q "$uuid" response
check cli rproxy del home
check cli rproxy disable
check reject cli fwd0 disable

export DEN_ETC_DIR=$tmp/client
s=$DEN_ETC_DIR/state.json
x=$DEN_ETC_DIR/xray-client.json
check cli install --role client --lan-iface eth0 --lan-cidr 192.168.0.0/24 --skip-assets
check reject cli rproxy enable --server r.example
check reject cli rproxy enable --server 192.0.2.1 --uuid "$uuid"
check cli rproxy enable --server r.example:20443 --uuid "$uuid"
check cli rproxy add home 443 127.0.0.1 18443 --proto tcp,udp
check reject cli rproxy add dup 443 a.example 80
check invalid "$s" 'del(.client.rproxyC.sni)'
check jq -e '.outbounds[-2]|.settings.reverse.tag=="bridge" and .settings.address=="r.example" and
    .settings.vnext==null and .streamSettings.sockopt.mark==255 and .streamSettings.tlsSettings.serverName=="r.example"' "$x"
check jq -e '.outbounds[-1]|.settings.redirect=="127.0.0.1:18443" and .settings.finalRules==[{action:"allow"}] and .streamSettings.sockopt.mark==255' "$x"
check jq -e '.routing.rules|[.[].outboundTag]==["rproxy-map-home","block","direct","direct","direct","block"] and
    .[0].ip==["127.0.0.1"] and .[0].port=="443" and .[1].inboundTag==["bridge"] and
    .[2].ip==["geoip:private"] and .[3].domain==["geosite:cn"] and .[4].ip==["geoip:cn"]' "$x"
check cli rproxy enable --server 192.0.2.1 --security none --uuid "$uuid"
check jq -e '.outbounds[-2].streamSettings|.security=="none" and (has("tlsSettings")|not)' "$x"
args=(fwd0 enable --domain h.example --public-host nat.example --public-port 7443 --path /home)
check reject cli "${args[@]}"
check reject cli "${args[@]}" --cert cert
check cli "${args[@]}" --cert cert --key key
check cli cert import --cert cert --key key
for f in "$s" "$x" "$DEN_ETC_DIR"/ssl/fwd0-*.pem; do check private "$f"; done
check jq -e '.inbounds[1]|.tag=="fwd0" and .listen=="127.0.0.1" and .port==18443 and .protocol=="vless" and
    (.streamSettings|.network=="xhttp" and .security=="tls" and .tlsSettings.certificates[0].certificateFile!=null)' "$x"
for edit in 'del(.client.fwd0.path)' 'del(.client.fwd0.cert)' '.client.fwd0.path="/dq/x"' \
    '.client.fwd0.listenPort=12345' '.client.fwd0.listenPort=10808'; do check invalid "$s" "$edit"; done
check cli fwd0 user add second "$uuid"
check reject cli fwd0 user add third "$(echo "$uuid"|tr a-f A-F)"
check jq -e '(.inbounds[1].settings.clients|length)==2' "$x"
check cli fwd0 show second
check grep -Fq '@nat.example:7443?encryption=none&security=tls&type=xhttp&sni=h.example&path=%2Fhome#second' response
check grep -q 'DoH: none' response
check cli fwd0 user del second
check reject cli fwd0 show second
check grep -q StartLimitIntervalSec=0 units/den-tproxy.service
cp "$s" before
echo replacement >new
touch fail
check reject cli "${args[@]}" --cert new --key new
check cmp before "$s"
check cmp cert "$DEN_ETC_DIR/ssl/fwd0-fullchain.pem"
rm fail
check cli node add orig n.example "$uuid" /proxy --no-doh
jq '.client |= (.nodes[0] as $n | .nodes=[["socks-dns","bridge","rproxy-bridge","rproxy-map-home","fwd0"][] as $t | $n+{tag:$t}] | .primaryTag="bridge")' "$s" >legacy
mkdir stage
check den_client_render legacy stage stage/manifest
check jq -e '.routing.rules as $r | $r[0].balancerTag=="proxy-failover" and $r[0].inboundTag==[.inbounds[-1].tag] and
    $r[0].inboundTag!=["socks-dns"] and $r[1].inboundTag==[.outbounds[-2].settings.reverse.tag] and
    $r[1].inboundTag!=["bridge"] and $r[1].outboundTag==.outbounds[-1].tag and $r[2].outboundTag=="block" and
    .outbounds[-2].tag!="rproxy-bridge" and .outbounds[-1].tag!="rproxy-map-home" and .inbounds[1].tag!="fwd0"' stage/xray-client.json
check cli rproxy del home
check cli rproxy disable
check cli fwd0 disable
echo "M2: $passed passed, 0 failed"
