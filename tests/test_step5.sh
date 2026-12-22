#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.step5.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export TMPDIR=$tmp DEN_ETC_DIR=$tmp/etc DEN_RUN_DIR=$tmp/run
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N
for lib in common platform service state txn server client; do source "$root/lib/$lib.sh"; done
DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/systemd
DEN_CLIENT_UNIT_DIR_OPENRC=$tmp/openrc
DEN_CLIENT_SYSCTL_CONF=$tmp/sysctl
DEN_CLIENT_XRAY_CONF=$tmp/etc/xray-client.json
DEN_CLIENT_MOSDNS_CONF=$tmp/etc/mosdns-client.yaml
DEN_CLIENT_NFT_CONF=$tmp/etc/nft-tproxy.conf
DEN_CLIENT_TPROXY_SCRIPT=$tmp/etc/tproxy-route.sh
DEN_RULES_DIR=$tmp/rules
DEN_CLIENT_MOSDNS_LISTEN=0.0.0.0:53
DEN_CLIENT_XRAY_MARK=255
DEN_CLIENT_FWMARK=0x1
DEN_CLIENT_ROUTE_TABLE=100
DEN_CLIENT_TPROXY_PORT=12345
passed=0
check() {
    if ! "$@"; then echo "失败 行 ${BASH_LINENO[0]} ($1)" >&2; exit 1; fi
    passed=$((passed+1))
}
reject() { if "$@" >out 2>err; then return 1; fi; }
fail=''
mock_xray() { [[ $fail != xray && $* == "run -test -config "* && -s $4 && $XRAY_LOCATION_ASSET == "$DEN_RULES_DIR" ]]; }
mock_nft() { [[ $fail != nft && $1 == -c && $2 == -f && -s $3 ]]; }
mock_mos() { [[ $fail != mos && -s $1 ]]; }
mock_ping() { [[ $1 == https://b.example:8443/dq ]] && echo '15 ms'; }
DEN_XRAY_BIN=mock_xray
DEN_NFT_BIN=mock_nft
DEN_IP_BIN=true
DEN_MOSDNS_BIN=mock_mos
DEN_MOSDNS_VALIDATE_CMD=mock_mos
DEN_TPROXY_PROBE_CMD=true
check den_client_check_tproxy
DEN_TPROXY_PROBE_CMD=false check reject den_client_check_tproxy
check grep -q TPROXY err
DEN_NFT_BIN=$tmp/missing check reject den_client_check_tproxy
check grep -q nftables err
DEN_IP_BIN=$tmp/missing check reject den_client_check_tproxy
check grep -q iproute2 err

uuid=01234567-89ab-4def-8123-456789abcdef
base="vless://$uuid@a.example"
query='type=xhttp&security=tls&path=%2Fa+b%2Bc'
a=$(den_client_build_node a a.example "$uuid" /a+b+c)
for port in '' :443; do
    imported=$(den_client_parse_vless_uri a "$base$port?$query&encryption=none#label")
    check test "$imported" = "$a"
done
b=$(den_client_build_node b b.example:8443 "$uuid" /abc/def edge.example)
imported=$(den_client_parse_vless_uri b "vless://$uuid@b.example:8443?type=xhttp&security=tls&path=%2Fabc%2Fdef&sni=edge%2Eexample")
check test "$imported" = "$b"
for bad in "https://$uuid@a.example?$query" "$base?${query/xhttp/ws}" "$base?${query/tls/none}" \
    "$base?type=xhttp&security=tls" "$base:0?$query" "$base:65536?$query" "vless://invalid@a.example?$query" \
    "$base?$query&encryption=bad" "$base?$query%00" "$base?$query%xx"; do
    check reject den_client_parse_vless_uri a "$bad"
done
check reject den_client_build_node direct a.example "$uuid" /a
check reject den_client_build_node a a.example "$uuid" bad
den_client_build_state eth0 192.168.1.0/24 223.5.5.5,119.29.29.29 >empty
check den_client_node_add empty "$a" one
check den_client_node_add one "$b" two
check den_client_node_add one "$b" selected 1
check jq -e '.client.primaryTag=="b"' selected >/dev/null
check reject den_client_node_add two "$a" duplicate
check reject den_client_node_select two missing invalid
check reject den_client_node_del two missing invalid
check reject den_client_node_del two a invalid
check reject den_client_node_del two a missing invalid
check den_client_node_del two b kept
check cmp one kept
check den_client_node_del two a b single
check jq -e '.client.primaryTag=="b" and (.client.nodes|length)==1' single >/dev/null
check den_client_node_del single b none
check cmp empty none
check test "$(den_client_node_list two)" = 'a|*|a.example|https://a.example/dq
b||b.example:8443|https://b.example:8443/dq'
cp two before
DEN_CLIENT_PING_CMD=mock_ping
check test "$(den_client_node_ping two b)" = '15 ms'
check cmp before two
check den_client_node_select two b switched
check cmp selected switched
check test "$(_den_file_mode switched)" = 600

apply() { den_txn_apply "$1" den_client_render den_client_validate true true; }
x=$DEN_CLIENT_XRAY_CONF
m=$DEN_CLIENT_MOSDNS_CONF
n=$DEN_CLIENT_NFT_CONF
for DEN_INIT in systemd openrc; do
    suffix=''
    if [[ $DEN_INIT == systemd ]]; then suffix=.service; fi
    check apply one
    check jq -e '[.outbounds[].tag]==["a","direct","block"] and
        (.observatory|not) and (.routing.balancers|not) and
        .routing.rules[-1].outboundTag=="a"' "$x" >/dev/null
    check apply two
    for service in den-xray den-mosdns den-tproxy; do
        unit=$tmp/$DEN_INIT/$service$suffix
        check test -s "$unit"
        if [[ $DEN_INIT == openrc ]]; then check test -x "$unit"; check /bin/sh -n "$unit"; fi
    done
    check grep -Fq "XRAY_LOCATION_ASSET=$DEN_RULES_DIR" "$tmp/$DEN_INIT/den-xray$suffix"
    check test -x "$DEN_CLIENT_TPROXY_SCRIPT"
    check /bin/sh -n "$DEN_CLIENT_TPROXY_SCRIPT"
    for item in net.ipv4.ip_forward=1 net.ipv4.conf.{all,default,eth0}.send_redirects=0 \
        net.ipv4.tcp_slow_start_after_idle=0 net.core.rmem_max=8388608 net.ipv4.tcp_fastopen=3 \
        net.ipv4.tcp_notsent_lowat=131072; do
        check grep -Fxq "$item" "$DEN_CLIENT_SYSCTL_CONF"
    done
    check jq -e '(.inbounds|length)==1 and (.inbounds[0]|.protocol=="dokodemo-door" and
        .settings.network=="tcp,udp" and .sniffing.enabled and .sniffing.destOverride==["http","tls","quic"] and
        .streamSettings.sockopt.tproxy=="tproxy" and .port==12345) and
        [.outbounds[].tag]==["a","b","direct","block"] and
        all(.outbounds[:3][]; .streamSettings.sockopt.mark==255) and
        .observatory.subjectSelector==["a","b"] and
        .observatory.probeURL=="https://www.gstatic.com/generate_204" and
        .observatory.probeInterval=="30s" and
        .observatory.enableConcurrency==true and
        .routing.domainStrategy=="IPIfNonMatch" and
        [.routing.rules[:3][].outboundTag]==["direct","direct","direct"] and
        .routing.rules[-1].balancerTag=="proxy-failover" and
        .routing.balancers==[{tag:"proxy-failover",selector:["a"],strategy:{type:"leastPing"},fallbackTag:"b"}] and
        [.routing.rules[]|.ip[]?,.domain[]?]==["geoip:private","geosite:cn","geoip:cn"]' "$x" >/dev/null
    check grep -Fq direct-list.txt "$m"
    check grep -Fq https://a.example/dq "$m"
    check reject grep -F b.example "$m"
    check grep -Fq 'reject 2' "$m"
    for item in 'type: cache' 'size: 4096' 'lazy_cache_ttl: 86400' 'idle_timeout: 60'; do
        check grep -Fq "$item" "$m"
    done
    expected_main='  - tag: main
    type: sequence
    args:
      - exec: $dns_cache
      - matches: has_resp
        exec: accept
      - matches: "qname $direct_list"
        exec: $china_upstream'
    remote_main='      - matches: "!qname $direct_list"
        exec: $remote_upstream'
    final_main='      - matches: has_resp
        exec: accept
      - exec: reject 2'
    check test "$(sed -n '/^  - tag: main$/,/^      - exec: reject 2$/p' "$m")" = "$expected_main
$remote_main
$final_main"
    check test "$(grep -Fc 'exec: $china_upstream' "$m")" = 1
    check reject grep -F 'flush ruleset' "$n"
    for rule in 'table inet den_tproxy' 'local th dport 53' 'meta mark 255 return' 'ip saddr != 192.168.1.0/24' 'tproxy ip to :12345'; do
        check grep -Fq "$rule" "$n"
    done
    check apply switched
    check cmp switched "$DEN_STATE_FILE"
    check jq -e '.outbounds[0].tag=="b" and .outbounds[1].tag=="a" and
       .routing.rules[-1].balancerTag=="proxy-failover" and
       .routing.balancers[0].selector==["b"] and
       .routing.balancers[0].fallbackTag=="a" and
       .outbounds[0].streamSettings.tlsSettings.serverName=="edge.example"' "$x" >/dev/null
    check grep -Fq https://b.example:8443/dq "$m"
    check reject grep -F a.example "$m"
    mkdir snapshot
    cp -R etc "$DEN_INIT" sysctl snapshot/
    for fail in xray nft mos; do
        check reject apply two
        check diff -r snapshot/etc etc
        check diff -r "snapshot/$DEN_INIT" "$DEN_INIT"
        check cmp snapshot/sysctl sysctl
    done
    fail=''
    mv snapshot "snapshot-$DEN_INIT"
    check apply none
    check jq -e '[.outbounds[].tag]==["direct","block"] and .routing.rules[-1].outboundTag=="block"' "$x" >/dev/null
    check reject grep -E '/dq|remote_upstream' "$m"
    check test "$(sed -n '/^  - tag: main$/,/^      - exec: reject 2$/p' "$m")" = "$expected_main
$final_main"
    check test "$(grep -Fc 'exec: $china_upstream' "$m")" = 1
done
mkdir stage
check den_client_render two stage stage/manifest
check den_client_validate two stage stage/manifest
echo '      - exec: $china_upstream' >>stage/mosdns-client.yaml
check reject den_client_validate two stage stage/manifest
echo "step5: $passed passed"
