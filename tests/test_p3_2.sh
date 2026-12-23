#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.p3_2.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N
export TMPDIR=$tmp DEN_ETC_DIR=$tmp/etc DEN_RUN_DIR=$tmp/run
export DEN_BIN=$root/den DEN_OS_RELEASE_FILE=$tmp/os DEN_EUID_OVERRIDE=0
export DEN_XRAY_BIN=true DEN_MOSDNS_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_NGINX_BIN=true
export DEN_NFT_BIN=true DEN_RELAY_NFT_PROBE_CMD=true DEN_SYSCTL_CMD=true
export DEN_CLIENT_MOSDNS_LISTEN=0.0.0.0:53 DEN_IP_BIN=$tmp/ip DEN_SVC_RUNNER=$tmp/svc
export DEN_NGINX_CONF=$tmp/nginx.conf DEN_SERVER_WWW_DIR=$tmp/www
export DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_OPENRC=$tmp/init
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_SERVER_UNIT_DIR_OPENRC=$tmp/init
export DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_UNIT_DIR_OPENRC=$tmp/init
export DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units DEN_RELAY_UNIT_DIR_OPENRC=$tmp/init
export DEN_CLIENT_SYSCTL_CONF=$tmp/client-sysctl DEN_SERVER_SYSCTL_CONF=$tmp/server-sysctl
export DEN_LANDING_SYSCTL_CONF=$tmp/landing-sysctl DEN_RELAY_SYSCTL_CONF=$tmp/relay-sysctl
export DEN_RELAY_CRON_FILE=$tmp/cron DEN_RELAY_RESOLVE_CMD=$tmp/resolve
for module in common platform service state txn assets server landing relay client ddns; do source "$root/lib/$module.sh"; done

cat > ip <<'MOCK'
#!/bin/sh
case "$*" in
    '-6 rule show '*) if [ -e rule6 ]; then echo rule6; fi ;;
    '-6 rule add '*) touch rule6 ;;
    '-6 rule del '*) rm -f rule6 ;;
    '-6 route replace local ::/0 '*) touch route6 ;;
    '-6 route del local ::/0 '*) rm -f route6 ;;
esac
MOCK
cat > svc <<'MOCK'
#!/bin/sh
set -eu
echo "$*" >> services
case "$*" in
    *is-active*den-tproxy*|*'den-tproxy status') test -e active-tproxy ;;
    *is-active*|*is-enabled*|*' status') exit 1 ;;
    *'restart den-tproxy'*|*'den-tproxy restart')
        script=$DEN_ETC_DIR/tproxy-route.sh
        if [ -e active-tproxy ]; then "$script" stop; fi
        "$script" start
        touch active-tproxy
        if [ -e fail-start ]; then rm fail-start; exit 1; fi ;;
    *'stop den-tproxy'*|*'den-tproxy stop')
        "$DEN_ETC_DIR/tproxy-route.sh" stop
        rm -f active-tproxy ;;
esac
MOCK
cat > resolve <<'MOCK'
#!/bin/sh
printf '%s\n' "$1" >> resolves
[ "$1" = remote.example ] && cat resolved
MOCK
chmod 0755 ip svc resolve

passed=0
check() {
    if ! "$@" > out 2> err; then
        printf '失败 行 %s (%s), %s 通过, 1 失败\n' "${BASH_LINENO[0]}" "$*" "$passed" >&2
        cat out err diagnostics >&2
        exit 1
    fi
    passed=$((passed+1))
}
reject() { if "$@"; then return 1; fi; }
cli() { "$root/den" "$@" > response 2> diagnostics; }
render() {
    mkdir -p "$3" && "den_${1}_render" "$2" "$3" "$3/manifest" &&
        "den_${1}_validate" "$2" "$3" "$3/manifest"
}
schema_ipv6_type() {
    jq --arg role "$1" --argjson value "$2" '.[$role].ipv6=$value' "$1.json" > invalid.json &&
        reject den_state_validate invalid.json
}
no_route6() { [[ ! -e route6 && ! -e rule6 ]]; }

export DEN_INIT=systemd DEN_INIT_OVERRIDE=systemd
printf 'ID=debian\nVERSION_ID=13\n' > os
mkdir etc
touch diagnostics
uuid=01234567-89ab-4def-8123-456789abcdef
node=$(den_client_build_node main node.example "$uuid" /abc)
den_client_build_state eth0 192.168.1.0/24 223.5.5.5 "$node" > client.json
den_server_build_state server.example:8443 user "$uuid" /abc > server.json
den_landing_build_state landing.example:8443 user "$uuid" /abc > landing.json
den_relay_build_state xray > relay-empty.json
den_relay_forward_add relay-empty.json web 9443 192.0.2.5 443 tcp,udp relay-forward.json
jq --arg uuid "$uuid" '.relay.rproxyS={enabled:true,$uuid,security:"none",listenPort:9444,publicPort:9444,
    mappings:[{name:"web",tag:"web",extPort:9445,proto:"tcp"}]}' relay-forward.json > relay.json

for role in client server landing relay; do
    check den_state_validate "$role.json"
    for invalid in null 1 '"true"' '[]' '{}'; do check schema_ipv6_type "$role" "$invalid"; done
    check render "$role" "$role.json" "legacy-$role"
    check "den_${role}_ipv6_set" "$role.json" true "$role-on.json"
    check "den_${role}_ipv6_set" "$role-on.json" false "$role-off.json"
    check reject "den_${role}_ipv6_set" "$role.json" 0 invalid.json
    check render "$role" "$role-on.json" "on-$role"
    check render "$role" "$role-off.json" "off-$role"
done

legacy=legacy-client on=on-client off=off-client
check jq -e '.inbounds[0].listen=="0.0.0.0"' "$legacy/xray-client.json"
check reject grep -Eq 'qtype 28|ip6 |meta nfproto ipv6|ip -6|net.ipv6' \
    "$legacy/mosdns-client.yaml" "$legacy/nft-tproxy.conf" "$legacy/tproxy-route.sh" "$legacy/99-den-client.conf"
check jq -e '.inbounds[0].listen=="::"' "$on/xray-client.json"
jq '.inbounds[0].listen="0.0.0.0"' "$on/xray-client.json" > ipv4.json
check cmp ipv4.json "$legacy/xray-client.json"
check cmp "$on/mosdns-client.yaml" "$legacy/mosdns-client.yaml"
check cmp "$on/manifest" "$legacy/manifest"
for needle in 'meta nfproto ipv6 meta l4proto { tcp, udp } goto prerouting_ipv6' \
    'fib daddr type local th dport 53 return' 'fib daddr type { local, broadcast, multicast } return' \
    'ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return' 'tproxy ip6 to [::1]:12345 accept'; do
    check grep -Fq "$needle" "$on/nft-tproxy.conf"
done
check /bin/sh -n "$on/tproxy-route.sh"
check /bin/sh "$on/tproxy-route.sh" start
check /bin/sh "$on/tproxy-route.sh" start
check test -f route6
check test -f rule6
check /bin/sh "$on/tproxy-route.sh" stop
check /bin/sh "$on/tproxy-route.sh" stop
check no_route6
check grep -Fxq net.ipv6.conf.all.forwarding=1 "$on/99-den-client.conf"
check grep -Fxq net.ipv6.conf.eth0.forwarding=1 "$on/99-den-client.conf"
for f in xray-client.json tproxy-route.sh 99-den-client.conf manifest; do check cmp "$legacy/$f" "$off/$f"; done
check awk '
    /chain forward \{/ {chain="forward"}
    /chain output \{/ {chain="output"}
    /meta nfproto ipv6 ip6 daddr != .* counter reject/ {guard[chain]=NR}
    /meta mark 255 return/ {mark=NR}
    END {exit !(guard["forward"] && guard["output"] && guard["output"]<mark)}
' "$off/nft-tproxy.conf"
dns_order() {
    awk -v adblock="$2" '
        /tag: main$/ {main=1}
        main&&/jump adblock_check/ {ad=NR}
        main&&/matches: qtype 28/ {aaaa=NR}
        main&&/exec: reject 0/ {reject=NR}
        main&&/exec: \$dns_cache/ {cache=NR}
        main&&/qname \$direct_list/ && !direct {direct=NR}
        END {exit !(aaaa && reject==aaaa+1 && reject<cache && cache<direct &&
                    (adblock==0 ? !ad : ad && ad<aaaa))}
    ' "$1"
}
check dns_order "$off/mosdns-client.yaml" 0
check den_client_adblock_enable client-off.json client-adblock.json
check render client client-adblock.json off-adblock
check dns_order off-adblock/mosdns-client.yaml 1

check grep -Fxq '    listen 8443 ssl;' on-server/nginx.conf
check grep -Fxq '    listen [::]:8443 ssl;' on-server/nginx.conf
diff_server() {
    local f
    (cd legacy-server && ls -A | grep -vx 'nginx-main.conf') > ds-left
    (cd off-server && ls -A | grep -vx 'nginx-main.conf') > ds-right
    cmp -s ds-left ds-right || return 1
    while IFS= read -r f; do
        cmp -s "legacy-server/$f" "off-server/$f" || return 1
    done < ds-left
}
check diff_server
check jq -e '.inbounds[0].listen=="::"' on-landing/xray-landing.json
check diff -r legacy-landing off-landing
check jq -e '(.inbounds|length)==3 and all(.inbounds[];.listen=="::")' on-relay/xray-relay.json
check diff -r legacy-relay off-relay
check jq -e 'all(.inbounds[];.listen=="0.0.0.0")' legacy-relay/xray-relay.json

forward_host() {
    jq --arg host "$1" '.relay.forwards[0].targetHost=$host' relay-forward.json > address.json &&
        den_state_validate address.json
}
for address in 2001:db8::1 ::ffff:192.0.2.1 :: ::1 1:2:3:4:5:6:7:ABCD 1:2:3:4:5:6:192.0.2.1; do
    check forward_host "$address"
done
for address in 2001:::1 2001:db8::1::2 2001:db8::example 2001:db8:1 1:2:3:4:5:6:7:8:9 \
    1:2:3:4:5:6:7:8:: ::ffff:192.0.2.256 ::ffff:192.00.2.1 fe80::1%eth0 '[::1]' ':1:2:3:4:5:6:7'; do
    check reject forward_host "$address"
done

jq '.relay.engine="nft"' relay-forward.json > relay-nft.json
check den_relay_forward_add relay-nft.json v6 9446 2001:db8::1 8443 tcp,udp relay-mixed.json
check render relay relay-mixed.json mixed-legacy
check jq -e '.hasDomains==false' mixed-legacy/relay-runtime.json
check test ! -s resolves
check grep -Fxq 'net.ipv6.conf.all.forwarding=1' mixed-legacy/99-den-relay.conf
check den_relay_ipv6_set relay-nft.json true relay-nft-on.json
check render relay relay-nft-on.json nft-on
check grep -Fxq 'net.ipv6.conf.all.forwarding=1' nft-on/99-den-relay.conf
check render relay relay-nft.json nft-legacy
check reject grep -Fq 'net.ipv6.conf.all.forwarding' nft-legacy/99-den-relay.conf
check den_relay_forward_add relay-mixed.json mapped 9447 ::ffff:192.0.2.1 8444 relay-mapped.json
check den_relay_forward_add relay-mapped.json dns 9448 remote.example 8445 relay-dns.json
check den_relay_ipv6_set relay-dns.json true relay-dns-on.json
printf '192.0.2.10\n' > resolved
cp relay-dns-on.json "$DEN_STATE_FILE"
check cli apply
for needle in 'meta nfproto ipv4 tcp dport 9443 dnat ip to 192.0.2.5:443' \
    'meta nfproto ipv6 tcp dport 9446 dnat ip6 to [2001:db8::1]:8443' \
    'meta nfproto ipv6 udp dport 9446 dnat ip6 to [2001:db8::1]:8443' \
    'meta nfproto ipv6 ct status dnat ip6 daddr 2001:db8::1 udp dport 8443 masquerade' \
    'meta nfproto ipv6 tcp dport 9447 dnat ip6 to [::ffff:192.0.2.1]:8444'; do
    check grep -Fq "$needle" "$DEN_ETC_DIR/nft-relay.conf"
done
check grep -Fq '/proc/sys/net/ipv6/conf/all/forwarding' "$DEN_ETC_DIR/relay-nft.sh"
check grep -Fq '[WARN]' "$DEN_ETC_DIR/relay-nft.sh"
check /bin/sh -n "$DEN_ETC_DIR/relay-nft.sh"
: > resolves
printf '192.0.2.11\n' > resolved
check cli forward refresh
printf 'remote.example\n' > expected-resolves
check cmp expected-resolves resolves
check grep -Fq 'dnat ip to 192.0.2.11:8445' "$DEN_ETC_DIR/nft-relay.conf"
check reject cli forward add invalid 9449 not-an-ip 443
check cmp relay-dns-on.json "$DEN_STATE_FILE"

for init in systemd openrc; do
    export DEN_INIT=$init DEN_INIT_OVERRIDE=$init
    if [[ $init == systemd ]]; then printf 'ID=debian\nVERSION_ID=13\n' > os
    else printf 'ID=alpine\nVERSION_ID=3.22\n' > os; fi
    : > services
    for role in client server landing relay; do
        cp "$role.json" "$DEN_STATE_FILE"
        check cli apply
        check cli status
        check reject grep -Fq 'IPv6:' response
        check cli ipv6 status
        check grep -Fxq 'IPv6: off (legacy ipv4-only)' response
        if [[ $role == client ]]; then
            touch fail-start
            check reject cli ipv6 enable
            check cmp client.json "$DEN_STATE_FILE"
            check cmp legacy-client/nft-tproxy.conf "$DEN_ETC_DIR/nft-tproxy.conf"
            check no_route6
        fi
        check cli ipv6 enable
        check jq -e '.[.role].ipv6==true' "$DEN_STATE_FILE"
        check cli ipv6 status
        check grep -Fxq 'IPv6: on' response
        check cli status
        check grep -Fxq 'IPv6: on' response
        if [[ $role == client ]]; then check test -f rule6; check test -f route6; fi
        check cli ipv6 disable
        check jq -e '.[.role].ipv6==false' "$DEN_STATE_FILE"
        check cli ipv6 status
        expected='IPv6: off'
        if [[ $role == client ]]; then expected='IPv6: off (strict leak guard)'; check no_route6; fi
        check grep -Fxq "$expected" response
        check cli status
        check grep -Fxq "$expected" response
    done
    if [[ $init == systemd ]]; then
        check grep -Fxq 'systemctl restart den-tproxy' services
        check test -f units/den-tproxy.service
    else
        check grep -Fq 'rc-service den-tproxy restart' services
        check test -x init/den-tproxy
    fi
done
printf '通过 %s，失败 0\n' "$passed"
