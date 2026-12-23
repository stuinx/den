#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.p3_1.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N
export TMPDIR=$tmp DEN_ETC_DIR=$tmp/etc DEN_RUN_DIR=$tmp/run DEN_BIN=$root/den
export DEN_OS_RELEASE_FILE=$tmp/os DEN_INIT_OVERRIDE=systemd DEN_INIT=systemd DEN_EUID_OVERRIDE=0
export DEN_OFFLINE_DIR=$tmp/offline DEN_DOWNLOAD_CMD=false
export DEN_XRAY_BIN=true DEN_NFT_BIN=true DEN_IP_BIN=true DEN_TPROXY_PROBE_CMD=true DEN_SYSCTL_CMD=true
export DEN_MOSDNS_VALIDATE_CMD=$tmp/mos DEN_SVC_RUNNER=$tmp/svc DEN_CLIENT_MOSDNS_LISTEN=0.0.0.0:53
export DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units DEN_DDNS_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units
export DEN_CLIENT_UNIT_DIR_OPENRC=$tmp/init DEN_SERVER_UNIT_DIR_OPENRC=$tmp/init
export DEN_LANDING_UNIT_DIR_OPENRC=$tmp/init DEN_RELAY_UNIT_DIR_OPENRC=$tmp/init
export DEN_CLIENT_SYSCTL_CONF=$tmp/client-sysctl DEN_SERVER_SYSCTL_CONF=$tmp/server-sysctl
export DEN_LANDING_SYSCTL_CONF=$tmp/landing-sysctl DEN_RELAY_SYSCTL_CONF=$tmp/relay-sysctl
export DEN_CLIENT_ADBLOCK_ALLOW_FILE=$tmp/etc/custom-allow.txt DEN_CLIENT_ADBLOCK_BLOCK_FILE=$tmp/etc/custom-block.txt
export DEN_DDNS_CRON_FILE=$tmp/crontab DEN_RELAY_CRON_FILE=$tmp/crontab
export DEN_INSTALL_DIR=$tmp/install DEN_BIN_LINK=$tmp/bin/den DEN_LIB_LINK=$tmp/lib/den DEN_NGINX_CONF=$tmp/nginx.conf
export DEN_DDNS_API_CMD=$tmp/api DEN_CF_API_BASE=https://cloudflare.invalid/client/v4
export DEN_DDNS_IP4_CMD=$tmp/ip4 DEN_DDNS_IP6_CMD=$tmp/ip6
for module in common platform service state txn assets server landing relay client ddns; do source "$root/lib/$module.sh"; done
mkdir offline etc disabled legacy
printf 'ID=debian\nVERSION_ID=13\n' > os

cat > mos <<'MOCK'
#!/bin/bash
set -eu
probe=false
if [[ $1 == start ]]; then
    [[ $2 == -c ]] || exit 1
    probe=true
    shift 2
    grep -Fq 'listen: "127.0.0.1:0"' "$1"
fi
[[ ! -e fail-mos && -s $1 ]] || exit 1
if grep -q 'tag: adblock_allow' "$1"; then
    files=$(awk -F'"' '/\.expected\..*\/adblock-(allow|block)\.txt"/ {print $2}' "$1")
    grep -q '/adblock-allow.txt$' <<< "$files"
    grep -q '/adblock-block.txt$' <<< "$files"
    while IFS= read -r f; do [[ -f $f ]] || exit 1; done <<< "$files"
    if [[ -e first-probe ]]; then
        [[ ! -e $DEN_CLIENT_ADBLOCK_ALLOW_FILE && ! -e $DEN_CLIENT_ADBLOCK_BLOCK_FILE ]] || exit 1
        rm first-probe
    fi
fi
if [[ $probe == true ]]; then
    touch started-mos-probe
    exec sleep 10
fi
MOCK
cat > svc <<'MOCK'
#!/bin/sh
echo "$*" >> services
case "$*" in
    *is-active*|*is-enabled*|*status*) exit 1 ;;
esac
MOCK
printf '%s\n' '#!/bin/sh' 'cat address4' > ip4
printf '%s\n' '#!/bin/sh' 'cat address6' > ip6
cat > api <<'MOCK'
#!/bin/bash
set -eu
[[ $DEN_CF_API_TOKEN == p3-fixture-token ]]
[[ "$*" != *p3-fixture-token* ]]
method=$1 url=$2
printf '%s %s\n' "$method" "${url#*client/v4}" >> calls
case "$method ${url#*client/v4}" in
    'GET /zones?name=update.host.example') echo '{"success":true,"result":[]}' ;;
    'GET /zones?name=host.example') echo '{"success":true,"result":[{"id":"zone1","name":"host.example"}]}' ;;
    'GET /zones/zone1/dns_records?type='*)
        type=${url#*type=}; type=${type%%&*}
        if [[ -e record-$type ]]; then
            printf '{"success":true,"result":[{"id":"record-%s"}]}\n' "$type"
        else
            echo '{"success":true,"result":[]}'
        fi ;;
    'POST /zones/zone1/dns_records'|'PUT /zones/zone1/dns_records/record-'*)
        type=$(jq -er .type <<< "$3")
        if [[ -e fail-aaaa && $type == AAAA ]]; then
            printf '%s\n' "$DEN_CF_API_TOKEN" >&2
            jq -cn --arg bad "$DEN_CF_API_TOKEN" '{success:false,errors:[{message:$bad}]}'
            exit 0
        fi
        jq -e '.name=="update.host.example" and .ttl==1 and (.proxied|type=="boolean")' <<< "$3" >/dev/null
        jq -r '.content' <<< "$3" > "record-$type"
        printf '{"success":true,"result":{"id":"record-%s"}}\n' "$type" ;;
    *) exit 1 ;;
esac
MOCK
chmod 0755 mos svc ip4 ip6 api
mkdir bin
cat > bin/curl <<'MOCK'
#!/bin/bash
set -eu
[[ "$*" != *p3-fixture-token* ]]
case "${!#}" in
    https://4.ipw.cn) exit 22 ;;
    https://api-ipv4.ip.sb/ip) echo 'bad-ip'; exit ;;
    https://api.ipify.org) echo '198.51.100.2'; exit ;;
esac
method='' body=''
while (( $# > 1 )); do
    case $1 in
        -X) method=$2; shift ;;
        -H)
            if [[ $2 == @- ]]; then
                IFS= read -r header
                [[ $header == 'Authorization: Bearer p3-fixture-token' ]]
            fi
            shift ;;
        --data-binary) body=$2; shift ;;
    esac
    shift
done
export DEN_CF_API_TOKEN=${header#Authorization: Bearer }
if [[ -n $body ]]; then exec "$TMPDIR/api" "$method" "$1" "$body"; fi
exec "$TMPDIR/api" "$method" "$1"
MOCK
chmod 0755 bin/curl

passed=0
check() {
    if ! "$@" > out 2>err; then
        printf '失败 行 %s (%s), %s passed, 1 failed\n' "${BASH_LINENO[0]}" "$1" "$passed" >&2
        exit 1
    fi
    passed=$((passed+1))
}
reject() { if "$@"; then return 1; fi; }
cli() { "$root/den" "$@" > response 2> diagnostics; }
invalid() { jq "$1" old.json > invalid.json && reject den_state_validate invalid.json; }
no_token() { reject grep -Fq 'p3-fixture-token' "$@"; }
mode_is() { [[ $(_den_file_mode "$1") == "$2" ]]; }

uuid=01234567-89ab-4def-8123-456789abcdef
node=$(den_client_build_node main NODE.example "$uuid" /abc SNI.example)
den_client_build_state eth0 192.168.1.0/24 223.5.5.5 "$node" > old.json
check den_state_validate old.json
check den_client_adblock_enable old.json valid.json
check den_state_validate valid.json
check den_ddns_enable old.json update.host.example true true false 1440 valid.json
check den_state_validate valid.json
check den_ddns_enable old.json update.host.example false true true 1 valid.json
for expr in '.client.adblock=null' '.client.adblock={}' '.client.adblock={enabled:0}' \
    '.client.adblock={enabled:false,allow:null}' '.client.adblock={enabled:true,allow:["bad name"]}' \
    '.client.adblock={enabled:true,block:["dup.example","dup.example"]}' \
    '.ddns=null' '.ddns=[]' '.ddns={enabled:"false"}' '.ddns={enabled:true}'; do
    check invalid "$expr"
done
for expr in '.domain="bad:host"' '.provider="other"' '.ipv4=false | .ipv6=false' '.ipv4="yes"' \
    '.proxied=null' '.tokenFile=""' '.intervalMin=0' '.intervalMin=1441' '.intervalMin=1.5'; do
    jq ".ddns |= ($expr)" valid.json > invalid.json
    check reject den_state_validate invalid.json
done
check den_ddns_disable valid.json off.json
check jq -e '.ddns.enabled==false and .ddns.domain=="update.host.example"' off.json

for name in geosite.dat geoip.dat; do
    printf '%s\n' "$name" > "offline/$name"
    printf '%s  %s\n' "$(den_sha256_file "offline/$name")" "$name" > "offline/$name.sha256sum"
done
printf 'example.cn\n' > offline/direct-list.txt
printf '1.2.3.0/24\n' > offline/cn.txt
rules=$DEN_ETC_DIR/rules
check den_update_rules
check test ! -e "$rules/adblock-list.txt"
check jq -e 'has("adblockListSha256")|not' "$rules/rules-manifest.json"

cp old.json "$DEN_STATE_FILE"
check cli apply
cp "$DEN_ETC_DIR/mosdns-client.yaml" legacy/yaml
check den_client_render old.json legacy legacy/manifest
check cli adblock disable
check cmp legacy/yaml "$DEN_ETC_DIR/mosdns-client.yaml"
check den_client_render "$DEN_STATE_FILE" disabled disabled/manifest
check cmp legacy/manifest disabled/manifest
check cmp legacy/mosdns-client.yaml disabled/mosdns-client.yaml
check reject grep -q adblock legacy/manifest legacy/yaml

jq --arg path "$tmp/token-unused" '
    .client.nodes += [(.client.nodes[0] | .tag="ip" | .domain="192.0.2.5" | .sni="192.0.2.5")] |
    .client.rproxyC={enabled:false,serverHost:"Bridge.example",sni:"Bridge-SNI.example"} |
    .client.fwd0={enabled:false,domain:"FWD.example",publicHost:"Public.example"} |
    .client.fallbackDoh="https://Resolver.example:8443/dns-query" |
    .ddns={enabled:false,domain:"Update.Host.Example",tokenFile:$path}' old.json > "$DEN_STATE_FILE"
check cli adblock allow ALLOW.example
check cli adblock block BLOCK.example
check reject cli adblock block allow.example
check reject cli adblock allow block.example
check reject cli adblock allow not_a_hostname
mkdir probe
check den_client_adblock_enable "$DEN_STATE_FILE" probe/state.json
DEN_MOSDNS_BIN=$tmp/mos check den_client_render probe/state.json probe probe/manifest
DEN_MOSDNS_VALIDATE_CMD= DEN_MOSDNS_BIN=$tmp/mos check den_client_validate probe/state.json probe probe/manifest
check test -f started-mos-probe
touch first-probe
check cli adblock enable
check test ! -e first-probe
printf '%s\n' allow.example bridge-sni.example bridge.example fwd.example node.example public.example resolver.example sni.example update.host.example > expected-allow
check cmp expected-allow "$DEN_CLIENT_ADBLOCK_ALLOW_FILE"
check grep -Fxq block.example "$DEN_CLIENT_ADBLOCK_BLOCK_FILE"
check mode_is "$DEN_CLIENT_ADBLOCK_ALLOW_FILE" 644
check mode_is "$DEN_CLIENT_ADBLOCK_BLOCK_FILE" 644
check awk '/tag: main$/ {main=1} main&&/jump adblock_check/ {jump=NR} main&&/exec: \$dns_cache/ {cache=NR}
    main&&/qname \$direct_list/ {direct=NR} END {exit !(jump && jump<cache && cache<direct)}' "$DEN_ETC_DIR/mosdns-client.yaml"
check cli adblock list
check grep -Fxq allow.example response
check grep -Fxq block.example response
check cli adblock status
check grep -Fq '去广告: on' response
check cli status
check grep -Fq '去广告: on' response

printf 'full:ADS.example\r\ndomain:tracker.example\npure.example\n' > offline/adblock-list.txt
check cli rules update
check grep -Fq "$rules/adblock-list.txt" "$DEN_ETC_DIR/mosdns-client.yaml"
printf 'full:ads.example\ndomain:tracker.example\npure.example\n' > expected-rules
check cmp expected-rules "$rules/adblock-list.txt"
check jq -e --arg hash "$(den_sha256_file "$rules/adblock-list.txt")" '.adblockListSha256==$hash' "$rules/rules-manifest.json"
cp -R "$rules" previous-rules
printf 'good.example\n<html>bad</html>\n' > offline/adblock-list.txt
printf 'example2.cn\n' > offline/direct-list.txt
check reject den_update_rules
check diff -r previous-rules "$rules"
: > offline/adblock-list.txt
check reject den_update_rules
check diff -r previous-rules "$rules"
printf 'new.example\n' > offline/adblock-list.txt
fail_swap() (
    den_atomic_write_file() { [[ $1 != */rules-manifest.json ]] && cp "$2" "$1"; }
    den_update_rules
)
check reject fail_swap
check diff -r previous-rules "$rules"
rm offline/adblock-list.txt
check den_update_rules
check cmp previous-rules/adblock-list.txt "$rules/adblock-list.txt"
check jq -e --arg hash "$(den_sha256_file "$rules/adblock-list.txt")" '.adblockListSha256==$hash' "$rules/rules-manifest.json"

check cli adblock unallow ALLOW.example
check cli adblock unblock BLOCK.example
check reject cli adblock unallow allow.example
check reject cli adblock unblock block.example
check test ! -s "$DEN_CLIENT_ADBLOCK_BLOCK_FILE"
check cli adblock disable
check reject grep -q 'tag: adblock_' "$DEN_ETC_DIR/mosdns-client.yaml"

token_file=$DEN_ETC_DIR/ddns-cf.token
cache=$DEN_ETC_DIR/ddns-cache.json
check reject cli ddns enable --domain update.host.example
check reject den_ddns_save_token $'bad\ntoken'
touch fail-mos
check reject cli ddns enable --domain update.host.example --cf-token p3-fixture-token --ipv6
check test ! -e "$token_file"
check test ! -e units/den-ddns.timer
check no_token diagnostics response "$DEN_STATE_FILE"
rm fail-mos
check cli ddns enable --domain UPDATE.host.example --cf-token p3-fixture-token --ipv6 --proxied
check mode_is "$token_file" 600
check jq -e --arg file "$token_file" '.ddns == {enabled:true,provider:"cloudflare",domain:"update.host.example",
    tokenFile:$file,ipv4:true,ipv6:true,proxied:true,intervalMin:5}' "$DEN_STATE_FILE"
check no_token diagnostics response "$DEN_STATE_FILE"
check cli ddns status
check grep -Eq 'DDNS: on.*A/AAAA.*token=yes' response
check no_token diagnostics response
check cli status
check no_token diagnostics response
check grep -Fq "ExecStart=$DEN_BIN ddns run" units/den-ddns.service
check grep -Fxq OnBootSec=1min units/den-ddns.timer
check grep -Fxq OnUnitActiveSec=5min units/den-ddns.timer
check grep -Fxq 'systemctl enable den-ddns.timer' services
rm units/den-ddns.timer
check cli apply
check test -f units/den-ddns.timer

for bad in '256.1.1.1' '01.2.3.4' $'192.0.2.1\n192.0.2.2' $'192.0.2.1\n\n' ' 192.0.2.1'; do
    printf '%s\n' "$bad" > address4
    check reject den_ddns_detect_ip 4
done
for bad in '2001:::ff' '2001::db8::1' '2001:db8:1:2:3:4:5:6:7' '2001:db8::1%eth0' '::ffff:999.0.0.1'; do
    printf '%s\n' "$bad" > address6
    check reject den_ddns_detect_ip 6
done
printf '::ffff:192.0.2.1\n' > address6
check den_ddns_detect_ip 6
printf '198.51.100.1\n' > address4
printf '2001:db8::1\n' > address6
check cli ddns run
check mode_is "$cache" 600
check jq -e '.ip4=="198.51.100.1" and .ip6=="2001:db8::1" and .proxied==true' "$cache"
check test "$(grep -c '^POST ' calls)" = 2
check test "$(grep -c '^GET /zones?name=' calls)" = 2
check no_token diagnostics response calls "$cache"
cp calls old-calls
check cli ddns run
check cmp old-calls calls
check grep -q '跳过 API' diagnostics
cp "$cache" old-cache
printf '198.51.100.2\n' > address4
touch fail-aaaa
check reject cli ddns run
check cmp old-cache "$cache"
check no_token diagnostics response calls "$cache"
rm fail-aaaa
: > calls
check cli ddns run
check test "$(grep -c '^PUT ' calls)" = 2
check jq -e '.ip4=="198.51.100.2"' "$cache"
: > calls
check cli ddns run --force
check test "$(grep -c '^PUT ' calls)" = 2
check env PATH="$tmp/bin:$PATH" DEN_DDNS_API_CMD= DEN_DDNS_IP4_CMD= "$root/den" ddns run --force
check test "$(grep -c '^PUT ' calls)" = 4
check cli ddns disable
check grep -Fxq 'systemctl stop den-ddns.timer' services
check grep -Fxq 'systemctl disable den-ddns.timer' services
check reject cli ddns run
check cli uninstall --yes
check test ! -e units/den-ddns.timer
check test ! -e units/den-ddns.service
check test ! -e "$token_file"
check test ! -e "$cache"

mkdir -p "$DEN_ETC_DIR"
den_relay_build_state xray > "$DEN_STATE_FILE"
export DEN_INIT_OVERRIDE=openrc
printf 'ID=alpine\nVERSION_ID=3.22\n' > os
printf '# unrelated\n0 0 * * * echo keep\n' > original-cron
cp original-cron "$DEN_DDNS_CRON_FILE"
check cli ddns enable --domain update.host.example --cf-token p3-fixture-token --interval 120
check grep -Fxq "0 */2 * * * $DEN_BIN ddns run >/dev/null 2>&1" "$DEN_DDNS_CRON_FILE"
check mode_is "$DEN_DDNS_CRON_FILE" 600
check grep -Fxq 'rc-update add crond default' services
check grep -Fxq 'rc-service crond start' services
check cli ddns disable
check cmp original-cron "$DEN_DDNS_CRON_FILE"
check cli ddns enable --domain update.host.example --no-ipv4 --ipv6
check grep -Fxq "*/5 * * * * $DEN_BIN ddns run >/dev/null 2>&1" "$DEN_DDNS_CRON_FILE"
check test "$(grep -cFx '# den-ddns begin' "$DEN_DDNS_CRON_FILE")" = 1
check cli uninstall --yes
check cmp original-cron "$DEN_DDNS_CRON_FILE"
check test ! -e "$token_file"
printf 'p3_1: %d passed, 0 failed\n' "$passed"
