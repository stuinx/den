#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.p3_3.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N DEN_CLIENT_MOSDNS_LISTEN DEN_WG_STAGE_PRIVKEY
export TMPDIR=$tmp DEN_ETC_DIR=$tmp/etc DEN_RUN_DIR=$tmp/run DEN_WG_DIR=$tmp/etc/wg
export DEN_BIN=$root/den DEN_OS_RELEASE_FILE=$tmp/os DEN_EUID_OVERRIDE=0
export DEN_XRAY_BIN=true DEN_MOSDNS_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_NGINX_BIN=true
export DEN_NFT_BIN=true DEN_SYSCTL_CMD=$tmp/sysctl DEN_IP_BIN=$tmp/ip DEN_SVC_RUNNER=$tmp/svc
export DEN_WG_BIN=$tmp/wg DEN_QRENCODE_BIN=$tmp/qr DEN_OPENRC_RUNLEVEL_DIR=$tmp/runlevels
export DEN_BIN_LINK=$tmp/bin/den DEN_LIB_LINK=$tmp/lib/den DEN_INSTALL_DIR=$tmp/install
export DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_OPENRC=$tmp/init
export DEN_SERVER_UNIT_DIR_SYSTEMD=$tmp/units DEN_SERVER_UNIT_DIR_OPENRC=$tmp/init
export DEN_LANDING_UNIT_DIR_SYSTEMD=$tmp/units DEN_LANDING_UNIT_DIR_OPENRC=$tmp/init
export DEN_RELAY_UNIT_DIR_SYSTEMD=$tmp/units DEN_RELAY_UNIT_DIR_OPENRC=$tmp/init
export DEN_CLIENT_SYSCTL_CONF=$tmp/client-sysctl DEN_SERVER_SYSCTL_CONF=$tmp/server-sysctl
export DEN_LANDING_SYSCTL_CONF=$tmp/landing-sysctl DEN_RELAY_SYSCTL_CONF=$tmp/relay-sysctl
export DEN_DDNS_UNIT_DIR_SYSTEMD=$tmp/units DEN_DDNS_UNIT_DIR_OPENRC=$tmp/init
export DEN_DDNS_CRON_FILE=$tmp/cron DEN_RELAY_CRON_FILE=$tmp/cron DEN_NGINX_CONF=$tmp/nginx
for module in common platform service state txn server client wg; do source "$root/lib/$module.sh"; done

cat > ip <<'MOCK'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> ip.calls
case "$*" in
    '-4 -o addr show '*) echo '1: eth0 inet 192.168.1.2/24 scope global eth0' ;;
    'link show dev '*) test -e "link-$4" ;;
    'link add dev '*) test "$5 $6" = 'type wireguard'; touch "link-$4" ;;
    'link del dev '*) rm -f "link-$4" ;;
    'link set dev '*) test -e "link-$4" ;;
    'addr replace '*) test -e "link-$5" ;;
esac
MOCK
cat > wg <<'MOCK'
#!/bin/sh
set -eu
case "$1" in
    genkey)
        n=0
        if [ -f counter ]; then n=$(cat counter); fi
        n=$((n+1))
        echo "$n" > counter
        printf '%042dA=\n' "$n" ;;
    pubkey)
        read -r secret
        printf 'B%s\n' "${secret#?}" ;;
    setconf)
        test -e "link-$2"
        test -f "$3"
        if [ -e fail-wg ]; then
            rm fail-wg
            grep '^PrivateKey' "$3" >&2
            exit 1
        fi
        printf 'setconf %s\n' "$2" >> ip.calls ;;
esac
MOCK
cat > svc <<'MOCK'
#!/bin/sh
set -eu
echo "$*" >> services
service=${3:-}
case "$1:$2" in
    systemctl:daemon-reload) exit 0 ;;
    systemctl:is-active) test -f "active-$4"; exit ;;
    systemctl:is-enabled) test -f "runlevels/default/$4"; exit ;;
    rc-service:den-wg) op=$3; service=$2 ;;
    rc-service:*) [ "$3" != status ]; exit ;;
    rc-update:*) op=$2 ;;
    systemctl:*) op=$2 ;;
esac
if [ "$service" != den-wg ]; then exit 0; fi
case "$op" in
    status) test -f active-den-wg ;;
    enable|add) mkdir -p runlevels/default; touch runlevels/default/den-wg ;;
    disable|del) rm -f runlevels/default/den-wg ;;
    start|restart)
        if [ -e active-den-wg ]; then "$DEN_ETC_DIR/wg-route.sh" stop; fi
        rm -f active-den-wg
        "$DEN_ETC_DIR/wg-route.sh" start
        touch active-den-wg ;;
    stop) "$DEN_ETC_DIR/wg-route.sh" stop; rm -f active-den-wg ;;
esac
MOCK
cat > sysctl <<'MOCK'
#!/bin/sh
if [ -e fail-sysctl ]; then rm fail-sysctl; exit 1; fi
MOCK
cat > qr <<'MOCK'
#!/bin/sh
test "$*" = '-t UTF8' && grep -q '^\[Interface\]$' && echo 'QR UTF8'
MOCK
chmod 0755 ip wg svc sysctl qr
touch diagnostics response

passed=0
check() {
    if ! "$@" > out 2> err; then
        printf '失败 行 %s，%s 通过，1 失败\n' "${BASH_LINENO[0]}" "$passed" >&2
        sed -E 's#[A-Za-z0-9+/]{43}=#[KEY]#g' err diagnostics >&2
        exit 1
    fi
    passed=$((passed+1))
}
reject() { if "$@"; then return 1; fi; }
cli() { /bin/bash "$root/den" "$@" > response 2> diagnostics; }
render() {
    mkdir -p "$2" && den_client_render "$1" "$2" "$2/manifest" && den_client_validate "$1" "$2" "$2/manifest"
}
reject_schema() {
    jq "$1" enabled.json > invalid.json && reject den_state_validate invalid.json
}
check_secrets() {
    local file
    : > key-patterns
    for file in "$DEN_WG_DIR"/*.key; do
        [[ $(_den_file_mode "$file") == 600 ]] || return 1
        _den_wg_read_key "$file" >> key-patterns || return 1
    done
    [[ $(_den_file_mode "$DEN_ETC_DIR/wg0.conf") == 600 ]] &&
        reject grep -Fqf key-patterns "$DEN_STATE_FILE" "$DEN_ETC_DIR/state.prev.json" response diagnostics &&
        ! grep -Fq 'PrivateKey' diagnostics
}
no_wg_run() { [[ ! -e link-wg0 && ! -e link-travel && ! -e active-den-wg && ! -e runlevels/default/den-wg ]]; }

export DEN_INIT=systemd DEN_INIT_OVERRIDE=systemd
printf 'ID=debian\nVERSION_ID=13\n' > os
uuid=01234567-89ab-4def-8123-456789abcdef
node=$(den_client_build_node main node.example "$uuid" /abc)
den_client_build_state eth0 192.168.1.0/24 223.5.5.5 "$node" > legacy.json
jq '.client.wireguard={enabled:false}' legacy.json > disabled.json
check render legacy.json legacy
check render disabled.json disabled
check diff -r legacy disabled
for inactive in '{}' '{"enabled":null}' '{"enabled":"true"}'; do
    jq --argjson wg "$inactive" '.client.wireguard=$wg' legacy.json > inactive.json
    check render inactive.json inactive
    check diff -r legacy inactive
done
check reject grep -E 'wg0|wg-route|den-wg|wg_postrouting' legacy/manifest legacy/nft-tproxy.conf
check grep -Fq 'listen: "192.168.1.2:53"' legacy/mosdns-client.yaml
if git -C "$root" cat-file -e 6ece1b6:lib/client.sh 2>/dev/null; then
    git -C "$root" show 6ece1b6:lib/client.sh > baseline-client.sh
    git -C "$root" show 6ece1b6:lib/state.sh > baseline-state.sh
    mkdir baseline
    (source ./baseline-state.sh; source ./baseline-client.sh; den_client_render legacy.json baseline baseline/manifest)
    check diff -r baseline legacy
fi

private_file=$tmp/fixture.key
check den_wg_save_key "$(den_wg_genkey)" "$private_file"
public_key=$(den_wg_pubkey < "$private_file")
check den_client_wg_enable legacy.json home.example 51820 51821 172.16.66.1/24 1420 wg0 "$private_file" "$public_key" enabled.json
check den_state_validate enabled.json
check reject den_wg_save_key 'invalid' "$private_file"
ln -s "$private_file" key-link
check reject _den_wg_read_key key-link
cp "$private_file" wrong-mode
chmod 0644 wrong-mode
check reject _den_wg_read_key wrong-mode
for expr in \
    '.publicKey="abcd"' '.publicKey |= (.[:42]+"B=")' '.publicKey += "\n"' \
    '.subnetCidr="172.16.66.1/31"' '.subnetCidr="172.16.66.0/24"' \
    '.subnetCidr="172.16.66.255/24"' '.subnetCidr="172.16.66.999/24"' '.subnetCidr="172.16.66.1/7"' \
    '.mtu=1279' '.mtu=1501' '.mtu=1420.5' '.interface="eth0"' '.interface="a/b"' \
    '.listenPort=0' '.listenPort=12345' '.listenPort=10808' '.publicPort=65536' \
    '.endpointHost="https://home.example"' '.privateKeyFile=""' '.peers={}' \
    '.peers=[{name:"a",address:"172.16.66.2/24",publicKey:.publicKey}]'; do
    check reject_schema ".client.wireguard |= ($expr)"
done
for field in name address publicKey; do
    check reject_schema ".client.wireguard |= (.peers=[{name:\"a\",address:\"172.16.66.2/32\",publicKey:.publicKey},
        {name:\"b\",address:\"172.16.66.3/32\",publicKey:(.publicKey|sub(\"^.\";\"C\"))}] | .peers[1].$field=.peers[0].$field)"
done
check reject_schema '.client.fwd0={enabled:true,domain:"f.example",publicHost:"f.example",publicPort:443,
    listenPort:51820,path:"/fwd",users:[],cert:{certFile:"cert",keyFile:"key"}}'

check test "$(den_wg_subnet_info 172.16.66.6/29)" = '172.16.66.0/29|172.16.66.6|172.16.66.1|172.16.66.6|29'
check test "$(den_wg_subnet_info 255.255.255.253/30)" = '255.255.255.252/30|255.255.255.253|255.255.255.253|255.255.255.254|30'
check test "$(den_wg_subnet_info 1.0.0.1/8)" = '1.0.0.0/8|1.0.0.1|1.0.0.1|1.255.255.254|8'
check den_wg_ip_in_subnet 255.255.255.254/32 255.255.255.253/30
for address in 255.255.255.253/32 255.255.255.252/32 255.255.255.255/32 255.255.255.251/32 255.255.255.254/30; do
    check reject den_wg_ip_in_subnet "$address" 255.255.255.253/30
done
check test "$(den_wg_next_peer_ip enabled.json)" = 172.16.66.2/32
jq '.client.wireguard.subnetCidr="255.255.255.253/30"' enabled.json > small.json
check test "$(den_wg_next_peer_ip small.json)" = 255.255.255.254/32
check den_client_wg_peer_add small.json full 255.255.255.254/32 "$public_key" '' full.json
check reject den_wg_next_peer_ip full.json

for combination in default v6-on v6-off adblock rproxy fwd0 all; do
    case $combination in
        default) cp enabled.json combo.json ;;
        v6-on) jq '.client.ipv6=true' enabled.json > combo.json ;;
        v6-off) jq '.client.ipv6=false' enabled.json > combo.json ;;
        adblock) jq '.client.adblock={enabled:true,allow:["test.example"],block:[]}' enabled.json > combo.json ;;
        rproxy|fwd0|all)
            jq --arg c "$combination" --arg uuid "$uuid" '
                if $c=="rproxy" or $c=="all" then
                    .client.rproxyC={enabled:true,$uuid,security:"none",serverHost:"r.example",serverPort:443,mappings:[]}
                else . end |
                if $c=="fwd0" or $c=="all" then
                    .client.fwd0={enabled:true,domain:"f.example",publicHost:"f.example",publicPort:443,
                        listenPort:9443,path:"/fwd",users:[],cert:{certFile:"/unused/cert",keyFile:"/unused/key"}}
                else . end |
                if $c=="all" then .client.ipv6=true | .client.adblock={enabled:true} else . end' enabled.json > combo.json ;;
    esac
    check render combo.json "$combination"
    check grep -Fq 'iifname "wg0" ip saddr 172.16.66.0/24 goto prerouting_ipv4' "$combination/nft-tproxy.conf"
    check grep -Fq 'iifname != "eth0" return' "$combination/nft-tproxy.conf"
    check grep -Fq 'ip saddr 172.16.66.0/24 oifname "eth0" masquerade' "$combination/nft-tproxy.conf"
    check grep -Fq 'chain wg_postrouting' "$combination/nft-tproxy.conf"
    check reject grep -Eq 'flush[[:space:]]+ruleset' "$combination/nft-tproxy.conf"
    check grep -Fq 'listen: "0.0.0.0:53"' "$combination/mosdns-client.yaml"
done
export DEN_CLIENT_MOSDNS_LISTEN=192.168.1.2:5353
check render enabled.json explicit-dns
check grep -Fq 'listen: "192.168.1.2:5353"' explicit-dns/mosdns-client.yaml
unset DEN_CLIENT_MOSDNS_LISTEN
printf '# changed\n' >> default/wg0.conf
check reject den_client_validate enabled.json default default/manifest

for init in systemd openrc; do
    export DEN_INIT=$init DEN_INIT_OVERRIDE=$init
    if [[ $init == openrc ]]; then
        printf 'ID=alpine\nVERSION_ID=3.22\n' > os
        unit=$tmp/init/den-wg
        dependency='depend() { need net den-tproxy; }'
    else
        unit=$tmp/units/den-wg.service
        dependency='After=network-online.target den-tproxy.service'
    fi
    mkdir -p "$DEN_ETC_DIR"
    cp legacy.json "$DEN_STATE_FILE"
    touch fail-wg
    check reject cli wg enable --endpoint home.example
    check no_wg_run
    check test ! -e "$DEN_WG_DIR/server.key"
    check test ! -e "$unit"
    check cmp -s "$DEN_STATE_FILE" legacy.json
    check reject grep -Fq 'PrivateKey' diagnostics

    swap_count=$(awk 'END {print NR+1}' default/manifest)
    DEN_TXN_CRASH_AFTER_SWAP_N=$swap_count check reject cli wg enable --endpoint home.example
    check test -f "$DEN_WG_DIR/server.key"
    check test -f "$DEN_ETC_DIR/.txn/journal.json"
    check cmp -s "$DEN_STATE_FILE" legacy.json
    check cli wg enable --endpoint home.example
    check test ! -e "$DEN_ETC_DIR/.txn"
    check grep -Fxq "$dependency" "$unit"
    check grep -Fxq 'ListenPort = 51820' "$DEN_ETC_DIR/wg0.conf"
    check reject grep -Eq '^(Address|DNS|MTU) =' "$DEN_ETC_DIR/wg0.conf"
    check grep -Fxq 'addr replace 172.16.66.1/24 dev wg0' ip.calls
    check test -e active-den-wg
    check cli wg peer add auto
    check cli wg peer add manual --address 172.16.66.9/32
    check cli wg peer add imported --public-key "$public_key"
    check cli wg peer list
    check grep -Fq 'auto|172.16.66.2/32|' response
    check grep -Fq 'manual|172.16.66.9/32|' response
    check grep -Fxq "imported|172.16.66.3/32|$public_key" response
    check check_secrets
    check reject cli wg peer add rejected --address 172.16.66.1/32
    check reject cli wg peer add rejected --address 172.16.66.255/32
    check reject cli wg peer add rejected --address 172.16.66.99/32 --public-key "$public_key"

    check cli wg peer show
    check grep -Fxq 'Address = 172.16.66.2/32' response
    auto_key_file=$(jq -er '.client.wireguard.peers[] | select(.name=="auto") | .privateKeyFile' "$DEN_STATE_FILE")
    check awk 'NR==FNR {key=$0; next} $0=="PrivateKey = " key {found=1} END {exit !found}' "$auto_key_file" response
    check cli wg peer show imported
    check grep -Fxq 'PrivateKey = <YOUR_PRIVATE_KEY>' response
    check cli wg peer show manual --qr
    check grep -Fxq 'QR UTF8' response
    check cli wg status
    check grep -Fq 'WireGuard: on (wg0, UDP 51820, Peers 3)' response
    check check_secrets
    check cli status
    check grep -Fq 'WireGuard: on' response
    check check_secrets

    cp "$DEN_STATE_FILE" before.json
    cp "$DEN_ETC_DIR/wg0.conf" before.conf
    find "$DEN_WG_DIR" -type f | sort > before.keys
    touch fail-wg
    check reject cli wg peer add rollback
    find "$DEN_WG_DIR" -type f | sort > after.keys
    check cmp -s before.keys after.keys
    check cmp -s "$DEN_STATE_FILE" before.json
    check cmp -s "$DEN_ETC_DIR/wg0.conf" before.conf
    check test -e active-den-wg
    check check_secrets

    touch fail-wg
    check reject cli wg enable --endpoint 2001:db8::1 --iface travel
    check cmp -s "$DEN_STATE_FILE" before.json
    check test -e link-wg0
    check test ! -e link-travel
    check cli wg enable --endpoint 2001:db8::1 --public-port 1234 --iface travel
    check test ! -e link-wg0
    check test -e link-travel
    check cli wg peer show imported
    check grep -Fxq 'Endpoint = [2001:db8::1]:1234' response
    check grep -Fxq 'DNS = 172.16.66.1' response
    check grep -Fxq 'AllowedIPs = 0.0.0.0/0' response
    check reject cli wg enable --endpoint home.example --subnet 172.16.66.1/30
    check cli wg peer del manual
    check reject cli wg peer show manual

    cp "$DEN_STATE_FILE" before.json
    touch fail-sysctl
    check reject cli wg disable
    check cmp -s "$DEN_STATE_FILE" before.json
    check test -e active-den-wg
    check test -e runlevels/default/den-wg
    check test -e link-travel
    check cli wg disable
    check no_wg_run
    check cli wg status
    check grep -Fxq 'WireGuard: off' response
    check reject grep -Eq 'wg0|travel|wg_postrouting' "$DEN_ETC_DIR/nft-tproxy.conf"
    check cli wg enable --endpoint home.example
    check cli wg peer list
    check grep -Fq 'auto|172.16.66.2/32|' response
    check cli uninstall --yes
    check no_wg_run
    check test ! -e "$unit"
    check test ! -e "$DEN_ETC_DIR"
done
printf 'P3-3: %s 通过，0 失败\n' "$passed"
