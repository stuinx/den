#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.p3_4.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_CLIENT_MOSDNS_LISTEN DEN_TXN_CRASH_AFTER_SWAP_N DEN_WG_STAGE_PRIVKEY
export TMPDIR=$tmp DEN_ETC_DIR=$tmp/etc DEN_RUN_DIR=$tmp/run DEN_WG_DIR=$tmp/etc/wg
export DEN_OS_RELEASE_FILE=$tmp/os DEN_EUID_OVERRIDE=0 DEN_ARCH_OVERRIDE=amd64
export DEN_XRAY_BIN=true DEN_MOSDNS_BIN=true DEN_MOSDNS_VALIDATE_CMD=true DEN_WG_BIN=true
export DEN_NFT_BIN=$tmp/nft DEN_IP_BIN=$tmp/ip DEN_TC_BIN=$tmp/tc DEN_SYSCTL_CMD=$tmp/sysctl DEN_SVC_RUNNER=$tmp/svc
export DEN_CLIENT_NFT_CONF=$tmp/etc/nft-tproxy.conf DEN_CLIENT_TPROXY_SCRIPT=$tmp/etc/tproxy-route.sh
export DEN_CLIENT_XRAY_CONF=$tmp/etc/xray-client.json DEN_CLIENT_MOSDNS_CONF=$tmp/etc/mosdns-client.yaml
export DEN_CLIENT_SYSCTL_CONF=$tmp/etc/client-sysctl DEN_RULES_DIR=$tmp/etc/rules
export DEN_CLIENT_UNIT_DIR_SYSTEMD=$tmp/units DEN_CLIENT_UNIT_DIR_OPENRC=$tmp/init
export DEN_PERF_FLOWTABLE_PROBE_CMD=$tmp/flow-probe DEN_PERF_CAKE_PROBE_CMD=true
export DEN_APT_SOURCES_DIR=$tmp/apt/sources DEN_APT_KEYRING_DIR=$tmp/apt/keyrings DEN_APT_CMD=$tmp/apt-get
export DEN_DOWNLOAD_CMD=$tmp/download DEN_GPG_CMD=$tmp/gpg DEN_UNAME_CMD=$tmp/kernel-uname DEN_VIRT_CMD=$tmp/virt
export PATH="$tmp:$PATH"
for module in common platform service state txn assets server relay client wg perf; do source "$root/lib/$module.sh"; done

cat > ip <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> ip.calls
case "$*" in
    '-4 -o addr show '*) echo '1: eth0 inet 192.168.1.2/24 scope global eth0' ;;
esac
MOCK
cat > nft <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> nft.calls
case "$1" in
    -c)
        test "$2" = -f && test -s "$3" || exit 1
        if [ "${TEST_FLOW_PROBE:-0}" = 1 ]; then cp "$3" flow.probed; fi ;;
    -f) test -s "$2" && cp "$2" nft.loaded ;;
    list) test -f nft.loaded ;;
    delete) rm -f nft.loaded ;;
    *) exit 1 ;;
esac
MOCK
cat > tc <<'MOCK'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> tc.calls
case "$1:$2" in
    qdisc:replace)
        if [ -f fail-cake ]; then rm fail-cake; exit 1; fi
        printf '%s\n' "$*" > qdisc.active ;;
    qdisc:del)
        cat qdisc.default > qdisc.default-on-delete
        rm -f qdisc.active ;;
    *) exit 1 ;;
esac
MOCK
cat > sysctl <<'MOCK'
#!/bin/sh
set -eu
case "$1:$2" in
    -n:net.core.default_qdisc) cat qdisc.default ;;
    -n:net.ipv4.tcp_congestion_control) echo bbr ;;
    -p:*) sed -n 's/^net.core.default_qdisc=//p' "$2" > qdisc.default ;;
    -w:net.core.default_qdisc=*) printf '%s\n' "${2#*=}" > qdisc.default ;;
    *) exit 1 ;;
esac
MOCK
cat > svc <<'MOCK'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> services
case "$*" in
    'systemctl is-active --quiet '*) test -f "active-$4" ;;
    'rc-service '*' status') test -f "active-$2" ;;
    'systemctl restart '*|'rc-service '*' restart')
        name=$3
        if [ "$1" = rc-service ]; then name=$2; fi
        if [ "$name" = den-tproxy ]; then
            if [ -e "active-$name" ]; then "$DEN_CLIENT_TPROXY_SCRIPT" stop; fi
            rm -f "active-$name"
            "$DEN_CLIENT_TPROXY_SCRIPT" start
        fi
        touch "active-$name" ;;
esac
MOCK
cat > flow-probe <<'MOCK'
#!/bin/sh
test "$1" = eth0
MOCK
cat > kernel-uname <<'MOCK'
#!/bin/sh
test "$1" = -r && echo 6.12.0-test
MOCK
cat > virt <<'MOCK'
#!/bin/sh
if [ -n "${TEST_CONTAINER:-}" ]; then
    echo "$TEST_CONTAINER"
elif [ "${1:-}" = --container ]; then
    echo none
    exit 1
else
    echo kvm
fi
MOCK
cat > download <<'MOCK'
#!/bin/sh
set -eu
printf '%s\n' "$1" >> downloads
case "$1" in
    https://pkgs.zabbly.com/key.asc) echo zabbly-key > "$2" ;;
    https://dl.xanmod.org/archive.key) echo xanmod-key > "$2" ;;
    *) exit 1 ;;
esac
MOCK
cat > gpg <<'MOCK'
#!/bin/sh
test "$*" = --dearmor || exit 1
sed 's/^/dearmored /'
MOCK
cat > apt-get <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> apt.calls
if [ -f fail-apt ]; then exit 1; fi
MOCK
cat > reboot <<'MOCK'
#!/bin/sh
touch reboot-called
exit 1
MOCK
cp reboot shutdown
cp reboot systemctl
chmod 0755 ip nft tc sysctl svc flow-probe kernel-uname virt download gpg apt-get reboot shutdown systemctl
touch response diagnostics

passed=0
check() {
    if ! "$@" > check.out 2> check.err; then
        printf '失败 行 %s（%s），%s 通过，1 失败\n' "${BASH_LINENO[0]}" "$1" "$passed" >&2
        cat check.out check.err diagnostics >&2
        exit 1
    fi
    passed=$((passed+1))
}
reject() { if "$@"; then return 1; fi; }
cli() { /bin/bash "$root/den" "$@" > response 2> diagnostics; }
render() {
    mkdir -p "$2" && den_client_render "$1" "$2" "$2/manifest" && den_client_validate "$1" "$2" "$2/manifest"
}

node=$(den_client_build_node main node.example 01234567-89ab-4def-8123-456789abcdef /abc)
den_client_build_state eth0 192.168.1.0/24 223.5.5.5 "$node" > legacy.json
have_git_base=false
if command -v git >/dev/null 2>&1 && git -C "$root" cat-file -e e7bf3c3:lib/client.sh 2>/dev/null; then
    git -C "$root" show e7bf3c3:lib/client.sh > baseline-client.sh
    git -C "$root" show e7bf3c3:lib/state.sh > baseline-state.sh
    have_git_base=true
fi
printf '%042dA=\n' 1 > wg.key
check den_client_wg_enable legacy.json home.example 51820 51821 172.16.66.1/24 1420 wg0 "$tmp/wg.key" \
    "$(printf 'B%041dA=\n' 1)" wg.json
for init in systemd openrc; do
    export DEN_INIT=$init
    for config in legacy v6-on v6-off wg; do
        case $config in
            v6-on) jq '.client.ipv6=true' legacy.json > v6-on.json ;;
            v6-off) jq '.client.ipv6=false' legacy.json > v6-off.json ;;
        esac
        base="$init-$config-head"
        mkdir "$base"
        if [[ $have_git_base == true ]]; then
            (source ./baseline-state.sh; source ./baseline-client.sh; den_client_render "$config.json" "$base" "$base/manifest")
        else
            den_client_render "$config.json" "$base" "$base/manifest"
        fi
        for perf in absent '{}' '{"flowtable":false,"cake":false,"cakeBandwidth":"500mbit"}'; do
            if [[ $perf == absent ]]; then cp "$config.json" inactive.json
            else jq --argjson perf "$perf" '.client.perf=$perf' "$config.json" > inactive.json; fi
            check render inactive.json rendered
            check diff -r "$base" rendered
            check grep -Fxq 'net.core.default_qdisc=fq' rendered/99-den-client.conf
            check reject grep -Eq 'flowtable|qdisc (replace|del)' rendered/nft-tproxy.conf rendered/tproxy-route.sh
            rm -rf rendered
        done
    done
done

for value in '""' '"100mbit"' '"1gbit"' '"8Kbit"' '"5bit"'; do
    jq --argjson value "$value" '.client.perf={flowtable:true,cake:false,cakeBandwidth:$value}' legacy.json > schema.json
    check den_state_validate schema.json
done
for value in 'null' 'false' '[]' '{"flowtable":null}' '{"flowtable":"true"}' '{"cake":1}' '{"cake":null}' \
    '{"cakeBandwidth":null}' '{"cakeBandwidth":100}' '{"cakeBandwidth":"0mbit"}' '{"cakeBandwidth":"100"}' \
    '{"cakeBandwidth":"500mb"}' '{"cakeBandwidth":"100mbit\n"}'; do
    jq --argjson value "$value" '.client.perf=$value' legacy.json > schema.json
    check reject den_state_validate schema.json
done
check reject den_client_perf_flowtable_set legacy.json 1 invalid.json
check reject den_client_perf_cake_set legacy.json true 0mbit invalid.json

mkdir probe-bin
printf '%s\n' '#!/bin/sh' 'test "$1" = -s && echo Linux' > probe-bin/uname
printf '%s\n' '#!/bin/sh' 'test "$*" = sch_cake' > probe-bin/modinfo
chmod 0755 probe-bin/uname probe-bin/modinfo
PATH="$tmp/probe-bin:$PATH" DEN_PERF_FLOWTABLE_PROBE_CMD='' TEST_FLOW_PROBE=1 check den_perf_probe_flowtable
check grep -Fxq '        devices = { "lo" };' flow.probed
PATH="$tmp/probe-bin:$PATH" DEN_PERF_FLOWTABLE_PROBE_CMD='' TEST_FLOW_PROBE=1 check den_perf_probe_flowtable eth0
check grep -Fxq '        devices = { "eth0" };' flow.probed
PATH="$tmp/probe-bin:$PATH" DEN_PERF_CAKE_PROBE_CMD='' check den_perf_probe_cake
PATH="$tmp/probe-bin:$PATH" DEN_PERF_CAKE_PROBE_CMD='' DEN_TC_BIN=$tmp/missing-tc check reject den_perf_probe_cake

for config in legacy v6-on v6-off wg; do
    check den_client_perf_flowtable_set "$config.json" true flow.json
    check render flow.json "flow-$config"
    rules="flow-$config/nft-tproxy.conf"
    check grep -Fq 'flowtable den_ft {' "$rules"
    check grep -Fq 'hook ingress priority filter;' "$rules"
    check grep -Fxq '        devices = { "eth0" };' "$rules"
    check test "$(grep -c 'chain forward {' "$rules")" -eq 1
    case $config in
        v6-on) check grep -Fq 'meta l4proto { tcp, udp } ct state established flow add @den_ft' "$rules" ;;
        *) check grep -Fq 'ip protocol { tcp, udp } ct state established flow add @den_ft' "$rules" ;;
    esac
done
check awk '/chain forward/ {forward=1} /^    }/ {forward=0} forward && /counter reject/ {reject=NR}
    /flow add @den_ft/ {flow=NR} END {exit !(reject && reject<flow)}' flow-v6-off/nft-tproxy.conf
check grep -Fq 'iifname "wg0"' flow-wg/nft-tproxy.conf
check reject grep -Eq 'devices.*wg0' flow-wg/nft-tproxy.conf

check den_client_perf_cake_set legacy.json true cake.json
check render cake.json cake
check grep -Fxq 'net.core.default_qdisc=cake' cake/99-den-client.conf
check grep -Fq 'qdisc replace dev eth0 root cake besteffort nat wash' cake/tproxy-route.sh
DEN_TC_BIN='tc;false' check reject den_client_render cake.json cake cake/manifest
printf '# tampered\n' >> cake/tproxy-route.sh
check reject den_client_validate cake.json cake cake/manifest

for init in systemd openrc; do
    export DEN_INIT=$init DEN_INIT_OVERRIDE=$init
    if [[ $init == systemd ]]; then
        printf 'ID=debian\nVERSION_ID=13\n' > os
        restart='systemctl restart den-tproxy'
    else
        printf 'ID=alpine\nVERSION_ID=3.22\n' > os
        restart='rc-service den-tproxy restart'
    fi
    mkdir -p "$DEN_ETC_DIR"
    cp legacy.json "$DEN_STATE_FILE"
    printf 'fq\n' > qdisc.default
    check cli apply
    check grep -Fxq "$restart" services
    check cli status
    check reject grep -Fq '性能调优:' response
    check cli perf status
    check grep -Fxq '性能调优: flowtable=off, cake=off' response
    cp -R "$DEN_ETC_DIR" before
    cp services before.services
    cp nft.calls before.nft
    DEN_PERF_FLOWTABLE_PROBE_CMD=false check reject cli perf flowtable enable
    check grep -Fq '不支持 nftables flowtable' diagnostics
    DEN_PERF_CAKE_PROBE_CMD=false check reject cli perf cake enable
    check grep -Fq '不支持 CAKE' diagnostics
    check diff -r before "$DEN_ETC_DIR"
    check cmp -s before.services services
    check cmp -s before.nft nft.calls
    check reject cli perf cake enable --bandwidth 0mbit
    check reject cli perf flowtable enable extra
    check cli perf flowtable enable
    check grep -Fq 'flow add @den_ft' nft.loaded
    touch fail-cake
    check reject cli perf cake enable
    check test ! -e qdisc.active
    check grep -Fxq fq qdisc.default
    check grep -Fxq fq qdisc.default-on-delete
    check test ! -e "$DEN_ETC_DIR/.txn"
    check cli perf status
    check grep -Fxq '性能调优: flowtable=on, cake=off' response
    check cli perf cake enable
    check grep -Fxq 'qdisc replace dev eth0 root cake besteffort nat wash' qdisc.active
    check cli perf cake enable --bandwidth 500mbit
    check grep -Fxq 'qdisc replace dev eth0 root cake bandwidth 500mbit besteffort nat wash' qdisc.active
    cp "$DEN_STATE_FILE" before.json
    touch fail-cake
    check reject cli perf cake enable --bandwidth 1gbit
    check cmp -s "$DEN_STATE_FILE" before.json
    check grep -Fxq 'qdisc replace dev eth0 root cake bandwidth 500mbit besteffort nat wash' qdisc.active
    check grep -Fxq cake qdisc.default
    check cli status
    check grep -Fxq '性能调优: flowtable=on, cake=on (500mbit)' response
    DEN_PERF_CAKE_PROBE_CMD=false check cli perf cake disable
    check grep -Fxq 'qdisc del dev eth0 root' tc.calls
    check test ! -e qdisc.active
    check grep -Fxq fq qdisc.default
    check jq -e '.client.perf.cakeBandwidth=="500mbit"' "$DEN_STATE_FILE"
    check cli perf cake enable
    check grep -Fxq 'qdisc replace dev eth0 root cake bandwidth 500mbit besteffort nat wash' qdisc.active
    check cli perf cake disable
    DEN_PERF_FLOWTABLE_PROBE_CMD=false check cli perf flowtable disable
    check reject grep -Fq 'den_ft' nft.loaded
    check cli status
    check grep -Fxq '性能调优: flowtable=off, cake=off' response
    rm -rf before
done

den_relay_build_state auto > "$DEN_STATE_FILE"
check reject cli perf status
check reject cli perf flowtable disable
check reject cli kernel install zabbly --yes
check grep -Fq '仅支持 Debian' diagnostics
printf 'ID=debian\nVERSION_ID=13\n' > os
check cli kernel status
for line in '系统: debian 13' '架构: amd64' '当前内核: 6.12.0-test' '虚拟化/容器: kvm' \
    'default_qdisc: fq' 'tcp_congestion_control: bbr' 'Zabbly 源: 无' 'XanMod 源: 无'; do
    check grep -Fxq "$line" response
done
for virt_type in lxc docker podman container; do
    TEST_CONTAINER=$virt_type check reject cli kernel install zabbly --yes
    check grep -Fq '容器环境禁止' diagnostics
done
check reject cli kernel install zabbly
check grep -Fq '需要 --yes' diagnostics
DEN_EUID_OVERRIDE=1000 check reject cli kernel install zabbly --yes
check grep -Fq '需要 root 权限' diagnostics
DEN_ARCH_OVERRIDE=arm64 check reject cli kernel install xanmod --yes
check grep -Fq 'XanMod 仅支持 amd64' diagnostics
check reject cli kernel install xanmod --variant x64v5 --yes
check reject cli kernel install xanmod --variant x64v2 --variant x64v3 --yes
check reject cli kernel install xanmod --yes --yes
check reject cli kernel install zabbly --variant x64v2 --yes
check reject cli kernel install zabbly --yes extra
check reject cli kernel status --yes
check test ! -e apt.calls
check test ! -e downloads

for arch in amd64 arm64; do
    : > apt.calls
    DEN_ARCH_OVERRIDE=$arch check cli kernel install zabbly --yes
    check grep -Fq '手动重启后运行 uname -r' response
    check grep -Fxq zabbly-key "$DEN_APT_KEYRING_DIR/zabbly.asc"
    cat > expected.sources <<EOF
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/kernel/stable
Suites: trixie
Components: main
Architectures: $arch
Signed-By: $DEN_APT_KEYRING_DIR/zabbly.asc
EOF
    source_file=$DEN_APT_SOURCES_DIR/zabbly-kernel-stable.sources
    check cmp -s expected.sources "$source_file"
    check test "$(_den_file_mode "$source_file")" = 644
    check test "$(_den_file_mode "$DEN_APT_KEYRING_DIR/zabbly.asc")" = 644
    printf 'update\ninstall -y linux-zabbly\n' > expected.apt
    check cmp -s expected.apt apt.calls
done
printf 'ID=debian\nVERSION_ID=12\nVERSION_CODENAME="bookworm"\n' > os
: > apt.calls
check cli kernel install xanmod --variant x64v2 --yes
check grep -Fxq 'dearmored xanmod-key' "$DEN_APT_KEYRING_DIR/xanmod-archive-keyring.gpg"
check grep -Fxq "deb [signed-by=$DEN_APT_KEYRING_DIR/xanmod-archive-keyring.gpg] https://deb.xanmod.org releases main" \
    "$DEN_APT_SOURCES_DIR/xanmod-release.list"
check test "$(_den_file_mode "$DEN_APT_SOURCES_DIR/xanmod-release.list")" = 644
check test "$(_den_file_mode "$DEN_APT_KEYRING_DIR/xanmod-archive-keyring.gpg")" = 644
printf 'update\ninstall -y linux-xanmod-x64v2\n' > expected.apt
check cmp -s expected.apt apt.calls
check cli kernel install xanmod --yes
check grep -Fxq 'install -y linux-xanmod-x64v3' apt.calls
check cli kernel install zabbly --yes
check grep -Fxq 'Suites: bookworm' "$DEN_APT_SOURCES_DIR/zabbly-kernel-stable.sources"
check cli kernel status
check grep -Fxq 'Zabbly 源: 有' response
check grep -Fxq 'XanMod 源: 有' response
check test ! -e reboot-called
check grep -Fxq 'https://pkgs.zabbly.com/key.asc' downloads
check grep -Fxq 'https://dl.xanmod.org/archive.key' downloads
: > apt.calls
touch fail-apt
check reject cli kernel install zabbly --yes
check test "$(cat apt.calls)" = update
check test ! -e reboot-called
printf 'P3-4: %s 通过，0 失败\n' "$passed"
