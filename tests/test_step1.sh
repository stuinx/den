#!/usr/bin/env bash
set -euo pipefail

root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d "$root/tests/.step1.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
export TMPDIR="$tmp"
unset DEN_VERSION DEN_FORCE_INTERACTIVE
source "$root/lib/common.sh"
source "$root/lib/service.sh"
cli="$root/den"
export DEN_OS_RELEASE_FILE="$tmp/os-release" DEN_ARCH_OVERRIDE=amd64 DEN_INIT_OVERRIDE=systemd
passed=0
failed=0

check() {
    local status="$1" match="$2" rc=0
    shift 2
    ( "$@" ) >out 2>err || rc="$?"
    if [[ "$rc" == "$status" ]] && { grep -Fq -- "$match" out || grep -Fq -- "$match" err; }; then
        passed=$((passed + 1))
    else
        printf '失败：%s，预期状态 %s，实际 %s，预期包含 %s\n' "$1" "$status" "$rc" "$match" >&2
        failed=$((failed + 1))
    fi
}

release() {
    printf 'ID="%s"\nVERSION_ID="%s"\n' "$1" "$2" >os-release
}

for os in debian alpine; do
    if [[ "$os" == debian ]]; then
        version=13 pkg=apt DEN_INIT_OVERRIDE=systemd
    else
        version=3.22 pkg=apk DEN_INIT_OVERRIDE=openrc
    fi
    release "$os" "$version"
    for arch in amd64 arm64; do
        case "$os:$arch" in
            debian:amd64) DEN_ARCH_OVERRIDE=x86_64 ;;
            debian:arm64) DEN_ARCH_OVERRIDE=aarch64 ;;
            *) DEN_ARCH_OVERRIDE="$arch" ;;
        esac
        printf '%s\n' "DEN_OS=$os" "DEN_OS_VERSION=$version" "DEN_ARCH=$arch" \
            "DEN_INIT=$DEN_INIT_OVERRIDE" "DEN_PKG_MGR=$pkg" >expected
        check 0 "DEN_OS=$os" "$cli" platform
        diff -u expected out
    done
done

DEN_INIT_OVERRIDE=systemd
release debian 12
check 1 '不支持的系统' "$cli" platform
check 1 '不支持的系统' "$cli" install --role server
! grep -q '分派成功' err || exit 1
release ubuntu 24.04
check 1 '不支持的系统' "$cli" platform
DEN_INIT_OVERRIDE=openrc
release alpine 2.7
check 1 '不支持的系统' "$cli" platform
DEN_OS_RELEASE_FILE="$tmp/missing" check 1 os-release "$cli" platform
release debian 13.1
check 1 '不匹配' "$cli" platform
DEN_INIT_OVERRIDE=systemd
check 0 DEN_OS_VERSION=13 "$cli" platform
printf '%s\n' "ID='debian'" 'VERSION_CODENAME=trixie' 'OTHER=$(touch executed)' >os-release
check 0 DEN_OS_VERSION=13 "$cli" platform
[[ ! -e executed ]]
DEN_ARCH_OVERRIDE=armv7l check 1 '架构' "$cli" platform
DEN_INIT_OVERRIDE=other check 1 'init' "$cli" platform
(
    unset DEN_INIT_OVERRIDE
    export DEN_SYSTEMD_DIR="$tmp/systemd" DEN_OPENRC_DIR="$tmp/openrc"
    source "$root/lib/platform.sh"
    systemctl() { return 1; }
    rc-service() { return 1; }
    rc-update() { return 1; }
    DEN_OS=debian
    if den_detect_init 2>err; then exit 1; fi
    grep -q '未检测到' err
    mkdir systemd
    den_detect_init
    [[ "$DEN_INIT" == systemd ]]
    DEN_SYSTEMD_DIR="$tmp/missing"
    mkdir openrc
    DEN_OS=alpine
    den_detect_init
    [[ "$DEN_INIT" == openrc ]]
)
passed=$((passed + 3))

for flag in help -h --help; do check 0 '用法' "$cli" "$flag"; done
for flag in version -v --version; do check 0 'den 0.1.0-dev' "$cli" "$flag"; done
for role in server client; do
    check 2 "$role 需要" "$cli" install --role "$role"
    check 2 "$role 需要" "$cli" install "--role=$role"
done
export DEN_FORCE_INTERACTIVE=1
printf '1\n' >input
check 2 'server 需要 --endpoint' "$cli" install <input
grep -q '1) server' err && grep -q '2) client' err || exit 1
printf '2\n' >input
check 2 'client 需要 --lan-iface' "$cli" install <input
printf '3\n' >input
check 2 '非法角色' "$cli" install <input
unset DEN_FORCE_INTERACTIVE
check 2 --role "$cli" install </dev/null
check 2 '非法角色' "$cli" install --role invalid
check 2 '非法角色' "$cli" install --role=
check 2 '用法' "$cli" unknown
check 2 '用法' "$cli" platform extra
check 2 '用法' "$cli" install --role server extra

record() { printf '<%s>' "$@"; }
DEN_SVC_RUNNER=record
for DEN_INIT in systemd openrc; do
    for action in enable disable start stop restart reload is_active daemon_reload; do
        case "$DEN_INIT:$action" in
            systemd:is_active) expected='<systemctl><is-active><--quiet><demo>' ;;
            systemd:daemon_reload) expected='<systemctl><daemon-reload>' ;;
            systemd:*) expected="<systemctl><$action><demo>" ;;
            openrc:enable) expected='<rc-update><add><demo><default>' ;;
            openrc:disable) expected='<rc-update><del><demo><default>' ;;
            openrc:is_active) expected='<rc-service><demo><status>' ;;
            openrc:daemon_reload) expected='' ;;
            openrc:*) expected="<rc-service><demo><$action>" ;;
        esac
        if [[ "$action" == daemon_reload ]]; then
            actual="$(den_svc_daemon_reload)"
        else
            actual="$("den_svc_$action" demo)"
        fi
        if [[ "$actual" != "$expected" ]]; then
            printf '失败：%s %s\n' "$DEN_INIT" "$action" >&2
            failed=$((failed + 1))
        else
            passed=$((passed + 1))
        fi
    done
done
for name in '' 'bad name' '../bad' '--help' 'bad;name'; do
    check 2 '服务名' den_svc_start "$name"
done
DEN_INIT=unknown check 1 DEN_INIT den_svc_start demo
DEN_INIT='' check 1 DEN_INIT den_svc_daemon_reload

uuid='01234567-89ab-cdef-0123-456789abcdef'
message="提示 hello $uuid vless://$uuid@host:443/path
CF_Token=testA CF_Key=testB CLOUDFLARE_API_TOKEN=testC
Authorization: Bearer testD
-----BEGIN RSA PRIVATE KEY-----
testE
-----END RSA PRIVATE KEY-----
结束"
expected='提示 hello [REDACTED_UUID] vless://[REDACTED]@host:443/path
CF_Token=[REDACTED] CF_Key=[REDACTED] CLOUDFLARE_API_TOKEN=[REDACTED]
Authorization: Bearer [REDACTED]
[REDACTED_PRIVATE_KEY]
结束'
[[ "$(printf '%s\n' "$message" | den_redact)" == "$expected" ]]
for level in INFO WARN ERROR; do
    case "$level" in
        INFO) logger=den_log_info ;;
        WARN) logger=den_log_warn ;;
        ERROR) logger=den_log_error ;;
    esac
    "$logger" "$message" >out 2>err
    [[ ! -s out && "$(cat err)" == "[$level] $expected" ]]
    passed=$((passed + 1))
done
DEN_EUID_OVERRIDE=0 den_require_root
passed=$((passed + 1))
DEN_EUID_OVERRIDE=1000 check 1 root den_require_root
check 7 '[REDACTED_UUID]' den_die 7 "$uuid"
printf '通过 %d，失败 %d\n' "$passed" "$failed"
[[ "$failed" -eq 0 ]]
