#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "$root/tests/.step3.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp" DEN_ETC_DIR="$tmp/etc" DEN_BIN_DIR="$tmp/bin"
export DEN_OFFLINE_DIR="$tmp/offline" DEN_DOWNLOAD_CMD=mock_download
unset DEN_MIRRORS DEN_ACME_SHA256 DEN_RULES_DIR DEN_RULES_BASE_URL DEN_GEOIP_TEXT_URL
source "$root/lib/common.sh"
source "$root/lib/txn.sh"
source "$root/lib/assets.sh"
cd "$tmp"
mkdir offline
passed=0
check() {
    if "$@"; then
        passed=$((passed+1))
    else
        printf 'FAIL %s (after %s checks)\n' "$1" "$passed" >&2
        exit 1
    fi
}
reject() { ! "$@" 2>/dev/null; }
spec_matches() {
    [[ "$(den_asset_spec "$1" "$2")" == "$3|$4|https://github.com/$5/releases/download/$3/$4|$6" ]]
}
check spec_matches xray amd64 v26.11.9 Xray-linux-64.zip XTLS/Xray-core b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
check spec_matches xray arm64 v26.11.9 Xray-linux-arm64-v8a.zip XTLS/Xray-core 64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
check spec_matches mosdns amd64 v5.3.4 mosdns-linux-amd64.zip IrineSistiana/mosdns 3abcc73080789eb1ccca78dab5049b85ac1e9b8f865ab60158a527b77cd72e85
check spec_matches mosdns arm64 v5.3.4 mosdns-linux-arm64.zip IrineSistiana/mosdns 82d80a1a21606fca0bc6b65ac6f90d30cff6bb4a19a6ab6a246cf247dbb78bc0
check reject den_asset_spec unknown amd64
check reject den_asset_spec xray i386
check reject den_asset_spec acme
printf abc > sample
sha=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
upper=$(printf %s "$sha" | tr a-f A-F)
check test "$(den_sha256_file sample)" = "$sha"
check den_verify_sha256 sample "$upper"
check reject den_verify_sha256 sample "${sha%?}"
check reject den_verify_sha256 sample "${sha%?}0"
printf '%s  sample\n' "$upper" > sum
check test "$(den_parse_sha256sum_file sum sample)" = "$sha"
check reject den_parse_sha256sum_file sum other
printf '%s\n' "$sha" > offline/acme.sh-3.1.8.tar.gz.sha256
check test "$(den_asset_spec acme)" = "3.1.8|acme.sh-3.1.8.tar.gz|https://github.com/acmesh-official/acme.sh/archive/refs/tags/3.1.8.tar.gz|$sha"
printf 'xyz\n' > sum
check reject den_parse_sha256sum_file sum

mock_download() {
    printf '%s\n' "$1" >> "$tmp/calls"
    printf partial > "$2"
    [[ "$1" == https://two/https://origin/pkg ]] || return 1
    cp "$tmp/sample" "$2"
}
DEN_MIRRORS=$'https://one/\nhttps://two'
check den_fetch_asset https://origin/pkg pkg "$sha" result
check cmp sample result
check test "$(_den_file_mode result)" = 600
check test "$(cat calls)" = $'https://origin/pkg\nhttps://one/https://origin/pkg\nhttps://two/https://origin/pkg'
: > calls
printf bad > offline/pkg
check reject den_fetch_asset https://origin/pkg pkg "$sha" result
check test ! -s calls
check cmp sample result
check reject den_fetch_asset https://two/https://origin/pkg other "${sha%?}0" result
check test "$(cat calls)" = https://two/https://origin/pkg
unset DEN_MIRRORS
: > calls
printf 'fixture binary' > xray
zip -q offline/fixture.zip xray
fixture_hash=$(den_sha256_file offline/fixture.zip)
(
    den_asset_spec() { printf 'test|fixture.zip|https://origin/pkg|%s\n' "$fixture_hash"; }
    den_install_binary_asset xray amd64
    cmp xray bin/xray
    [[ "$(_den_file_mode bin/xray)" == 755 ]]
    printf broken > offline/fixture.zip
    reject den_install_binary_asset xray amd64
    cmp xray bin/xray
    fixture_hash=$(den_sha256_file offline/fixture.zip)
    reject den_install_binary_asset xray amd64
    cmp xray bin/xray
    [[ ! -s calls ]]
)
passed=$((passed+1))

rules="$DEN_ETC_DIR/rules"
batch() {
    local name
    for name in geosite.dat geoip.dat; do
        printf '%s-%s' "$name" "$1" > "offline/$name"
        printf '%s  %s\n' "$(den_sha256_file "offline/$name")" "$name" > "offline/$name.sha256sum"
    done
    printf 'example%s.cn\n' "$1" > offline/direct-list.txt
    printf '1.0.%s.0/24\n' "$1" > offline/cn.txt
}
batch 1
check den_update_rules
for name in geosite.dat geoip.dat direct-list.txt cn.txt; do
    check cmp "offline/$name" "$rules/$name"
    check test "$(_den_file_mode "$rules/$name")" = 644
done
check test "$(_den_file_mode "$rules/rules-manifest.json")" = 644
check jq -e --arg site "$(den_sha256_file offline/geosite.dat)" --arg ip "$(den_sha256_file offline/geoip.dat)" \
    --arg direct "$(den_sha256_file offline/direct-list.txt)" --arg cn "$(den_sha256_file offline/cn.txt)" \
    '.geositeSha256==$site and .geoipSha256==$ip and .directListSha256==$direct and .cnTxtSha256==$cn and (.updatedAt|length>0)' "$rules/rules-manifest.json"
cp -R "$rules" old
batch 2
printf corrupt >> offline/geoip.dat
check reject den_update_rules
check diff -r old "$rules"
batch 2
rm offline/direct-list.txt
check reject den_update_rules
check diff -r old "$rules"
printf 'example.cn\n<!DOCTYPE html>\n' > offline/direct-list.txt
check reject den_update_rules
check diff -r old "$rules"
batch 2
printf '999.0.0.1/88\n' > offline/cn.txt
check reject den_update_rules
check diff -r old "$rules"
batch 2
fail_swap() (
    den_atomic_write_file() {
        [[ "$1" != */direct-list.txt ]] && cp "$2" "$1"
    }
    den_update_rules
)
check reject fail_swap
check diff -r old "$rules"
check den_update_rules
check cmp offline/geoip.dat "$rules/geoip.dat"
check test -z "$(find "$tmp" -name 'den.asset.*' -o -name 'den.bin.*' -o -name '.rules.*')"
printf 'step3: %s passed, 0 failed\n' "$passed"
