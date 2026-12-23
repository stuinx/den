#!/usr/bin/env bash

DEN_XRAY_VERSION="v26.11.9"
DEN_MOSDNS_VERSION="v5.3.4"
DEN_ACME_VERSION="3.1.8"

den_sha256_file() {
    local sum
    if command -v sha256sum >/dev/null; then
        sum=$(sha256sum < "$1") || return 1
    else
        sum=$(shasum -a 256 < "$1") || return 1
    fi
    printf '%s\n' "${sum%% *}" | tr A-F a-f
}

den_verify_sha256() {
    local actual
    if [[ "$2" =~ ^[0-9A-Fa-f]{64}$ ]] &&
        actual=$(den_sha256_file "$1") &&
        [[ "$actual" == "$(printf %s "$2" | tr A-F a-f)" ]]; then
        return 0
    fi
    den_log_error 'SHA256 无效或不匹配'
    return 1
}

den_parse_sha256sum_file() {
    awk -v name="${2:-}" '
        { sub(/\r$/, "") }
        NF {
            if (++count != 1 || NF > 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/) exit 1
            if (NF == 2 && name != "" && $2 != name) exit 1
            hash = tolower($1)
        }
        END { if (count != 1 || !length(hash)) exit 1; print hash }
    ' "$1" || { den_log_error '校验文件格式或文件名错误'; return 1; }
}

den_asset_spec() {
    local version file repo hash url
    case "$1:${2:-}" in
        xray:amd64|xray:arm64)
            version=$DEN_XRAY_VERSION
            repo=XTLS/Xray-core
            if [[ "$2" == amd64 ]]; then
                file=Xray-linux-64.zip
                hash=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
            else
                file=Xray-linux-arm64-v8a.zip
                hash=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
            fi ;;
        mosdns:amd64|mosdns:arm64)
            version=$DEN_MOSDNS_VERSION
            repo=IrineSistiana/mosdns
            file="mosdns-linux-$2.zip"
            if [[ "$2" == amd64 ]]; then
                hash=3abcc73080789eb1ccca78dab5049b85ac1e9b8f865ab60158a527b77cd72e85
            else
                hash=82d80a1a21606fca0bc6b65ac6f90d30cff6bb4a19a6ab6a246cf247dbb78bc0
            fi ;;
        acme:|acme:amd64|acme:arm64)
            version=$DEN_ACME_VERSION
            file="acme.sh-$version.tar.gz"
            url="https://github.com/acmesh-official/acme.sh/archive/refs/tags/$version.tar.gz"
            hash=${DEN_ACME_SHA256:-}
            if [[ -z "$hash" && -n "${DEN_OFFLINE_DIR:-}" && -f "$DEN_OFFLINE_DIR/$file.sha256" ]]; then
                hash=$(den_parse_sha256sum_file "$DEN_OFFLINE_DIR/$file.sha256" "$file") || return 1
            fi
            [[ "$hash" =~ ^[0-9A-Fa-f]{64}$ ]] || {
                den_log_error "请提供有效的 DEN_ACME_SHA256 或离线 $file.sha256"; return 1
            } ;;
        *) den_log_error '不支持的组件或架构'; return 1 ;;
    esac
    printf '%s|%s|%s|%s\n' "$version" "$file" "${url:-https://github.com/$repo/releases/download/$version/$file}" "$hash"
}

den_fetch_url() {
    if [[ -n "${DEN_DOWNLOAD_CMD:-}" ]]; then
        "$DEN_DOWNLOAD_CMD" "$1" "$2" && return 0
    else
        curl -fsSL --retry 2 --connect-timeout 15 --max-time "${DEN_FETCH_TIMEOUT:-180}" -o "$2" "$1" && return 0
    fi
    rm -f "$2"
    return 1
}

_den_fetch_source() (
    local url="$1" name="$2" dest="$3" mirror
    if [[ -n "${DEN_OFFLINE_DIR:-}" && -e "$DEN_OFFLINE_DIR/$name" ]]; then
        cp "$DEN_OFFLINE_DIR/$name" "$dest"
        return $?
    fi
    den_fetch_url "$url" "$dest" && return 0
    local IFS=$' \t\n'
    set -f
    for mirror in ${DEN_MIRRORS:-}; do
        den_fetch_url "${mirror%/}/$url" "$dest" && return 0
    done
    den_log_error "下载失败 $name"
    return 1
)

den_fetch_asset() (
    local stage
    umask 077
    stage=$(mktemp -d "${TMPDIR:-/tmp}/den.asset.XXXXXXXX") || return 1
    trap 'rm -rf "$stage"' EXIT
    _den_fetch_source "$1" "$2" "$stage/pkg" &&
        den_verify_sha256 "$stage/pkg" "$3" &&
        den_atomic_write_file "$4" "$stage/pkg" 0600
)

den_install_binary_asset() (
    local component="$1" spec version file url hash stage
    [[ "$component" == xray || "$component" == mosdns ]] || {
        den_log_error '仅支持安装 xray 或 mosdns'; return 1
    }
    command -v unzip >/dev/null || { den_log_error '需要 unzip'; return 1; }
    spec=$(den_asset_spec "$component" "$2") || return 1
    IFS='|' read -r version file url hash <<< "$spec" || return 1
    umask 077
    stage=$(mktemp -d "${TMPDIR:-/tmp}/den.bin.XXXXXXXX") || return 1
    trap 'rm -rf "$stage"' EXIT
    den_fetch_asset "$url" "$file" "$hash" "$stage/pkg.zip" &&
        unzip -p "$stage/pkg.zip" "$component" > "$stage/bin" &&
        [[ -s "$stage/bin" ]] &&
        den_atomic_write_file "${3:-${DEN_BIN_DIR:-/usr/local/bin}/$component}" "$stage/bin" 0755
)

_den_validate_rule_text() {
    LC_ALL=C awk -v kind="$2" '
        tolower($0) ~ /<(html|!doctype)/ { exit 1 }
        { sub(/\r$/, "") }
        kind == "domain" && /^(full:|domain:)?[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*$/ { ok=1 }
        kind == "ip" && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ {
            split($0, a, /[.\/]/)
            if (a[1]+0 <= 255 && a[2]+0 <= 255 && a[3]+0 <= 255 && a[4]+0 <= 255 && a[5]+0 <= 32) ok=1
        }
        END { if (!ok) exit 1 }
    ' "$1" || { den_log_error "规则文本无效 ${1##*/}"; return 1; }
}

den_update_rules() (
    local dir="${1:-${DEN_RULES_DIR:-$DEN_ETC_DIR/rules}}"
    local base="${DEN_RULES_BASE_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download}"
    local cn="${DEN_GEOIP_TEXT_URL:-https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt}"
    local adblock_url="${DEN_ADBLOCK_TEXT_URL:-https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt}"
    local stage name url hash site ip direct text now backup restore adblock=''
    local files=(geosite.dat geoip.dat direct-list.txt cn.txt)
    umask 077
    mkdir -p "$dir" || return 1
    stage=$(mktemp -d "$dir/.rules.XXXXXXXX") || return 1
    trap 'rm -rf "$stage"' EXIT
    for name in geosite.dat geosite.dat.sha256sum geoip.dat geoip.dat.sha256sum direct-list.txt cn.txt; do
        url="${base%/}/$name"
        if [[ "$name" == cn.txt ]]; then url=$cn; fi
        _den_fetch_source "$url" "$name" "$stage/$name" || return 1
    done
    for name in geosite.dat geoip.dat; do
        hash=$(den_parse_sha256sum_file "$stage/$name.sha256sum" "$name") || return 1
        [[ -s "$stage/$name" ]] && den_verify_sha256 "$stage/$name" "$hash" || return 1
        if [[ "$name" == geosite.dat ]]; then site=$hash; else ip=$hash; fi
    done
    _den_validate_rule_text "$stage/direct-list.txt" domain || return 1
    _den_validate_rule_text "$stage/cn.txt" ip || return 1
    direct=$(den_sha256_file "$stage/direct-list.txt") || return 1
    text=$(den_sha256_file "$stage/cn.txt") || return 1
    now=$(date -u '+%Y-%m-%dT%H:%M:%SZ') || return 1
    if [[ ( -z ${DEN_OFFLINE_DIR:-} || -e $DEN_OFFLINE_DIR/adblock-list.txt || -n ${DEN_DOWNLOAD_CMD:-} ) ]] &&
        _den_fetch_source "$adblock_url" adblock-list.txt "$stage/reject-list.txt" 2>/dev/null; then
        LC_ALL=C awk '
            { sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
            /</ { exit 1 }
            /^($|#)/ { next }
            !/^(full:|domain:)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/ { exit 1 }
            { print tolower($0) }
        ' "$stage/reject-list.txt" > "$stage/adblock-list.txt" ||
            { den_log_error '广告规则包含无效条目'; return 1; }
        _den_validate_rule_text "$stage/adblock-list.txt" domain || return 1
        adblock=$(den_sha256_file "$stage/adblock-list.txt") || return 1
        files+=('adblock-list.txt')
    else
        den_log_info '广告规则源不可用，跳过本次广告规则更新'
    fi
    files+=('rules-manifest.json')

    backup="$stage/old"
    mkdir "$backup" || return 1
    mkdir "$dir/.update.lock" || { den_log_error '无法获取规则更新锁'; return 1; }
    trap 'rmdir "$dir/.update.lock"; rm -rf "$stage"' EXIT
    if [[ -z $adblock && -s $dir/adblock-list.txt ]]; then
        [[ ! -L $dir/adblock-list.txt ]] || return 1
        adblock=$(den_sha256_file "$dir/adblock-list.txt") || return 1
    fi
    jq -n --arg geositeSha256 "$site" --arg geoipSha256 "$ip" --arg directListSha256 "$direct" \
        --arg cnTxtSha256 "$text" --arg updatedAt "$now" --arg adblockListSha256 "$adblock" \
        '$ARGS.named | if .adblockListSha256 == "" then del(.adblockListSha256) else . end' \
        > "$stage/rules-manifest.json" || return 1
    for name in "${files[@]}"; do
        [[ ! -L "$dir/$name" ]] || return 1
        if [[ -e "$dir/$name" ]]; then
            [[ -f "$dir/$name" ]] && cp -p "$dir/$name" "$backup/$name" || return 1
        fi
    done
    for name in "${files[@]}"; do
        if ! den_atomic_write_file "$dir/$name" "$stage/$name" 0644; then
            for restore in "${files[@]}"; do
                if [[ -f "$backup/$restore" ]]; then
                    mv -f "$backup/$restore" "$dir/$restore"
                else
                    rm -f "$dir/$restore"
                fi || {
                    trap 'rmdir "$dir/.update.lock"' EXIT
                    den_log_error "恢复失败，保留备份 $backup"
                }
            done
            return 1
        fi
    done
)
