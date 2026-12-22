#!/usr/bin/env bash
set -euo pipefail

DEN_VERSION="${DEN_VERSION:-0.1.0-dev}"
DEN_ETC_DIR="${DEN_ETC_DIR:-/etc/den}"
DEN_RUN_DIR="${DEN_RUN_DIR:-/run/den}"
DEN_LIB_DIR="${DEN_LIB_DIR:-/usr/local/lib/den}"

den_redact() {
    if [[ "$#" -gt 0 ]]; then
        printf '%s\n' "$*"
    else
        cat
    fi | awk '
        /BEGIN .*PRIVATE KEY/ { hidden=1; print "[REDACTED_PRIVATE_KEY]" }
        hidden { if (/END .*PRIVATE KEY/) hidden=0; next }
        { print }
    ' | sed -E '
        s#vless://[^@[:space:]]+@#vless://[REDACTED]@#g
        s/[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}/[REDACTED_UUID]/g
        s/((CF_Token|CF_Key|CLOUDFLARE_API_TOKEN)=)("[^"]*"|'"'"'[^'"'"']*'"'"'|[^[:space:],;]+)/\1[REDACTED]/g
        s/(Authorization:[[:blank:]]*Bearer[[:blank:]]+)[^[:space:],;]+/\1[REDACTED]/g
    '
}

den_log_info()  { den_redact "[INFO] $*" >&2; }
den_log_warn()  { den_redact "[WARN] $*" >&2; }
den_log_error() { den_redact "[ERROR] $*" >&2; }

den_die() {
    local code=1
    if [[ "${1:-}" =~ ^[0-9]+$ ]]; then
        code="$1"
        shift
    fi
    den_log_error "$*"
    exit "$code"
}

den_require_root() {
    [[ "${DEN_EUID_OVERRIDE:-$EUID}" == 0 ]] || den_die '需要 root 权限'
}
