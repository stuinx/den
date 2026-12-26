#!/bin/sh
set -eu

fail() {
    printf '%s\n' "den v2: $1" >&2
    exit 1
}

[ -r /etc/os-release ] || fail "Debian or Alpine is required"
# shellcheck disable=SC1091
. /etc/os-release
case ${ID:-} in
    debian|alpine) ;;
    *) fail "Debian or Alpine is required" ;;
esac

case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail "supported architectures are amd64 and arm64" ;;
esac

dest=${DEN_INSTALL_DIR:-/usr/local/bin}
name=den-linux-$arch
offline=${DEN_OFFLINE_DIR:-}
base=${DEN_RELEASE_BASE_URL:-https://github.com/stuinx/den/releases/latest/download}
mirror=${DEN_MIRROR_PREFIX:-}
deps=
command -v nft >/dev/null 2>&1 || deps="$deps nftables"
if [ -z "$offline" ]; then
    command -v curl >/dev/null 2>&1 || deps="$deps curl"
fi
[ -s /etc/ssl/certs/ca-certificates.crt ] || deps="$deps ca-certificates"
if [ -n "$deps" ] && [ -n "$offline" ]; then
    printf '%s\n' "den v2: install missing runtime packages from local media:$deps" >&2
elif [ -n "$deps" ]; then
    [ "$(id -u)" -eq 0 ] || fail "run as root to install the required runtime packages"
    case $ID in
        debian) apt-get update && apt-get install -y --no-install-recommends $deps ;;
        alpine) apk add --no-cache $deps ;;
    esac || fail "runtime package installation failed"
fi

umask 077
mkdir -p "$dest" || fail "cannot create installation directory"
stage=$(mktemp -d "$dest/.den-install.XXXXXXXX") || fail "cannot create installation staging directory"
trap 'rm -rf "$stage"' EXIT
trap 'exit 130' INT TERM HUP

fetch() {
    url=${base%/}/$1
    if [ -n "$mirror" ]; then
        curl --fail --silent --show-error --location --connect-timeout 15 --max-time 120 \
            --proto '=https' --proto-redir '=https' --output "$2" "${mirror%/}/$url" && return
    fi
    curl --fail --silent --show-error --location --connect-timeout 15 --max-time 120 \
        --proto '=https' --proto-redir '=https' --output "$2" "$url"
}

if [ -n "$offline" ]; then
    cp "$offline/$name" "$stage/den" && cp "$offline/$name.sha256" "$stage/checksum" ||
        fail "offline executable and its .sha256 file are required"
else
    fetch "$name" "$stage/den" && fetch "$name.sha256" "$stage/checksum" ||
        fail "release download failed"
fi

[ -s "$stage/den" ] || fail "empty executable"
expected=$(awk -v name="$name" '
    NF {
        sub(/\r$/, "")
        if (++lines != 1 || NF > 2 || length($1) != 64 || $1 ~ /[^0-9A-Fa-f]/) exit 1
        if (NF == 2 && $2 != name && $2 != "*" name) exit 1
        digest = tolower($1)
    }
    END { if (lines != 1 || !digest) exit 1; print digest }
' "$stage/checksum") || fail "malformed release checksum"
actual=$(sha256sum < "$stage/den") || fail "cannot verify executable SHA256"
[ "${actual%% *}" = "$expected" ] || fail "executable SHA256 does not match"
magic=$(od -An -tx1 -N4 "$stage/den" | tr -d ' \n')
[ "$magic" = 7f454c46 ] || fail "release is not a Linux ELF executable"
[ ! -d "$dest/den" ] || fail "installation target is a directory"
chmod 0755 "$stage/den" && mv -f "$stage/den" "$dest/den" || fail "cannot replace den"
printf '%s\n' "Installed den at $dest/den"
