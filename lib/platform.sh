#!/usr/bin/env bash
set -euo pipefail

den_detect_os() {
    local file="${DEN_OS_RELEASE_FILE:-/etc/os-release}" id='' version='' codename='' line value
    if [[ ! -f "$file" || ! -r "$file" ]]; then
        den_log_error 'os-release 不存在或不可读'
        return 1
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
        value="${line#*=}"
        case "$value" in
            \"*\"|\'*\') value="${value:1:${#value}-2}" ;;
        esac
        case "$line" in
            ID=*) id="$value" ;;
            VERSION_ID=*) version="$value" ;;
            VERSION_CODENAME=*) codename="$value" ;;
        esac
    done < "$file"
    if [[ "$id" == debian && ( "$version" == 13 || "$version" == 13.* || "$codename" == trixie ) ]]; then
        DEN_OS_VERSION=13
        DEN_PKG_MGR=apt
    elif [[ ${1:-} == kernel && $id == debian ]]; then
        DEN_OS_VERSION=${version%%.*}
        DEN_PKG_MGR=apt
    elif [[ "$id" == alpine && "$version" == 3.* ]]; then
        DEN_OS_VERSION="$version"
        DEN_PKG_MGR=apk
    else
        den_log_error '不支持的系统或版本，仅支持 Debian 13 或 Alpine 3.x'
        return 1
    fi
    DEN_OS="$id"
}

den_detect_arch() {
    local arch="${DEN_ARCH_OVERRIDE:-$(uname -m)}"
    case "$arch" in
        x86_64|amd64) DEN_ARCH=amd64 ;;
        aarch64|arm64) DEN_ARCH=arm64 ;;
        *) den_log_error '不支持的架构，仅支持 amd64 或 arm64'; return 1 ;;
    esac
}

den_detect_init() {
    local init
    if [[ -n "${DEN_INIT_OVERRIDE+x}" ]]; then
        init="$DEN_INIT_OVERRIDE"
    elif [[ -d "${DEN_SYSTEMD_DIR:-/run/systemd/system}" ]] && command -v systemctl >/dev/null; then
        init=systemd
    elif [[ -d "${DEN_OPENRC_DIR:-/run/openrc}" ]] && command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
        init=openrc
    else
        den_log_error '未检测到 systemd 或 OpenRC'
        return 1
    fi
    case "${DEN_OS:-}:$init" in
        debian:systemd|alpine:openrc) DEN_INIT="$init" ;;
        *) den_log_error 'init 无效或与系统不匹配'; return 1 ;;
    esac
}

den_check_platform() {
    den_detect_os || return 1
    den_detect_arch || return 1
    den_detect_init || return 1
    export DEN_OS DEN_OS_VERSION DEN_ARCH DEN_INIT DEN_PKG_MGR
}
