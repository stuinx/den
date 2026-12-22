#!/usr/bin/env bash
set -euo pipefail

_den_svc_exec() {
    if [[ -n "${DEN_SVC_RUNNER:-}" ]]; then
        "$DEN_SVC_RUNNER" "$@"
    else
        "$@"
    fi
}

_den_svc() {
    local action="$1" name="${2:-}" LC_ALL=C
    if [[ "$action" == daemon-reload ]]; then
        [[ "$#" -eq 1 ]] || { den_log_error 'daemon-reload 不接受参数'; return 2; }
    elif [[ "$#" -ne 2 || ! "$name" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@:-]*$ ]]; then
        den_log_error '服务名缺失或非法'
        return 2
    fi
    case "${DEN_INIT:-}" in
        systemd)
            case "$action" in
                daemon-reload) _den_svc_exec systemctl daemon-reload ;;
                is-active) _den_svc_exec systemctl is-active --quiet "$name" ;;
                *) _den_svc_exec systemctl "$action" "$name" ;;
            esac ;;
        openrc)
            case "$action" in
                daemon-reload) return 0 ;;
                enable) _den_svc_exec rc-update add "$name" default ;;
                disable) _den_svc_exec rc-update del "$name" default ;;
                is-active) _den_svc_exec rc-service "$name" status ;;
                *) _den_svc_exec rc-service "$name" "$action" ;;
            esac ;;
        *) den_log_error 'DEN_INIT 未设置或不支持'; return 1 ;;
    esac
}

den_svc_enable()        { _den_svc enable "$@"; }
den_svc_disable()       { _den_svc disable "$@"; }
den_svc_start()         { _den_svc start "$@"; }
den_svc_stop()          { _den_svc stop "$@"; }
den_svc_restart()       { _den_svc restart "$@"; }
den_svc_reload()        { _den_svc reload "$@"; }
den_svc_is_active()     { _den_svc is-active "$@"; }
den_svc_daemon_reload() { _den_svc daemon-reload "$@"; }
