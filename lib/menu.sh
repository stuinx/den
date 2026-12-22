#!/usr/bin/env bash

den_menu_read() {
    printf '%s: ' "$1" >&2
    if [[ ${3:-} == secret ]]; then
        IFS= read -rs "$2" || return 1
        printf '\n' >&2
    else
        IFS= read -r "$2" || return 1
    fi
}

den_menu_run() {
    (den_main "$@") || den_log_error '操作失败'
}

den_menu_cert_import() {
    local cert key
    den_menu_read 证书文件路径 cert && den_menu_read 私钥文件路径 key || return 0
    den_menu_run cert import --cert "$cert" --key "$key"
}

den_menu_server() {
    local choice id uuid
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出用户  3) 查看用户配对信息与二维码' \
            '4) 新增用户  5) 删除用户  6) 应用当前配置  7) 导入/更换证书  0) 退出' >&2
        den_menu_read 请选择 choice || return 0
        case $choice in
            0) return 0 ;;
            1) den_menu_run status ;;
            2) den_menu_run user list ;;
            3) den_menu_read 'user_id（留空取首个）' id || return 0
                den_menu_run user show "$id" --qr ;;
            4) den_menu_read user_id id && den_menu_read 'uuid（留空自动生成）' uuid secret || return 0
                den_menu_run user add "$id" "$uuid" ;;
            5) den_menu_read user_id id || return 0; den_menu_run user del "$id" ;;
            6) den_menu_run apply ;;
            7) den_menu_cert_import ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_landing() {
    local choice id uuid
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出用户  3) 查看用户配对信息与二维码' \
            '4) 新增用户  5) 删除用户  6) 导入/更换证书  7) 应用当前配置  0) 退出' >&2
        den_menu_read 请选择 choice || return 0
        case $choice in
            0) return 0 ;;
            1) den_menu_run status ;;
            2) den_menu_run user list ;;
            3) den_menu_read 'user_id（留空取首个）' id || return 0
                den_menu_run user show "$id" --qr ;;
            4) den_menu_read user_id id && den_menu_read 'uuid（留空自动生成）' uuid secret || return 0
                den_menu_run user add "$id" "$uuid" ;;
            5) den_menu_read user_id id || return 0; den_menu_run user del "$id" ;;
            6) den_menu_cert_import ;;
            7) den_menu_run apply ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_relay_rproxy() {
    local sub endpoint public uuid security cert key name ext proto tag args
    while :; do
        printf '%s\n' '1) 启用/更新 RproxyS  2) 停用 RproxyS  3) 查看 RproxyS 信息' \
            '4) 列出映射  5) 新增映射  6) 删除映射  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1)
                den_menu_read 'endpoint（domain:port 或纯端口）' endpoint &&
                    den_menu_read 'public_port（留空同监听端口）' public &&
                    den_menu_read 'security（tls/none，留空 tls）' security &&
                    den_menu_read 'uuid（留空自动生成）' uuid secret || return 0
                security=${security:-tls}
                args=(rproxy enable)
                if [[ $endpoint =~ ^[0-9]+$ ]]; then
                    args+=(--listen-port "$endpoint")
                else
                    args+=(--endpoint "$endpoint")
                fi
                if [[ -n $public ]]; then args+=(--public-port "$public"); fi
                if [[ -n $uuid ]]; then args+=(--uuid "$uuid"); fi
                args+=(--security "$security")
                if [[ $security == tls ]]; then
                    den_menu_read '证书路径（留空沿用已有）' cert || return 0
                    if [[ -n $cert ]]; then
                        den_menu_read 私钥路径 key || return 0
                        args+=(--cert "$cert" --key "$key")
                    fi
                fi
                den_menu_run "${args[@]}" ;;
            2) den_menu_run rproxy disable ;;
            3) den_menu_run rproxy show ;;
            4) den_menu_run rproxy list ;;
            5)
                den_menu_read name name && den_menu_read ext_port ext &&
                    den_menu_read 'proto（tcp/udp/tcp,udp，留空 tcp）' proto &&
                    den_menu_read 'tag（留空同 name）' tag || return 0
                args=(rproxy add "$name" "$ext")
                if [[ -n $proto ]]; then args+=(--proto "$proto"); fi
                if [[ -n $tag ]]; then args+=(--tag "$tag"); fi
                den_menu_run "${args[@]}" ;;
            6) den_menu_read name name || return 0; den_menu_run rproxy del "$name" ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_relay() {
    local choice name lp target tp proto public args
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出 L4 转发  3) 新增 L4 转发  4) 删除 L4 转发' \
            '5) 刷新域名转发  6) 内网穿透服务端 (RproxyS)  7) 导入/更换 RproxyS 证书' \
            '8) 应用当前配置  0) 退出' >&2
        den_menu_read 请选择 choice || return 0
        case $choice in
            0) return 0 ;;
            1) den_menu_run status ;;
            2) den_menu_run forward list ;;
            3)
                den_menu_read name name && den_menu_read listen_port lp &&
                    den_menu_read target_host target && den_menu_read target_port tp &&
                    den_menu_read 'proto（tcp/udp/tcp,udp，留空 tcp）' proto &&
                    den_menu_read 'public_port（留空同监听端口）' public || return 0
                args=(forward add "$name" "$lp" "$target" "$tp")
                if [[ -n $proto ]]; then args+=(--proto "$proto"); fi
                if [[ -n $public ]]; then args+=(--public-port "$public"); fi
                den_menu_run "${args[@]}" ;;
            4) den_menu_read name name || return 0; den_menu_run forward del "$name" ;;
            5) den_menu_run forward refresh ;;
            6) den_menu_relay_rproxy ;;
            7) den_menu_cert_import ;;
            8) den_menu_run apply ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client_rproxy() {
    local sub server uuid security sni name ext host port proto tag args
    while :; do
        printf '%s\n' '1) 启用/更新 RproxyC  2) 停用 RproxyC  3) 列出映射' \
            '4) 新增映射  5) 删除映射  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1)
                den_menu_read 'server（host[:port]）' server &&
                    den_menu_read uuid uuid secret &&
                    den_menu_read 'security（tls/none，留空 tls）' security || return 0
                security=${security:-tls}
                args=(rproxy enable --server "$server" --uuid "$uuid" --security "$security")
                if [[ $security == tls ]]; then
                    den_menu_read 'sni（留空同 server）' sni || return 0
                    if [[ -n $sni ]]; then args+=(--sni "$sni"); fi
                fi
                den_menu_run "${args[@]}" ;;
            2) den_menu_run rproxy disable ;;
            3) den_menu_run rproxy list ;;
            4)
                den_menu_read name name && den_menu_read ext_port ext &&
                    den_menu_read target_host host && den_menu_read target_port port &&
                    den_menu_read 'proto（tcp/udp/tcp,udp，留空 tcp）' proto &&
                    den_menu_read 'tag（留空同 name）' tag || return 0
                args=(rproxy add "$name" "$ext" "$host" "$port")
                if [[ -n $proto ]]; then args+=(--proto "$proto"); fi
                if [[ -n $tag ]]; then args+=(--tag "$tag"); fi
                den_menu_run "${args[@]}" ;;
            5) den_menu_read name name || return 0; den_menu_run rproxy del "$name" ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client_fwd0() {
    local sub domain ph pp lp path id uuid cert key args
    while :; do
        printf '%s\n' '1) 启用/更新 FWD0  2) 停用 FWD0  3) 列出用户' \
            '4) 新增用户  5) 删除用户  6) 查看配对信息与二维码  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1)
                den_menu_read domain domain && den_menu_read public_host ph &&
                    den_menu_read public_port pp && den_menu_read 'listen_port（留空 18443）' lp &&
                    den_menu_read 'path（留空自动生成）' path && den_menu_read 'user_id（留空 main）' id &&
                    den_menu_read 'uuid（留空自动生成）' uuid secret &&
                    den_menu_read '证书路径（留空沿用已有）' cert || return 0
                args=(fwd0 enable --domain "$domain" --public-host "$ph" --public-port "$pp")
                if [[ -n $lp ]]; then args+=(--listen-port "$lp"); fi
                if [[ -n $path ]]; then args+=(--path "$path"); fi
                if [[ -n $id ]]; then args+=(--user "$id"); fi
                if [[ -n $uuid ]]; then args+=(--uuid "$uuid"); fi
                if [[ -n $cert ]]; then
                    den_menu_read 私钥路径 key || return 0
                    args+=(--cert "$cert" --key "$key")
                fi
                den_menu_run "${args[@]}" ;;
            2) den_menu_run fwd0 disable ;;
            3) den_menu_run fwd0 user list ;;
            4)
                den_menu_read user_id id && den_menu_read 'uuid（留空自动生成）' uuid secret || return 0
                if [[ -n $uuid ]]; then den_menu_run fwd0 user add "$id" "$uuid"; else den_menu_run fwd0 user add "$id"; fi ;;
            5) den_menu_read user_id id || return 0; den_menu_run fwd0 user del "$id" ;;
            6)
                den_menu_read 'user_id（留空取首个）' id || return 0
                if [[ -n $id ]]; then den_menu_run fwd0 show "$id" --qr; else den_menu_run fwd0 show --qr; fi ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client() {
    local choice mode tag uri endpoint uuid path sni answer replacement
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出节点  3) 导入 vless:// 链接新增节点' \
            '4) 逐项手填新增节点  5) 手动切换主节点  6) 单节点测延迟' \
            '7) 删除节点  8) 更新分流规则  9) 应用当前配置' \
            '10) 新增落地节点（无 DoH）  11) 内网穿透客户端 (RproxyC)' \
            '12) 回家代理 (FWD0)  13) 导入/更换 FWD0 证书  0) 退出' >&2
        den_menu_read 请选择 choice || return 0
        case $choice in
            0) return 0 ;;
            1) den_menu_run status ;;
            2) den_menu_run node list ;;
            3|4)
                den_menu_read tag tag || return 0
                if [[ $choice == 3 ]]; then
                    den_menu_read 'vless://...' uri secret || return 0
                    set -- node import "$tag" "$uri"
                else
                    den_menu_read 'domain[:port]' endpoint && den_menu_read uuid uuid secret &&
                        den_menu_read path path && den_menu_read 'sni（可留空）' sni || return 0
                    set -- node add "$tag" "$endpoint" "$uuid" "$path" "$sni"
                fi
                den_menu_read '设为主节点？(y/N)' answer || return 0
                if [[ $answer == [yY] ]]; then set -- "$@" --primary; fi
                den_menu_run "$@" ;;
            5) den_menu_read tag tag || return 0; den_menu_run node use "$tag" ;;
            6) den_menu_read tag tag || return 0; den_menu_run node ping "$tag" ;;
            7) den_menu_read tag tag && den_menu_read 'new_primary_tag（删除主节点且有其他节点时必填）' replacement || return 0
                den_menu_run node del "$tag" "$replacement" ;;
            8) den_menu_run rules update ;;
            9) den_menu_run apply ;;
            10)
                den_menu_read '方式：1) 导入链接 2) 手填' mode || return 0
                if [[ $mode != 1 && $mode != 2 ]]; then
                    den_log_error '非法选项'
                    continue
                fi
                den_menu_read tag tag || return 0
                if [[ $mode == 1 ]]; then
                    den_menu_read 'vless://...' uri secret || return 0
                    set -- node import "$tag" "$uri" --no-doh
                else
                    den_menu_read 'domain[:port]' endpoint && den_menu_read uuid uuid secret &&
                        den_menu_read path path && den_menu_read 'sni（可留空）' sni || return 0
                    set -- node add "$tag" "$endpoint" "$uuid" "$path" "$sni" --no-doh
                fi
                den_menu_read '设为主节点？(y/N)' answer || return 0
                if [[ $answer == [yY] ]]; then set -- "$@" --primary; fi
                den_menu_run "$@" ;;
            11) den_menu_client_rproxy ;;
            12) den_menu_client_fwd0 ;;
            13) den_menu_cert_import ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_cmd_menu() {
    local role state
    den_load_state || return 1
    case $role in
        server) den_menu_server ;;
        landing) den_menu_landing ;;
        relay) den_menu_relay ;;
        client) den_menu_client ;;
    esac
}
