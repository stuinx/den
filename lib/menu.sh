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
            '4) 新增用户  5) 删除用户  6) 应用当前配置  7) 导入/更换证书' \
            '8) 更新 den' \
            '9) IPv6 双栈管理  10) Cloudflare DDNS 管理' \
            '11) 内核状态与自定义内核  0) 退出' >&2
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
            8) den_menu_run update ;;
            9) den_menu_ipv6 ;;
            10) den_menu_ddns ;;
            11) den_menu_kernel ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_landing() {
    local choice id uuid
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出用户  3) 查看用户配对信息与二维码' \
            '4) 新增用户  5) 删除用户  6) 导入/更换证书  7) 应用当前配置' \
            '8) 更新 den' \
            '9) IPv6 双栈管理  10) Cloudflare DDNS 管理' \
            '11) 内核状态与自定义内核  0) 退出' >&2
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
            8) den_menu_run update ;;
            9) den_menu_ipv6 ;;
            10) den_menu_ddns ;;
            11) den_menu_kernel ;;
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
            '8) 应用当前配置  9) 更新 den' \
            '10) IPv6 双栈管理  11) Cloudflare DDNS 管理' \
            '12) 内核状态与自定义内核  0) 退出' >&2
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
            9) den_menu_run update ;;
            10) den_menu_ipv6 ;;
            11) den_menu_ddns ;;
            12) den_menu_kernel ;;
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
                    den_menu_read '证书路径（留空自动用本机已申请/已有证书）' cert || return 0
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

den_menu_cert_sync() {
    local sub name target port
    while :; do
        printf '%s\n' '1) 列出同步目标  2) 新增同步目标  3) 删除同步目标  4) 立即同步证书  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run cert sync list ;;
            2)
                den_menu_read '名称（如 relay1）' name &&
                    den_menu_read 'SSH 目标（如 root@192.0.2.1）' target &&
                    den_menu_read 'SSH 端口 [22]' port || return 0
                den_menu_run cert sync add "$name" "$target" --port "${port:-22}" ;;
            3) den_menu_read 名称 name || return 0; den_menu_run cert sync del "$name" ;;
            4)
                den_menu_read '目标名称（留空全部同步）' name || return 0
                if [[ -n $name ]]; then den_menu_run cert sync run "$name"; else den_menu_run cert sync run; fi ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client() {
    local choice mode tag uri endpoint uuid path sni answer replacement domain token
    while :; do
        printf '%s\n' '1) 查看状态  2) 列出节点  3) 导入 vless:// 链接新增节点' \
            '4) 逐项手填新增节点  5) 手动切换主节点  6) 单节点测延迟' \
            '7) 删除节点  8) 更新分流规则  9) 应用当前配置' \
            '10) 新增落地节点（无 DoH）  11) 内网穿透客户端 (RproxyC)' \
            '12) 回家代理 (FWD0)  13) 导入/更换 FWD0 证书' \
            '14) 申请 SSL 证书 (Cloudflare DNS-01)  15) 证书同步管理 (SSH 推送)' \
            '16) 更新 den' \
            '17) 去广告管理 (mosdns)  18) WireGuard (wg0) 回家 VPN' \
            '19) IPv6 双栈管理  20) Cloudflare DDNS 管理' \
            '21) 性能调优 (flowtable / CAKE)  22) 内核状态与自定义内核  0) 退出' >&2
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
                printf '%s\n' '新增落地节点方式：' \
                    '1) 导入 vless:// 链接（默认）' \
                    '2) 逐项手填' >&2
                den_menu_read '请选择 [1]' mode || return 0
                mode=${mode:-1}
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
            14)
                den_menu_read '域名（如 home.example.com）' domain &&
                    den_menu_read 'Cloudflare API Token（输入隐藏）' token secret || return 0
                den_menu_run cert issue --domain "$domain" --cf-token "$token" ;;
            15) den_menu_cert_sync ;;
            16) den_menu_run update ;;
            17) den_menu_client_adblock ;;
            18) den_menu_client_wg ;;
            19) den_menu_ipv6 ;;
            20) den_menu_ddns ;;
            21) den_menu_client_perf ;;
            22) den_menu_kernel ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_ipv6() {
    local sub
    while :; do
        printf '%s\n' '1) 查看 IPv6 状态  2) 启用 IPv6 双栈  3) 关闭 IPv6  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run ipv6 status ;;
            2) den_menu_run ipv6 enable ;;
            3) den_menu_run ipv6 disable ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_ddns() (
    set +x
    local sub domain token ipv4 ipv6 proxied interval args
    while :; do
        printf '%s\n' '1) 查看 DDNS 状态  2) 启用/更新 DDNS  3) 停用 DDNS' \
            '4) 立即同步  5) 强制同步  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run ddns status ;;
            2)
                den_menu_read 域名 domain &&
                    den_menu_read 'Cloudflare API Token（输入隐藏，留空复用已有）' token secret &&
                    den_menu_read '启用 IPv4？(Y/n)' ipv4 &&
                    den_menu_read '启用 IPv6？(y/N)' ipv6 &&
                    den_menu_read '启用 Cloudflare 代理？(y/N)' proxied &&
                    den_menu_read '同步间隔分钟数 [5]' interval || return 0
                args=(ddns enable --domain "$domain")
                if [[ -n $token ]]; then args+=(--cf-token "$token"); fi
                if [[ $ipv4 == [nN] ]]; then args+=(--no-ipv4); else args+=(--ipv4); fi
                if [[ $ipv6 == [yY] ]]; then args+=(--ipv6); else args+=(--no-ipv6); fi
                if [[ $proxied == [yY] ]]; then args+=(--proxied); fi
                den_menu_run "${args[@]}" --interval "${interval:-5}" ;;
            3) den_menu_run ddns disable ;;
            4) den_menu_run ddns run ;;
            5) den_menu_run ddns run --force ;;
            *) den_log_error '非法选项' ;;
        esac
    done
)

den_menu_kernel() {
    local sub variant confirm
    while :; do
        printf '%s\n' '1) 查看内核状态  2) 安装 Zabbly 内核 (Debian VM)' \
            '3) 安装 XanMod 内核 (Debian amd64 VM)  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run kernel status ;;
            2|3)
                if [[ $sub == 2 ]]; then
                    set -- zabbly
                else
                    den_menu_read 'variant（x64v1|x64v2|x64v3|x64v4，留空 x64v3）' variant || return 0
                    set -- xanmod --variant "${variant:-x64v3}"
                fi
                if den_menu_read "确认安装 $1 内核？安装后不会自动重启 (y/N)" confirm &&
                    [[ $confirm == [yY] ]]; then
                    den_menu_run kernel install "$@" --yes
                else
                    printf '%s\n' '已取消安装内核' >&2
                fi ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client_adblock() {
    local sub domain
    while :; do
        printf '%s\n' '1) 查看去广告状态  2) 启用去广告  3) 关闭去广告  4) 查看黑白名单' \
            '5) 添加白名单  6) 移除白名单  7) 添加黑名单  8) 移除黑名单  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run adblock status ;;
            2) den_menu_run adblock enable ;;
            3) den_menu_run adblock disable ;;
            4) den_menu_run adblock list ;;
            5|6|7|8)
                den_menu_read 域名 domain || return 0
                case $sub in
                    5) den_menu_run adblock allow "$domain" ;;
                    6) den_menu_run adblock unallow "$domain" ;;
                    7) den_menu_run adblock block "$domain" ;;
                    8) den_menu_run adblock unblock "$domain" ;;
                esac ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client_wg() {
    local sub endpoint listen public subnet mtu iface name address public_key args
    while :; do
        printf '%s\n' '1) 查看 WireGuard 状态  2) 启用/更新 WireGuard  3) 停用 WireGuard' \
            '4) 列出 Peer  5) 新增 Peer  6) 删除 Peer  7) 查看 Peer 配置与二维码  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run wg status ;;
            2)
                den_menu_read 'endpoint（公网地址/域名）' endpoint &&
                    den_menu_read 'listen_port [51820]' listen &&
                    den_menu_read 'public_port [51820]' public &&
                    den_menu_read 'subnet [172.16.66.1/24]' subnet &&
                    den_menu_read 'mtu [1420]' mtu &&
                    den_menu_read 'iface [wg0]' iface || return 0
                args=(wg enable --endpoint "$endpoint")
                if [[ -n $listen ]]; then args+=(--listen-port "$listen"); fi
                if [[ -n $public ]]; then args+=(--public-port "$public"); fi
                if [[ -n $subnet ]]; then args+=(--subnet "$subnet"); fi
                if [[ -n $mtu ]]; then args+=(--mtu "$mtu"); fi
                if [[ -n $iface ]]; then args+=(--iface "$iface"); fi
                den_menu_run "${args[@]}" ;;
            3) den_menu_run wg disable ;;
            4) den_menu_run wg peer list ;;
            5)
                den_menu_read name name &&
                    den_menu_read 'address（留空自动分配）' address &&
                    den_menu_read 'public_key（留空自动生成密钥对）' public_key || return 0
                args=(wg peer add "$name")
                if [[ -n $address ]]; then args+=(--address "$address"); fi
                if [[ -n $public_key ]]; then args+=(--public-key "$public_key"); fi
                den_menu_run "${args[@]}" ;;
            6) den_menu_read name name || return 0; den_menu_run wg peer del "$name" ;;
            7)
                den_menu_read 'name（留空取首个）' name || return 0
                args=(wg peer show)
                if [[ -n $name ]]; then args+=("$name"); fi
                den_menu_run "${args[@]}" --qr ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_client_perf() {
    local sub bw args
    while :; do
        printf '%s\n' '1) 查看性能调优状态  2) 启用 flowtable  3) 关闭 flowtable' \
            '4) 启用 CAKE  5) 关闭 CAKE  0) 返回' >&2
        den_menu_read 请选择 sub || return 0
        case $sub in
            0) return 0 ;;
            1) den_menu_run perf status ;;
            2) den_menu_run perf flowtable enable ;;
            3) den_menu_run perf flowtable disable ;;
            4)
                den_menu_read 'bandwidth（如 500mbit，留空不限速）' bw || return 0
                args=(perf cake enable)
                if [[ -n $bw ]]; then args+=(--bandwidth "$bw"); fi
                den_menu_run "${args[@]}" ;;
            5) den_menu_run perf cake disable ;;
            *) den_log_error '非法选项' ;;
        esac
    done
}

den_menu_ensure_nginx() {
    if [[ -n ${DEN_SVC_RUNNER:-} ]]; then return 0; fi
    if ! command -v nginx >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx || return 1
        elif command -v apk >/dev/null 2>&1; then
            apk add --no-cache nginx || return 1
        else
            den_log_error '请先手动安装 nginx'
            return 1
        fi
    fi
    local www=${DEN_SERVER_WWW_DIR:-/var/www/den}
    if [[ ! -f $www/index.html ]]; then
        mkdir -p "$www" &&
            printf '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Welcome</title></head><body><h1>Welcome</h1><p>Service online.</p></body></html>\n' > "$www/index.html" &&
            chmod 644 "$www/index.html" || return 1
    fi
}

den_menu_ensure_acme() { den_ensure_acme "$@"; }

den_menu_install_wizard() {
    local skip_opt=() choice endpoint cert_mode token cert key user domain listen public host cp
    local iface='' default_iface='' default_cidr='' cidr dns add_node tag uri no_doh add_cert cert_domain='' cert_token='' engine_choice engine args
    if [[ ${1:-} == --skip-assets ]]; then skip_opt=(--skip-assets); fi
    printf '%s\n' '=== den 交互安装向导 ===' \
        '1) server' \
        '2) client' \
        '3) landing' \
        '4) relay' \
        '0) 取消' >&2
    den_menu_read '请选择角色 [1]' choice || return 1
    choice=${choice:-1}
    case $choice in
        0) return 0 ;;
        1)
            den_menu_read '域名:端口（默认 443）' endpoint || return 1
            [[ -n $endpoint ]] || { den_log_error '域名不能为空'; return 1; }
            printf '%s\n' '证书方式：' \
                '1) Cloudflare DNS-01（默认）' \
                '2) 导入已有证书' >&2
            den_menu_read '请选择 [1]' cert_mode || return 1
            cert_mode=${cert_mode:-1}
            case $cert_mode in
                1)
                    den_menu_ensure_acme "${endpoint%%:*}" || return 1
                    den_menu_read 'Cloudflare API Token（输入隐藏）' token secret || return 1
                    [[ -n $token ]] || { den_log_error 'Token 不能为空'; return 1; }
                    args=(install --role server --endpoint "$endpoint" --cf-token "$token") ;;
                2)
                    den_menu_read '证书文件路径 (fullchain.pem)' cert &&
                        den_menu_read '私钥文件路径 (privkey.pem)' key || return 1
                    [[ -n $cert && -n $key ]] || { den_log_error '证书和私钥路径不能为空'; return 1; }
                    args=(install --role server --endpoint "$endpoint" --cert "$cert" --key "$key") ;;
                *) den_log_error '非法证书方式'; return 1 ;;
            esac
            den_menu_read '初始用户 ID [main]' user || return 1
            args+=(--user "${user:-main}")
            den_menu_ensure_nginx || return 1 ;;
        2)
            default_iface=$("${DEN_IP_BIN:-ip}" -4 route show default 2>/dev/null | awk '{print $5; exit}' || true)
            if [[ -n $default_iface ]]; then
                den_menu_read "LAN 网卡 [${default_iface}]" iface || return 1
                iface=${iface:-$default_iface}
            else
                den_menu_read 'LAN 网卡（如 eth0）' iface || return 1
            fi
            [[ -n $iface ]] || { den_log_error 'LAN 网卡不能为空'; return 1; }
            default_cidr=$("${DEN_IP_BIN:-ip}" -4 route show dev "$iface" proto kernel scope link 2>/dev/null | awk 'NR==1 {print $1}' || true)
            if [[ -n $default_cidr ]]; then
                den_menu_read "LAN 网段 CIDR [${default_cidr}]" cidr || return 1
                cidr=${cidr:-$default_cidr}
            else
                den_menu_read 'LAN 网段 CIDR（如 10.0.0.0/24）' cidr || return 1
            fi
            [[ -n $cidr ]] || { den_log_error 'LAN 网段不能为空'; return 1; }
            den_menu_read '国内 DNS [223.5.5.5,119.29.29.29]' dns &&
                den_menu_read '现在导入首个节点？(y/N) [N]' add_node || return 1
            args=(install --role client --lan-iface "$iface" --lan-cidr "$cidr" --china-dns "${dns:-223.5.5.5,119.29.29.29}")
            if [[ $add_node == [yY] ]]; then
                den_menu_read '节点 tag' tag &&
                    den_menu_read 'vless:// 链接（输入隐藏）' uri secret &&
                    den_menu_read '无 DoH 落地/中转节点？(y/N) [N]' no_doh || return 1
                args+=(--uri "$uri" --tag "$tag")
                if [[ $no_doh == [yY] ]]; then args+=(--no-doh); fi
            fi
            den_menu_read '现在申请 SSL 证书（供 FWD0/RproxyS 使用）？(y/N) [N]' add_cert || return 0
            if [[ $add_cert == [yY] ]]; then
                den_menu_read '域名（如 home.example.com）' cert_domain &&
                    den_menu_read 'Cloudflare API Token（输入隐藏）' cert_token secret || return 1
                [[ -n $cert_domain && -n $cert_token ]] || { den_log_error '域名和 Token 不能为空'; return 1; }
            fi ;;
        3)
            den_menu_read '落地证书域名（SNI）' domain || return 1
            [[ -n $domain ]] || { den_log_error '域名不能为空'; return 1; }
            den_menu_read '监听端口 [443]' listen &&
                den_menu_read '公网映射端口（留空同监听端口）' public &&
                den_menu_read '前置中转地址（留空直连）' host || return 1
            args=(install --role landing --domain "$domain" --listen-port "${listen:-443}")
            if [[ -n $public ]]; then args+=(--public-port "$public"); fi
            if [[ -n $host ]]; then
                den_menu_read '前置中转端口（留空同公网端口）' cp || return 1
                args+=(--connect-host "$host")
                if [[ -n $cp ]]; then args+=(--connect-port "$cp"); fi
            fi
            printf '%s\n' '证书方式：' \
                '1) 导入已有证书（默认）' \
                '2) Cloudflare DNS-01' >&2
            den_menu_read '请选择 [1]' cert_mode || return 1
            cert_mode=${cert_mode:-1}
            case $cert_mode in
                1)
                    den_menu_read '证书文件路径 (fullchain.pem)' cert &&
                        den_menu_read '私钥文件路径 (privkey.pem)' key || return 1
                    [[ -n $cert && -n $key ]] || { den_log_error '证书和私钥路径不能为空'; return 1; }
                    args+=(--cert "$cert" --key "$key") ;;
                2)
                    den_menu_ensure_acme "$domain" || return 1
                    den_menu_read 'Cloudflare API Token（输入隐藏）' token secret || return 1
                    [[ -n $token ]] || { den_log_error 'Token 不能为空'; return 1; }
                    args+=(--cf-token "$token") ;;
                *) den_log_error '非法证书方式'; return 1 ;;
            esac
            den_menu_read '初始用户 ID [main]' user || return 1
            args+=(--user "${user:-main}") ;;
        4)
            printf '%s\n' '转发引擎：' \
                '1) auto（默认）' \
                '2) nft' \
                '3) xray' >&2
            den_menu_read '请选择 [1]' engine_choice || return 1
            case ${engine_choice:-1} in
                1|auto) engine=auto ;;
                2|nft) engine=nft ;;
                3|xray) engine=xray ;;
                *) den_log_error '非法引擎'; return 1 ;;
            esac
            args=(install --role relay --engine "$engine") ;;
        *) den_log_error '非法角色'; return 1 ;;
    esac
    if (( ${#skip_opt[@]} )); then args+=("${skip_opt[@]}"); fi
    den_main "${args[@]}" || return 1
    if [[ -n $cert_domain && -n $cert_token ]]; then
        den_main cert issue --domain "$cert_domain" --cf-token "$cert_token"
    fi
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
