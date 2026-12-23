#!/usr/bin/env bash

den_ddns_save_token() (
    local secret=$1 file=${2:-${DEN_DDNS_TOKEN_FILE:-$DEN_ETC_DIR/ddns-cf.token}} tmp
    [[ -n $secret && ! $secret =~ [[:space:][:cntrl:]] ]] ||
        { den_log_error 'DDNS Token 为空或包含空白或控制字符'; return 1; }
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-ddns.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    printf '%s\n' "$secret" > "$tmp" && den_atomic_write_file "$file" "$tmp" 0600
)

_den_ddns_read_token() {
    local file=$1
    [[ -f $file && ! -L $file && -r $file && $(_den_file_mode "$file") == 600 ]] || return 1
    jq -Rser 'sub("\n$";"") | select(length>0 and (test("[[:space:][:cntrl:]]")|not))' "$file" 2>/dev/null
}

den_ddns_enable() (
    local state=$1 domain=$2 ipv4=$3 ipv6=$4 proxied=$5 interval=$6 file out tmp
    shift 6
    case $# in
        1) file=${DEN_DDNS_TOKEN_FILE:-$DEN_ETC_DIR/ddns-cf.token}; out=$1 ;;
        2) file=$1; out=$2 ;;
        *) return 1 ;;
    esac
    [[ ! $state -ef $out && $interval =~ ^[0-9]{1,4}$ ]] && den_state_validate "$state" || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-ddns.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq --arg domain "$domain" --arg file "$file" --argjson ipv4 "$ipv4" --argjson ipv6 "$ipv6" \
        --argjson proxied "$proxied" --argjson interval "$((10#$interval))" '
        .ddns={enabled:true,provider:"cloudflare",domain:($domain|ascii_downcase),tokenFile:$file,
            ipv4:$ipv4,ipv6:$ipv6,proxied:$proxied,intervalMin:$interval}' "$state" > "$tmp" &&
        den_state_validate "$tmp" && den_atomic_write_file "$out" "$tmp" 0600
)

den_ddns_disable() (
    local state=$1 out=$2 tmp
    [[ ! $state -ef $out ]] && den_state_validate "$state" || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-ddns.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq '.ddns.enabled=false' "$state" > "$tmp" && den_state_validate "$tmp" &&
        den_atomic_write_file "$out" "$tmp" 0600
)

den_ddns_status() {
    local state=$1 file cache=${DEN_DDNS_CACHE_FILE:-$DEN_ETC_DIR/ddns-cache.json} saved=no
    local ip4='' ip6='' synced=''
    den_state_validate "$state" || return 1
    file=$(jq -r '(.ddns.tokenFile|strings) // ""' "$state") || return 1
    file=${file:-${DEN_DDNS_TOKEN_FILE:-$DEN_ETC_DIR/ddns-cf.token}}
    if _den_ddns_read_token "$file" >/dev/null; then saved=yes; fi
    if [[ -f $cache && ! -L $cache && $(_den_file_mode "$cache") == 600 ]]; then
        ip4=$(jq -r '.ip4 // ""' "$cache" 2>/dev/null) || ip4=''
        ip6=$(jq -r '.ip6 // ""' "$cache" 2>/dev/null) || ip6=''
        synced=$(jq -r '.updatedAt // ""' "$cache" 2>/dev/null) || synced=''
        _den_ddns_valid_ip 4 "$ip4" || ip4=''
        _den_ddns_valid_ip 6 "$ip6" || ip6=''
        [[ $synced =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || synced=''
    fi
    jq -r --arg saved "$saved" --arg ip4 "${ip4:--}" --arg ip6 "${ip6:--}" --arg synced "${synced:--}" '
        .ddns | [if .ipv4==true then "A" else empty end, if .ipv6==true then "AAAA" else empty end] as $types |
        "DDNS: \(if .enabled then "on" else "off" end) (\(.domain // "-"), \(if $types==[] then "-" else $types|join("/") end), proxied=\(.proxied // false), \(.intervalMin // "-")min, token=\($saved), 上次同步 \($synced) A=\($ip4) AAAA=\($ip6))"
    ' "$state"
}

_den_ddns_valid_ip() {
    printf '%s\n' "$2" | LC_ALL=C awk -v family="$1" '
        function ipv4(ip, parts, i) {
            if (split(ip, parts, /\./) != 4) return 0
            for (i=1; i<=4; i++)
                if (parts[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || parts[i]+0>255) return 0
            return 1
        }
        function groups(side, parts, n, i) {
            if (side=="") return 0
            n=split(side, parts, ":")
            for (i=1; i<=n; i++)
                if (parts[i] !~ /^[0-9A-Fa-f]+$/ || length(parts[i])>4) return 99
            return n
        }
        function ipv6(ip, pos, tail, left, right) {
            if (ip !~ /:/ || ip ~ /[^0-9A-Fa-f:.]/ || ip ~ /:::/) return 0
            if (ip ~ /\./) {
                tail=ip
                sub(/^.*:/, "", tail)
                if (!ipv4(tail)) return 0
                sub(/[^:]+$/, "0:0", ip)
            }
            pos=index(ip, "::")
            if (!pos) return groups(ip)==8
            left=substr(ip, 1, pos-1)
            right=substr(ip, pos+2)
            return index(right, "::")==0 && groups(left)+groups(right)<8
        }
        NR==1 { ok=(family==4 ? ipv4($0) : ipv6($0)) }
        END { exit !(NR==1 && ok) }
    '
}

den_ddns_detect_ip() {
    local family=$1 cmd address url
    case $family in
        4) cmd=${DEN_DDNS_IP4_CMD:-}; set -- https://4.ipw.cn https://api-ipv4.ip.sb/ip https://api.ipify.org ;;
        6) cmd=${DEN_DDNS_IP6_CMD:-}; set -- https://6.ipw.cn https://api-ipv6.ip.sb/ip https://api6.ipify.org ;;
        *) return 1 ;;
    esac
    if [[ -n $cmd ]]; then
        address=$("$cmd" 2>/dev/null && printf '\001') || return 1
        address=${address%$'\001'}
        address=${address%$'\n'}
        _den_ddns_valid_ip "$family" "$address" || return 1
        printf '%s\n' "$address"
        return
    fi
    for url in "$@"; do
        address=$(curl -q -fsSL "-$family" --connect-timeout 5 --max-time 10 "$url" 2>/dev/null &&
            printf '\001') || continue
        address=${address%$'\001'}
        address=${address%$'\n'}
        if _den_ddns_valid_ip "$family" "$address"; then
            printf '%s\n' "$address"
            return
        fi
    done
    return 1
}

_den_ddns_api() {
    local method=$1 path=$2 url
    shift 2
    url="${api_base%/}$path"
    {
        if [[ -n ${DEN_DDNS_API_CMD:-} ]]; then
            DEN_CF_API_TOKEN="$secret" "$DEN_DDNS_API_CMD" "$method" "$url" "$@" || return 1
        else
            if [[ $# -gt 0 ]]; then set -- --data-binary "$1"; fi
            printf 'Authorization: Bearer %s\n' "$secret" |
                curl -q -fsS --connect-timeout 10 --max-time 30 -X "$method" \
                    -H @- -H 'Content-Type: application/json' "$@" "$url" || return 1
        fi
    } 2>/dev/null | jq -cs '
        if length==1 and .[0].success==true then .[0].result else error("Cloudflare API") end
    ' 2>/dev/null
}

_den_ddns_lock() {
    local dir=${DEN_RUN_DIR:-/run/den} lock pid
    lock=$dir/ddns.lock
    mkdir -p "$dir" && chmod 0700 "$dir" || return 1
    if ! mkdir "$lock" 2>/dev/null; then
        if [[ -f $lock/pid ]]; then
            pid=$(cat "$lock/pid" 2>/dev/null || :)
            if [[ $pid =~ ^[0-9]+$ ]] && ! kill -0 "$pid" 2>/dev/null; then
                rm -f "$lock/pid" && rmdir "$lock" 2>/dev/null || true
            fi
        fi
        mkdir "$lock" 2>/dev/null || { den_log_error 'DDNS 同步正在运行'; return 1; }
    fi
    printf '%s\n' "$$" > "$lock/pid" || { rmdir "$lock" 2>/dev/null || true; return 1; }
}

_den_ddns_unlock() {
    local lock=${DEN_RUN_DIR:-/run/den}/ddns.lock
    rm -f "$lock/pid" 2>/dev/null || true
    rmdir "$lock" 2>/dev/null || true
}

den_ddns_run() (
    local state role domain file ipv4 ipv6 proxied ip4='' ip6='' zone='' records record
    local secret api_base=${DEN_CF_API_BASE:-https://api.cloudflare.com/client/v4}
    local cache=${DEN_DDNS_CACHE_FILE:-$DEN_ETC_DIR/ddns-cache.json} tmp='' now suffix type ip path body
    _den_ddns_lock || return 1
    trap 'if [[ -n $tmp ]]; then rm -f "$tmp"; fi; _den_ddns_unlock' EXIT
    trap 'exit 143' INT TERM
    den_load_state || return 1
    jq -e '.ddns.enabled==true' "$state" >/dev/null || { den_log_error 'DDNS 未启用'; return 1; }
    IFS='|' read -r domain ipv4 ipv6 proxied < <(jq -r '.ddns | [(.domain|ascii_downcase),.ipv4,.ipv6,.proxied]|join("|")' "$state") || return 1
    file=$(jq -r '.ddns.tokenFile' "$state") || return 1
    secret=$(_den_ddns_read_token "$file") ||
        { den_log_error 'DDNS Token 不可读、无效或权限不是 0600'; return 1; }
    if [[ $ipv4 == true ]]; then
        ip4=$(den_ddns_detect_ip 4) || { den_log_error '无法探测有效的公网 IPv4'; return 1; }
    fi
    if [[ $ipv6 == true ]]; then
        ip6=$(den_ddns_detect_ip 6) || { den_log_error '无法探测有效的公网 IPv6'; return 1; }
    fi
    if [[ ${1:-} != --force && -f $cache && ! -L $cache && $(_den_file_mode "$cache") == 600 ]] &&
        jq -e --arg domain "$domain" --argjson proxied "$proxied" --arg ip4 "$ip4" --arg ip6 "$ip6" '
            .domain==$domain and .proxied==$proxied and (.ip4//"")==$ip4 and (.ip6//"")==$ip6
        ' "$cache" >/dev/null 2>&1; then
        den_log_info 'DDNS 地址与配置未变化，跳过 API 调用'
        return 0
    fi
    suffix=$domain
    while :; do
        records=$(_den_ddns_api GET "/zones?name=$suffix") ||
            { den_log_error 'Cloudflare Zone 查询失败'; return 1; }
        if zone=$(jq -er --arg name "$suffix" '
            map(select((.name//$name)==$name)) | select(length==1) | .[0].id | strings | select(test("\\A[A-Za-z0-9_-]+\\z"))
        ' <<< "$records" 2>/dev/null); then break; fi
        [[ $suffix == *.* ]] || { den_log_error '找不到匹配的 Cloudflare Zone'; return 1; }
        suffix=${suffix#*.}
    done
    for type in A AAAA; do
        case $type in A) ip=$ip4 ;; AAAA) ip=$ip6 ;; esac
        [[ -n $ip ]] || continue
        path="/zones/$zone/dns_records"
        records=$(_den_ddns_api GET "$path?type=$type&name=$domain") ||
            { den_log_error "Cloudflare $type 记录查询失败"; return 1; }
        record=$(jq -er '
            if type!="array" or length>1 then empty
            elif length==0 then ""
            else .[0].id | strings | select(test("\\A[A-Za-z0-9_-]+\\z")) end
        ' <<< "$records" 2>/dev/null) || { den_log_error "Cloudflare $type 记录列表无效或有重复记录"; return 1; }
        body=$(jq -cn --arg type "$type" --arg name "$domain" --arg content "$ip" --argjson proxied "$proxied" \
            '$ARGS.named + {ttl:1}') || return 1
        if [[ -n $record ]]; then
            _den_ddns_api PUT "$path/$record" "$body" >/dev/null ||
                { den_log_error "Cloudflare $type 记录更新失败"; return 1; }
        else
            _den_ddns_api POST "$path" "$body" >/dev/null ||
                { den_log_error "Cloudflare $type 记录创建失败"; return 1; }
        fi
    done
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-ddns.XXXXXXXX") || return 1
    now=$(date -u '+%Y-%m-%dT%H:%M:%SZ') || return 1
    jq -n --arg domain "$domain" --argjson proxied "$proxied" --arg ip4 "$ip4" --arg ip6 "$ip6" \
        --arg updatedAt "$now" '$ARGS.named' > "$tmp" && den_atomic_write_file "$cache" "$tmp" 0600 || return 1
    den_log_info 'DDNS 同步成功'
)

den_ddns_sync_service() (
    local state=$1 enabled=false interval='' dir cron src=/dev/null stage minute hour step
    local bin=${DEN_BIN:-/usr/local/bin/den}
    if [[ -f $state ]] && interval=$(jq -er '.ddns|select(.enabled==true)|.intervalMin' "$state"); then enabled=true; fi
    if [[ $enabled == true && ! $bin =~ ^/[a-zA-Z0-9_./+-]+$ ]]; then
        den_log_error 'DDNS 调度需要可安全写入配置的 den 绝对路径'
        return 1
    fi
    case ${DEN_INIT:-} in
        systemd)
            dir=${DEN_DDNS_UNIT_DIR_SYSTEMD:-/etc/systemd/system}
            if [[ $enabled == false ]]; then
                if [[ -f $dir/den-ddns.timer ]]; then
                    den_svc_stop den-ddns.timer && den_svc_disable den-ddns.timer || return 1
                fi
                return 0
            fi ;;
        openrc)
            cron=${DEN_DDNS_CRON_FILE:-/etc/crontabs/root}
            if [[ -f $cron ]]; then src=$cron; fi
            if [[ $enabled == false ]] && ! grep -qx '# den-ddns begin' "$src"; then return 0; fi ;;
        *) return 1 ;;
    esac
    umask 077
    stage=$(mktemp -d "${TMPDIR:-/tmp}/den-ddns.XXXXXXXX") || return 1
    trap 'rm -rf "$stage"' EXIT
    if [[ $DEN_INIT == systemd ]]; then
        cat > "$stage/den-ddns.service" <<UNIT || return 1
[Unit]
Description=den Cloudflare DDNS
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=$bin ddns run
UNIT
        cat > "$stage/den-ddns.timer" <<UNIT || return 1
[Unit]
Description=Schedule den Cloudflare DDNS
[Timer]
OnBootSec=1min
OnUnitActiveSec=${interval}min
[Install]
WantedBy=timers.target
UNIT
        den_atomic_write_file "$dir/den-ddns.service" "$stage/den-ddns.service" 0644 &&
            den_atomic_write_file "$dir/den-ddns.timer" "$stage/den-ddns.timer" 0644 &&
            den_svc_daemon_reload && den_svc_enable den-ddns.timer && den_svc_restart den-ddns.timer
        return $?
    fi
    awk '/^# den-ddns begin$/ {if (skip) exit 1; skip=1; next}
         /^# den-ddns end$/ {if (!skip) exit 1; skip=0; next}
         !skip {print} END {if (skip) exit 1}' "$src" > "$stage/root.cron" || return 1
    if [[ $enabled == true ]]; then
        minute="*/$interval"; hour='*'
        if (( interval >= 60 )); then
            minute=0
            # 选择可整除 24 的小时步长，避免跨午夜缩短同步间隔。
            step=$(((interval + 59) / 60))
            while (( 24 % step != 0 )); do step=$((step + 1)); done
            if (( step == 24 )); then hour=0; else hour="*/$step"; fi
        fi
        printf '# den-ddns begin\n%s %s * * * %s ddns run >/dev/null 2>&1\n# den-ddns end\n' \
            "$minute" "$hour" "$bin" >> "$stage/root.cron" || return 1
    fi
    den_atomic_write_file "$cron" "$stage/root.cron" 0600 || return 1
    if [[ $enabled == true ]]; then
        den_svc_enable crond || return 1
        if den_svc_is_active crond >/dev/null 2>&1; then den_svc_restart crond; else den_svc_start crond; fi
    elif den_svc_is_active crond >/dev/null 2>&1; then
        den_svc_restart crond
    fi
)

den_ddns_remove_service() {
    local dir=${DEN_DDNS_UNIT_DIR_SYSTEMD:-/etc/systemd/system}
    if [[ -n ${DEN_INIT:-} ]]; then den_ddns_sync_service /dev/null || return 1; fi
    if [[ ${DEN_INIT:-} == systemd && ( -e $dir/den-ddns.service || -e $dir/den-ddns.timer ) ]]; then
        if [[ -f $dir/den-ddns.service ]]; then den_svc_stop den-ddns.service || return 1; fi
        rm -f "$dir/den-ddns.service" "$dir/den-ddns.timer" && den_svc_daemon_reload || return 1
    fi
}
