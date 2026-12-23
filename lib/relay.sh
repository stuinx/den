#!/usr/bin/env bash

_den_relay_check() {
    den_state_validate "$1" && jq -e '.role=="relay"' "$1" >/dev/null
}

den_relay_ipv6_set() { _den_ipv6_set relay "$@"; }
den_relay_ipv6_status() { _den_ipv6_status relay "$@"; }

den_relay_build_state() {
    case ${1:-auto} in auto|nft|xray) ;; *) return 1 ;; esac
    jq -n --arg engine "${1:-auto}" '{schemaVersion:1,role:"relay",relay:{$engine,forwards:[]}}'
}

_den_relay_edit() (
    local state=$1 out=$2 tmp
    shift 2
    _den_relay_check "$state" && [[ ! $state -ef $out ]] || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-relay.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -e "$@" "$state" > "$tmp" && _den_relay_check "$tmp" && den_atomic_write_file "$out" "$tmp" 0600
)

den_relay_forward_add() {
    (( $# >= 6 && $# <= 8 )) || return 1
    local proto=tcp public=$3
    if (( $# >= 7 )); then proto=${6:-tcp}; fi
    if (( $# == 8 )); then public=${7:-$3}; fi
    _den_relay_edit "$1" "${!#}" --arg name "$2" --arg lp "$3" --arg targetHost "$4" --arg tp "$5" \
        --arg proto "$proto" --arg pp "$public" '
        def number: if test("\\A[0-9]+\\z") then tonumber else error("invalid port") end;
        .relay.forwards += [{$name,$proto,$targetHost,listenPort:($lp|number),publicPort:($pp|number),targetPort:($tp|number)}]'
}

den_relay_forward_del() {
    _den_relay_edit "$1" "$3" --arg name "$2" 'select(any(.relay.forwards[];.name==$name)) |
        .relay.forwards |= map(select(.name!=$name))'
}

den_relay_forward_list() {
    _den_relay_check "$1" && jq -r '.relay.forwards[] |
        [.name,.proto,.listenPort,.publicPort,.targetHost,.targetPort]|join("|")' "$1"
}

den_relay_probe_nft() (
    local nft=${DEN_NFT_BIN:-nft} probe ip=/proc/sys/net/ipv4/ip_forward
    if [[ -n ${DEN_RELAY_NFT_PROBE_CMD:-} ]]; then "$DEN_RELAY_NFT_PROBE_CMD"; return; fi
    [[ $(uname -s) == Linux ]] || { echo 'requires Linux'; return 1; }
    command -v "$nft" >/dev/null || { echo 'missing nft'; return 1; }
    [[ -w $ip || $(cat "$ip" 2>/dev/null) == 1 ]] || { echo 'ip_forward unavailable'; return 1; }
    "$nft" list tables >/dev/null 2>&1 || { echo 'cannot list tables'; return 1; }
    probe=$(mktemp "${TMPDIR:-/tmp}/den-nat.XXXXXXXX") || return 1
    trap 'rm -f "$probe"' EXIT
    cat > "$probe" <<EOF || return 1
table inet den_relay_probe_$$ {
 chain pre { type nat hook prerouting priority dstnat; policy accept;
  meta nfproto ipv4 tcp dport 443 dnat ip to 192.0.2.1:443
 }
 chain post { type nat hook postrouting priority srcnat; policy accept;
  meta nfproto ipv4 masquerade
 }
}
EOF
    "$nft" -c -f "$probe" >/dev/null 2>&1 || { echo 'NAT unavailable'; return 1; }
)

den_relay_resolve_engine() {
    local engine reason
    _den_relay_check "$1" || return 1
    engine=$(jq -r .relay.engine "$1") || return 1
    if [[ $engine == nft ]] && jq -e '.relay|.rproxyS.enabled and .forwards==[]' "$1" >/dev/null; then
        echo 'nft|explicit'
    elif [[ $engine == xray ]]; then echo 'xray|explicit'
    elif reason=$(den_relay_probe_nft 2>&1); then
        if [[ $engine == nft ]]; then echo 'nft|explicit'; else echo 'nft|auto'; fi
    else
        reason=$(den_redact "${reason:-nft unavailable}" | sed -n '1p')
        if [[ $engine == nft ]]; then den_log_error "$reason"; return 1; fi
        printf 'xray|%s\n' "$reason"
    fi
}

den_relay_is_ipv4() {
    local n
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    for n in ${1//./ }; do [[ $n != 0?* && $n -le 255 ]] || return 1; done
}

den_relay_resolve_ipv4() {
    local host=$1 method raw ip ips
    if den_relay_is_ipv4 "$host"; then printf '%s\n' "$host"; return; fi
    [[ $host =~ ^[a-zA-Z0-9.-]+$ && $host =~ [a-zA-Z] && $host != -* ]] || return 1
    for method in custom getent dig nslookup; do
        case $method in
            custom)
                [[ -n ${DEN_RELAY_RESOLVE_CMD:-} ]] || continue
                raw=$("$DEN_RELAY_RESOLVE_CMD" "$host" 2>/dev/null) || return 1 ;;
            getent) raw=$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}') || continue ;;
            dig) raw=$(dig +short A "$host" 2>/dev/null) || continue ;;
            nslookup) raw=$(nslookup "$host" 2>/dev/null | awk '/^Name:/ {found=1} found && /^Address/ {print $NF}') || continue ;;
        esac
        ips=$(while read -r ip; do if den_relay_is_ipv4 "$ip"; then echo "$ip"; fi; done <<< "$raw" | LC_ALL=C sort -u) || return 1
        if [[ -n $ips ]]; then printf '%s\n' "$ips"; return 0; fi
        if [[ $method == custom ]]; then return 1; fi
    done
    return 1
}

_den_relay_cache() {
    local state=$1 old=$2 name host ips ip
    jq -r '.relay.forwards[]|[.name,.targetHost]|@tsv' "$state" |
    while IFS=$'\t' read -r name host; do
        if [[ $host == *:* ]] || den_relay_is_ipv4 "$host"; then continue; fi
        if ! ips=$(den_relay_resolve_ipv4 "$host" | paste -sd, -); then
            ips=''
            if [[ -f $old ]]; then
                ips=$(awk -F '\t' -v n="$name" -v h="$host" '$1==n && $2==h {print $3;exit}' "$old") || return 1
            fi
            [[ $ips =~ ^[0-9.]+(,[0-9.]+)*$ ]] || { den_log_error "$host 解析失败且无可用缓存"; return 1; }
            for ip in ${ips//,/ }; do den_relay_is_ipv4 "$ip" || return 1; done
            den_log_warn "$host 解析失败，沿用旧地址"
        fi
        printf '%s\t%s\t%s\n' "$name" "$host" "$ips"
    done | LC_ALL=C sort
}

_den_relay_nft_rules() {
    jq -r --rawfile cache "$2" '
        ($cache|split("\n")|map(select(length>0)|split("\t")|{key:.[0],value:(.[2]|split(",")[0])})|from_entries) as $ips |
        [.relay.forwards[] | . as $f | .proto|split(",")[] |
        {p:.,lp:$f.listenPort,ip:(if $f.targetHost|contains(":") then $f.targetHost
                                 else $ips[$f.name]//$f.targetHost end),tp:$f.targetPort}] as $rules |
        def prerouting:
            if .ip|contains(":") then "  meta nfproto ipv6 \(.p) dport \(.lp) dnat ip6 to [\(.ip)]:\(.tp)"
            else "  meta nfproto ipv4 \(.p) dport \(.lp) dnat ip to \(.ip):\(.tp)" end;
        def postrouting:
            (if .ip|contains(":") then "meta nfproto ipv6 ct status dnat ip6"
             else "meta nfproto ipv4 ct status dnat ip" end) as $prefix |
            "  \($prefix) daddr \(.ip) \(.p) dport \(.tp) masquerade";
        "table inet den_relay {}","flush table inet den_relay","table inet den_relay {",
        " chain prerouting {","  type nat hook prerouting priority dstnat; policy accept;",
        ($rules[]|prerouting),
        " }"," chain postrouting {","  type nat hook postrouting priority srcnat; policy accept;",
        ($rules|unique_by([.ip,.p,.tp])[]|postrouting),
        " }","}"' "$1"
}

_den_relay_units() {
    local unit mode name=den-relay-nft den=${DEN_BIN:-/usr/local/bin/den}
    [[ $den =~ ^/[a-zA-Z0-9_./+-]+$ ]] || return 1
    if [[ $DEN_INIT == systemd ]]; then
        unit=$name.service; mode=0644
        cat > "$stage/$unit" <<EOF || return 1
[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$script start
ExecStop=$script stop
[Install]
WantedBy=multi-user.target
EOF
        if [[ $domains == true ]]; then
            cat > "$stage/den-relay-dns.service" <<EOF || return 1
[Unit]
After=den-relay-nft.service
[Service]
Type=oneshot
ExecStart=$den forward refresh
EOF
            cat > "$stage/den-relay-dns.timer" <<EOF || return 1
[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
            chmod 0644 "$stage/den-relay-dns.service" "$stage/den-relay-dns.timer" || return 1
            printf '%s|%s/%s|0644\n' den-relay-dns.service "$units" den-relay-dns.service \
                den-relay-dns.timer "$units" den-relay-dns.timer >> "$manifest" || return 1
        fi
    else
        unit=$name; mode=0755
        cat > "$stage/$unit" <<EOF || return 1
#!/sbin/openrc-run
depend() { need net; }
start() { "$script" start; }
stop() { "$script" stop; }
EOF
        if [[ $domains == true ]]; then
            printf '*/5 * * * * %s forward refresh >/dev/null 2>&1\n' "$den" > "$stage/relay-dns.cron" &&
                printf 'relay-dns.cron|%s/relay-dns.cron|0600\n' "$DEN_ETC_DIR" >> "$manifest" || return 1
        fi
    fi
    chmod "$mode" "$stage/$unit" && printf '%s|%s/%s|%s\n' "$unit" "$units" "$unit" "$mode" >> "$manifest"
}

den_relay_render() (
    local state=$1 stage=$2 manifest=$3 resolved engine domains units refresh_cache=${4:-}
    local runtime=${DEN_RELAY_RUNTIME_FILE:-$DEN_ETC_DIR/relay-runtime.json}
    local cache=${DEN_RELAY_DNS_CACHE:-$DEN_ETC_DIR/relay-dns-cache.tsv}
    local conf=${DEN_RELAY_NFT_CONF:-$DEN_ETC_DIR/nft-relay.conf} nft=${DEN_NFT_BIN:-nft}
    local script=${DEN_RELAY_NFT_SCRIPT:-$DEN_ETC_DIR/relay-nft.sh}
    local xc=${DEN_RELAY_XRAY_CONF:-$DEN_ETC_DIR/xray-relay.json}
    umask 077
    case ${DEN_INIT:-} in
        systemd) units=${DEN_RELAY_UNIT_DIR_SYSTEMD:-/etc/systemd/system} ;;
        openrc) units=${DEN_RELAY_UNIT_DIR_OPENRC:-/etc/init.d} ;;
        *) return 1 ;;
    esac
    resolved=$(den_relay_resolve_engine "$state") || return 1
    engine=${resolved%%|*}
    jq --arg effectiveEngine "$engine" --arg reason "${resolved#*|}" '.relay |
        (.rproxyS.enabled==true) as $on |
        {rproxyS:$on,needXray:($effectiveEngine=="xray" or $on),
         needNft:($effectiveEngine=="nft" and (.forwards!=[] or ($on|not))),
         configuredEngine:.engine,$effectiveEngine,$reason,
         hasDomains:any(.forwards[];.targetHost|test("[a-zA-Z]") and (contains(":")|not))}' \
        "$state" > "$stage/relay-runtime.json" || return 1
    domains=$(jq -r .hasDomains "$stage/relay-runtime.json") || return 1
    den_render_bbr > "$stage/99-den-relay.conf" && chmod 0644 "$stage/99-den-relay.conf" || return 1
    cat > "$manifest" <<EOF || return 1
relay-runtime.json|$runtime|0600
99-den-relay.conf|${DEN_RELAY_SYSCTL_CONF:-/etc/sysctl.d/99-den-relay.conf}|0644
EOF
    if jq -e .needXray "$stage/relay-runtime.json" >/dev/null; then
        jq --arg engine "$engine" '
            .relay | .rproxyS as $r | (if .ipv6 then "::" else "0.0.0.0" end) as $listen |
            {inbounds:[.forwards[]|select($engine=="xray")|{tag:("fwd-"+.name),listen:$listen,port:.listenPort,
             protocol:"dokodemo-door",settings:{address:.targetHost,port:.targetPort,network:.proto}}],
             outbounds:[{protocol:"freedom"}]} |
            if $r.enabled then
              .inbounds += [{tag:"rps-tunnel",listen:$listen,port:$r.listenPort,protocol:"vless",
                settings:{decryption:"none",clients:[{id:$r.uuid,reverse:{tag:"portal"}}]},
                streamSettings:({network:"tcp",security:$r.security,
                  sockopt:{tcpNoDelay:true,tcpKeepAliveInterval:15,tcpKeepAliveIdle:60}} +
                  (if $r.security=="tls" then {tlsSettings:{minVersion:"1.2",certificates:[
                    {certificateFile:$r.cert.certFile,keyFile:$r.cert.keyFile}]}} else {} end))}] |
              .inbounds += [$r.mappings[] | {tag:("rps-map-"+.name),listen:$listen,port:.extPort,
                protocol:"dokodemo-door",settings:{address:"127.0.0.1",port:.extPort,network:.proto}}] |
              if $r.mappings!=[] then .routing.rules=[{type:"field",
                inboundTag:[$r.mappings[]|"rps-map-"+.name],outboundTag:"portal"}] else . end
            else . end' "$state" > "$stage/xray-relay.json" &&
            chmod 0600 "$stage/xray-relay.json" &&
            printf 'xray-relay.json|%s|0600\n' "$xc" >> "$manifest" &&
            _den_xray_unit "$stage" "$manifest" "$xc" "$units" || return 1
    fi
    jq -e .needNft "$stage/relay-runtime.json" >/dev/null || return 0
    [[ $script =~ ^/[a-zA-Z0-9_./+-]+$ && $conf =~ ^/[a-zA-Z0-9_./+-]+$ && $nft =~ ^[a-zA-Z0-9_./+-]+$ ]] || return 1
    if [[ -n ${refresh_cache:-} ]]; then
        cat "$refresh_cache" > "$stage/relay-dns-cache.tsv" || return 1
    else
        _den_relay_cache "$state" "$cache" > "$stage/relay-dns-cache.tsv" || return 1
    fi
    _den_relay_nft_rules "$state" "$stage/relay-dns-cache.tsv" > "$stage/nft-relay.conf" || return 1
    echo 'net.ipv4.ip_forward=1' >> "$stage/99-den-relay.conf" || return 1
    local forward6=''
    if jq -e '.relay | .ipv6==true or any(.forwards[];.targetHost|contains(":"))' "$state" >/dev/null; then
        echo 'net.ipv6.conf.all.forwarding=1' >> "$stage/99-den-relay.conf" || return 1
        forward6=$'        (echo 1 > /proc/sys/net/ipv6/conf/all/forwarding) 2>/dev/null || echo "[WARN] 无法启用 IPv6 forwarding" >&2\n'
    fi
    cat > "$stage/relay-nft.sh" <<EOF || return 1
#!/bin/sh
set -eu
case "\$1" in
    start)
        echo 1 > /proc/sys/net/ipv4/ip_forward || exit 1
${forward6}        $nft -f "$conf"
        ;;
    stop) if $nft list table inet den_relay >/dev/null 2>&1; then $nft delete table inet den_relay; fi ;;
    *) exit 2 ;;
esac
EOF
    chmod 0755 "$stage/relay-nft.sh" && chmod 0644 "$stage/nft-relay.conf" || return 1
    cat >> "$manifest" <<EOF || return 1
relay-dns-cache.tsv|$cache|0600
nft-relay.conf|$conf|0644
relay-nft.sh|$script|0755
EOF
    _den_relay_units
)

den_relay_validate() {
    local stage=$2 conf=$2/nft-relay.conf engine
    _den_relay_check "$1" || return 1
    engine=$(jq -ser --slurpfile state "$1" 'select(length==1) | .[0] |
        select(.rproxyS==($state[0].relay.rproxyS.enabled==true) and
        .needNft==(.effectiveEngine=="nft" and ($state[0].relay.forwards!=[] or (.rproxyS|not))) and
        .needXray==(.effectiveEngine=="xray" or .rproxyS) and .configuredEngine==$state[0].relay.engine and
        .hasDomains==any($state[0].relay.forwards[];.targetHost|test("[a-zA-Z]") and (contains(":")|not)) and
        (.reason|type=="string") and (.configuredEngine=="auto" or .configuredEngine==.effectiveEngine)) |
        .effectiveEngine' "$stage/relay-runtime.json") || return 1
    [[ $engine == nft || $engine == xray ]] || return 1
    if jq -e .needNft "$stage/relay-runtime.json" >/dev/null; then
        grep -Fq 'table inet den_relay' "$conf" && ! grep -Eq 'flush[[:space:]]+ruleset' "$conf" &&
            "${DEN_NFT_BIN:-nft}" -c -f "$conf" || return 1
    fi
    if jq -e .needXray "$stage/relay-runtime.json" >/dev/null; then
        _den_xray_test_staged "$stage/xray-relay.json" "$stage/rproxy" || return 1
    fi
}

den_relay_forward_refresh() (
    local state=$1 tmp locked=0 refresh_cache failed=0
    local runtime=${DEN_RELAY_RUNTIME_FILE:-$DEN_ETC_DIR/relay-runtime.json}
    local cache=${DEN_RELAY_DNS_CACHE:-$DEN_ETC_DIR/relay-dns-cache.tsv}
    local conf=${DEN_RELAY_NFT_CONF:-$DEN_ETC_DIR/nft-relay.conf}
    umask 077
    _den_relay_check "$state" || return 1
    jq -e '.effectiveEngine=="nft" and .hasDomains==true' "$runtime" >/dev/null || return 0
    jq -e 'any(.relay.forwards[];.targetHost|test("[a-zA-Z]") and (contains(":")|not))' "$state" >/dev/null || return 0
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/den-refresh.XXXXXXXX") || return 1
    trap 'if [[ $locked == 1 ]]; then den_txn_unlock; fi; if [[ $failed == 0 ]]; then rm -rf "$tmp"; fi' EXIT
    refresh_cache=$tmp/new
    cat "$state" > "$tmp/base" || return 1
    if [[ -f $cache ]]; then cat "$cache" > "$tmp/old" || return 1; fi
    _den_relay_cache "$tmp/base" "$tmp/old" > "$refresh_cache" || return 1
    if cmp -s "$refresh_cache" "$tmp/old"; then return 0; fi
    den_txn_lock || return 1
    locked=1
    [[ ! -e $DEN_TXN_JOURNAL ]] && cmp -s "$state" "$tmp/base" &&
        jq -e '.effectiveEngine=="nft" and .hasDomains==true' "$runtime" >/dev/null || return 1
    if [[ -e $cache || -e $tmp/old ]]; then cmp -s "$cache" "$tmp/old" || return 1; fi
    den_relay_render "$state" "$tmp" "$tmp/manifest" "$refresh_cache" &&
        jq -e '.effectiveEngine=="nft"' "$tmp/relay-runtime.json" >/dev/null &&
        den_relay_validate "$state" "$tmp" "$tmp/manifest" || return 1
    cat "$conf" > "$tmp/previous" && den_atomic_write_file "$conf" "$tmp/nft-relay.conf" 0644 || return 1
    if den_atomic_write_file "$cache" "$refresh_cache" 0600 && "${DEN_NFT_BIN:-nft}" -f "$conf"; then return 0; fi
    den_atomic_write_file "$conf" "$tmp/previous" 0644 || failed=1
    if [[ -f $tmp/old ]]; then den_atomic_write_file "$cache" "$tmp/old" 0600 || failed=1
    else rm -f "$cache" || failed=1; fi
    [[ $failed == 0 ]] || den_log_error "回滚失败，备份保留在 $tmp"
    return 1
)

den_relay_rproxy_enable() {
    (( $# >= 4 && $# <= 8 )) || return 1
    local out=${!#} ep domain='' port dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}
    set -- "${@:1:$#-1}"
    if [[ $2 =~ ^[0-9]+$ ]]; then port=$2
    else
        ep=$(den_server_parse_endpoint "$2") || return 1
        domain=${ep%|*}
        port=${ep#*|}
    fi
    [[ ${7:-$port} =~ ^[0-9]+$ ]] || return 1
    _den_relay_edit "$1" "$out" --arg domain "$domain" --arg lp "$port" --arg pp "${7:-$port}" \
        --arg uuid "$3" --arg security "${4:-tls}" --arg certFile "${5:-$dir/rproxy-fullchain.pem}" \
        --arg keyFile "${6:-$dir/rproxy-privkey.pem}" '
        .relay.rproxyS |= ({enabled:true,listenPort:($lp|tonumber),publicPort:($pp|tonumber),
            $uuid,$security,mappings:(.mappings//[])} +
            (if $domain=="" then {} else {$domain} end) +
            (if $security=="tls" then {cert:{$certFile,$keyFile}} else {} end))'
}

den_relay_rproxy_disable() { _den_relay_edit "$1" "$2" '.relay.rproxyS.enabled=false'; }

den_relay_rproxy_add() {
    (( $# >= 4 && $# <= 6 )) && [[ $3 =~ ^[0-9]+$ ]] || return 1
    local out=${!#}
    set -- "${@:1:$#-1}"
    _den_relay_edit "$1" "$out" --arg name "$2" --arg p "$3" --arg proto "${4:-tcp}" --arg tag "${5:-$2}" '
        select(.relay.rproxyS.enabled) | .relay.rproxyS.mappings += [{$name,$proto,$tag,extPort:($p|tonumber)}]'
}

den_relay_rproxy_del() {
    _den_relay_edit "$1" "$3" --arg n "$2" 'select(.relay.rproxyS.enabled and any(.relay.rproxyS.mappings[];.name==$n)) |
        .relay.rproxyS.mappings |= map(select(.name!=$n))'
}

den_relay_rproxy_list() {
    _den_relay_check "$1" && jq -r '.relay.rproxyS|select(.enabled)|.mappings[]|[.name,.proto,.extPort,.tag]|join("|")' "$1"
}

den_relay_rproxy_show() {
    _den_relay_check "$1" && jq -er '.relay.rproxyS|select(.enabled)|
        "Domain: \(.domain//"-")\nListenPort: \(.listenPort)\nPublicPort: \(.publicPort)\nSecurity: \(.security)\nUUID: \(.uuid)"' "$1" &&
        den_relay_rproxy_list "$1"
}
