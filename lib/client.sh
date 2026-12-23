#!/usr/bin/env bash

den_client_check_tproxy() (
    local nft=${DEN_NFT_BIN:-nft} ip=${DEN_IP_BIN:-ip} mod probe
    command -v "$nft" >/dev/null || { den_log_error '缺少 nftables (nft)'; return 1; }
    command -v "$ip" >/dev/null || { den_log_error '缺少 iproute2 (ip)'; return 1; }
    if [[ -n ${DEN_TPROXY_PROBE_CMD:-} ]]; then
        "$DEN_TPROXY_PROBE_CMD" || { den_log_error 'TPROXY 探测失败'; return 1; }
        return 0
    fi
    [[ $(uname -s) == Linux ]] || { den_log_error 'TPROXY 需要 Linux'; return 1; }
    for mod in nft_tproxy nf_tproxy_ipv4; do
        grep -q "^$mod " /proc/modules 2>/dev/null || modprobe -n "$mod" >/dev/null 2>&1 ||
            { den_log_error "缺少 TPROXY 模块 $mod"; return 1; }
    done
    probe=$(mktemp "${TMPDIR:-/tmp}/den-probe.XXXXXXXX") || { den_log_error '无法创建 nft 探测文件'; return 1; }
    trap 'rm -f "$probe"' EXIT
    cat > "$probe" <<EOF || return 1
table inet den_probe_$$ {
 chain pre {
  type filter hook prerouting priority mangle; policy accept;
  meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to :12345
 }
}
EOF
    "$nft" -c -f "$probe" || { den_log_error 'nft TCP/UDP TPROXY 不可用'; return 1; }
    "$ip" rule show >/dev/null || { den_log_error 'ip rule 不可用'; return 1; }
)

den_client_url_decode() {
    local rest=$1 hex result='' byte LC_ALL=C
    while [[ $rest == *%* ]]; do
        result=$result${rest%%\%*}
        rest=${rest#*%}
        hex=${rest:0:2}
        [[ $hex =~ ^[[:xdigit:]]{2}$ && $hex != 00 ]] || return 1
        printf -v byte '%b' "\\x$hex"
        result=$result$byte
        rest=${rest:2}
    done
    [[ $result$rest != *[[:cntrl:]]* ]] || return 1
    printf '%s\n' "$result$rest"
}

den_client_build_node() {
    local ep domain sni LC_ALL=C doh
    case $1 in direct|block|rproxy-bridge|fwd0|socks-dns) return 1 ;; esac
    case ${6-true} in true|1) doh=true ;; false|0) doh=false ;; *) return 1 ;; esac
    ep=$(den_server_parse_endpoint "$2") || return 1
    domain=${ep%|*}
    sni=${5:-$domain}
    [[ $sni != *:* && $1 =~ ^[a-zA-Z0-9_-]+$ &&
       $3 =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ &&
       $4 == /* && $4 != *[[:space:][:cntrl:]]* ]] || return 1
    den_server_parse_endpoint "$sni" >/dev/null || return 1
    jq -cn --argjson doh "$doh" --arg tag "$1" --arg domain "$domain" --argjson port "${ep#*|}" \
        --arg uuid "$3" --arg path "$4" --arg sni "$sni" \
        '{tag:$tag,domain:$domain,port:$port,uuid:$uuid,path:$path,protocol:"vless",transport:"xhttp",tls:true,sni:$sni} | if $doh then . else .hasDoH=false end'
}

den_client_parse_vless_uri() {
    local uri=${2%%#*} auth query item key value path='' sni='' type='' security='' encryption=none seen='|'
    [[ $uri == vless://*@*\?* ]] || return 1
    auth=${uri%%\?*}
    auth=${auth#vless://}
    query=${uri#*\?}
    while [[ -n $query ]]; do
        item=${query%%&*}
        if [[ $query == *'&'* ]]; then query=${query#*&}; else query=''; fi
        key=${item%%=*}
        case $key in type|security|encryption|path|sni) ;; *) continue ;; esac
        [[ $item == *=* && $seen != *"|$key|"* ]] || return 1
        seen="$seen$key|"
        value=$(den_client_url_decode "${item#*=}") || return 1
        case $key in
            type) type=$value ;;
            security) security=$value ;;
            encryption) encryption=$value ;;
            path) path=$value ;;
            sni) sni=$value ;;
        esac
    done
    [[ $type == xhttp && $security == tls && $encryption == none && -n $path ]] || return 1
    den_client_build_node "$1" "${auth#*@}" "${auth%%@*}" "$path" "${4:-$sni}" "${3-true}"
}

_den_client_check() {
    den_state_validate "$1" && jq -e '
        .role=="client" and (.client |
        (.lanInterface|test("\\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\\z")) and
        all(.nodes[]; .tag!="direct" and .tag!="block" and
            (.domain,.sni | length<=253 and test("\\A[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\\z")) and
            (.path|test("[[:cntrl:]]")|not)))' "$1" >/dev/null
}

den_client_build_state() (
    local tmp
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-client.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -n --arg iface "$1" --arg cidr "$2" --arg dns "$3" --argjson node "${4:-null}" '
        {schemaVersion:1,role:"client",client:{lanInterface:$iface,lanCidr:$cidr,
        chinaDns:($dns|split(",")),nodes:(if $node==null then [] else [$node] end),
        primaryTag:($node.tag // "")}}' > "$tmp" && _den_client_check "$tmp" && cat "$tmp"
)

_den_client_edit() (
    local state=$1 out=$2 tmp
    shift 2
    _den_client_check "$state" && [[ ! $state -ef $out ]] || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-edit.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -e "$@" < "$state" > "$tmp" && _den_client_check "$tmp" && den_atomic_write_file "$out" "$tmp" 0600
)

den_client_node_add() {
    [[ ${4:-0} == 0 || ${4:-0} == 1 ]] || return 1
    _den_client_edit "$1" "$3" --argjson node "$2" --arg primary "${4:-0}" '
        .client |= (if .nodes==[] or $primary=="1" then .primaryTag=$node.tag else . end |
        .nodes += [$node])'
}

den_client_node_del() {
    local replacement=''
    [[ $# == 3 || $# == 4 ]] || return 1
    if [[ $# == 4 ]]; then replacement=$3; fi
    _den_client_edit "$1" "${!#}" --arg tag "$2" --arg new "$replacement" '
        select(any(.client.nodes[]; .tag==$tag)) |
        .client |= (.nodes |= map(select(.tag!=$tag)) |
        if .nodes==[] then .primaryTag="" elif .primaryTag==$tag then .primaryTag=$new else . end)'
}

den_client_node_select() {
    _den_client_edit "$1" "$3" --arg tag "$2" '
        select(any(.client.nodes[]; .tag==$tag)) | .client.primaryTag=$tag'
}

den_client_node_list() {
    local tag flag domain port ep doh enabled
    _den_client_check "$1" || return 1
    jq -r '.client | .primaryTag as $p | .nodes[] |
        [.tag,(if .tag==$p then "*" else "" end),.domain,.port,(.hasDoH!=false)]|join("|")' "$1" |
    while IFS='|' read -r tag flag domain port enabled; do
        ep=$(den_format_endpoint "$domain" "$port") || return 1
        doh=-
        if [[ $enabled == true ]]; then doh=$(den_format_doh_url "$domain" "$port") || return 1; fi
        printf '%s|%s|%s|%s\n' "$tag" "$flag" "$ep" "$doh"
    done
}

den_client_node_ping() {
    local url seconds
    url=$(den_client_node_list "$1" | awk -F'|' -v tag="$2" '$1==tag {print $4}') || return 1
    [[ -n $url ]] || return 1
    if [[ $url == - ]]; then
        local domain port sni
        IFS='|' read -r domain port sni <<< "$(jq -r --arg t "$2" '.client.nodes[]|select(.tag==$t)|[.domain,.port,.sni]|join("|")' "$1")"
        if [[ -n ${DEN_CLIENT_PING_CMD:-} ]]; then
            "$DEN_CLIENT_PING_CMD" "tls://$domain:$port?sni=$sni"
            return
        fi
        seconds=$("${DEN_CURL_BIN:-curl}" -q -s --max-time 10 --connect-to "$sni:$port:$domain:$port" -o /dev/null -w '%{time_appconnect}' "https://$sni:$port/") || return 1
        LC_ALL=C awk -v s="$seconds" 'BEGIN {if (s+0<=0) exit 1; printf "%.1f ms\n",1000*s}'
    elif [[ -n ${DEN_CLIENT_PING_CMD:-} ]]; then
        "$DEN_CLIENT_PING_CMD" "$url"
    else
        seconds=$("${DEN_CURL_BIN:-curl}" -q -s --max-time 10 -o /dev/null -w '%{time_total}' "$url") || return 1
        LC_ALL=C awk -v s="$seconds" 'BEGIN {printf "%.1f ms\n",1000*s}'
    fi
}

den_client_adblock_enable() { _den_client_edit "$1" "$2" '.client.adblock.enabled=true'; }
den_client_adblock_disable() { _den_client_edit "$1" "$2" '.client.adblock.enabled=false'; }
den_client_ipv6_set() { _den_ipv6_set client "$@"; }
den_client_ipv6_status() { _den_ipv6_status client "$@"; }

den_client_ipv6_route_clear() {
    local ip=${DEN_IP_BIN:-ip} fw=${DEN_CLIENT_FWMARK:-0x1} table=${DEN_CLIENT_ROUTE_TABLE:-100} existing
    existing=$("$ip" -6 rule show fwmark "$fw" lookup "$table" 2>/dev/null || true)
    [[ -z $existing ]] || "$ip" -6 rule del fwmark "$fw" lookup "$table" 2>/dev/null || true
    "$ip" -6 route del local ::/0 dev lo table "$table" 2>/dev/null || true
}

_den_client_adblock_modify() {
    local state=$1 domain=$2 out=$3 list=$4 operation=$5 other=allow
    if [[ $list == allow ]]; then other=block; fi
    _den_client_edit "$state" "$out" --arg domain "$domain" --arg list "$list" \
        --arg other "$other" --arg operation "$operation" '
        ($domain|ascii_downcase) as $d |
        if $operation=="add" then
            if any(.client.adblock[$other][]?; ascii_downcase==$d) then error("域名已在另一份名单中")
            else .client.adblock |= ((. // {enabled:false}) |
                .[$list] = ([(.[$list][]?|ascii_downcase),$d]|unique)) end
        elif any(.client.adblock[$list][]?; ascii_downcase==$d) then
            .client.adblock[$list] |= map(select(ascii_downcase!=$d))
        else error("域名不在名单中") end'
}

den_client_adblock_allow() { _den_client_adblock_modify "$@" allow add; }
den_client_adblock_unallow() { _den_client_adblock_modify "$@" allow remove; }
den_client_adblock_block() { _den_client_adblock_modify "$@" block add; }
den_client_adblock_unblock() { _den_client_adblock_modify "$@" block remove; }

den_client_adblock_list() {
    _den_client_check "$1" && jq -r '.client.adblock | "allow:", .allow[]?, "block:", .block[]?' "$1"
}

den_client_adblock_status() {
    local rules=${DEN_RULES_DIR:-$DEN_ETC_DIR/rules}/adblock-list.txt info='规则文件缺失'
    _den_client_check "$1" || return 1
    if [[ -f $rules ]]; then info="规则文件 $(awk 'END {print NR+0}' "$rules") 行"; fi
    jq -r --arg info "$info" '.client.adblock |
        "去广告: \(if .enabled then "on" else "off" end) (\($info), allow \(.allow|length), block \(.block|length))"' "$1"
}

den_client_resolve_dns_mode() {
    _den_client_check "$1" || return 1
    jq -r '.client | .primaryTag as $tag |
        def standard($mode): [$mode,("https://"+.domain+(if .port==443 then "" else ":"+(.port|tostring) end)+"/dq"),.tag];
        if .nodes==[] then ["none","",""]
        elif any(.nodes[];.tag==$tag and .hasDoH!=false) then
            (.nodes[]|select(.tag==$tag)|standard("primary"))
        elif any(.nodes[];.hasDoH!=false) then
            (first(.nodes[]|select(.hasDoH!=false))|standard("borrowed"))
        else ["socks",(.fallbackDoh // "https://1.1.1.1/dns-query"),$tag] end | join("|")' "$1"
}

den_client_render() (
    local state=$1 stage=$2 manifest=$3 iface cidr primary doh='' value ipv6
    local xc=${DEN_CLIENT_XRAY_CONF:-$DEN_ETC_DIR/xray-client.json} mc=${DEN_CLIENT_MOSDNS_CONF:-$DEN_ETC_DIR/mosdns-client.yaml}
    local nc=${DEN_CLIENT_NFT_CONF:-$DEN_ETC_DIR/nft-tproxy.conf} route=${DEN_CLIENT_TPROXY_SCRIPT:-$DEN_ETC_DIR/tproxy-route.sh}
    local sys=${DEN_CLIENT_SYSCTL_CONF:-/etc/sysctl.d/99-den-client.conf} rules=${DEN_RULES_DIR:-$DEN_ETC_DIR/rules}
    local port=${DEN_CLIENT_TPROXY_PORT:-12345} fw=${DEN_CLIENT_FWMARK:-0x1} table=${DEN_CLIENT_ROUTE_TABLE:-100}
    local mark=${DEN_CLIENT_XRAY_MARK:-255} listen=${DEN_CLIENT_MOSDNS_LISTEN:-} lan_ip=''
    local nft=${DEN_NFT_BIN:-nft} ip=${DEN_IP_BIN:-ip} xray=${DEN_XRAY_BIN:-xray} mos=${DEN_MOSDNS_BIN:-mosdns}
    local units suffix mode name unit bin args server
    local wireguard=false wg_if wg_net wg_info
    local flowtable cake bandwidth qdisc=fq tc=${DEN_TC_BIN:-tc}
    local adblock=false allow_file=${DEN_CLIENT_ADBLOCK_ALLOW_FILE:-$DEN_ETC_DIR/adblock-allow.txt}
    local block_file=${DEN_CLIENT_ADBLOCK_BLOCK_FILE:-$DEN_ETC_DIR/adblock-block.txt}
    umask 077
    _den_client_check "$state" || return 1
    ipv6=$(jq -r '.client.ipv6' "$state") || return 1
    flowtable=$(jq -r '.client.perf.flowtable==true' "$state") || return 1
    cake=$(jq -r '.client.perf.cake==true' "$state") || return 1
    if [[ $cake == true ]]; then
        [[ $tc =~ ^[a-zA-Z0-9_./+-]+$ ]] || return 1
        bandwidth=$(jq -r '.client.perf.cakeBandwidth // ""' "$state") || return 1
        if [[ -n $bandwidth ]]; then bandwidth=" bandwidth $bandwidth"; fi
        qdisc=cake
    fi
    case ${DEN_INIT:-} in
        systemd) units=${DEN_CLIENT_UNIT_DIR_SYSTEMD:-/etc/systemd/system}; suffix=.service; mode=0644 ;;
        openrc) units=${DEN_CLIENT_UNIT_DIR_OPENRC:-/etc/init.d}; suffix=''; mode=0755 ;;
        *) return 1 ;;
    esac
    for value in "$xc" "$mc" "$nc" "$route" "$sys" "$rules" "$units" "$nft" "$ip" "$xray" "$mos"; do
        [[ $value =~ ^[a-zA-Z0-9_./+-]+$ ]] || return 1
    done
    if jq -e '.client.adblock.enabled==true' "$state" >/dev/null; then
        adblock=true
        [[ $allow_file != "$block_file" ]] || return 1
        for value in "$allow_file" "$block_file"; do
            [[ $value =~ ^/[a-zA-Z0-9_./+-]+$ ]] || return 1
        done
        jq -r '[
            .client.adblock.allow[]?, (.client.nodes[] | .domain,.sni),
            .client.rproxyC.serverHost, .client.rproxyC.sni, .client.fwd0.domain, .client.fwd0.publicHost,
            (.client.fallbackDoh? | strings | capture("^https://(?<host>[^/:?]+)").host), .ddns.domain
        ] | map(strings | select(length<=253 and test("[a-zA-Z]") and
            (split(".") | all(.[]; test("\\A[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\z"))))
            | ascii_downcase) | unique[]' \
            "$state" > "$stage/adblock-allow.txt" || return 1
        jq -r '[.client.adblock.block[]? | ascii_downcase] | unique[]' "$state" > "$stage/adblock-block.txt" || return 1
        chmod 0644 "$stage/adblock-allow.txt" "$stage/adblock-block.txt" || return 1
    fi
    for value in "$mark" "$fw"; do
        [[ $value =~ ^(0[xX][[:xdigit:]]{1,8}|[1-9][0-9]{0,9})$ ]] && (( value > 0 && value <= 4294967295 )) || return 1
    done
    iface=$(jq -r .client.lanInterface "$state") || return 1
    cidr=$(jq -r .client.lanCidr "$state") || return 1
    if jq -e '.client.wireguard.enabled==true' "$state" >/dev/null; then
        wireguard=true
        wg_if=$(jq -er '.client.wireguard.interface' "$state") || return 1
        wg_info=$(jq -er '.client.wireguard.subnetCidr' "$state") &&
            wg_info=$(den_wg_subnet_info "$wg_info") || return 1
        wg_net=${wg_info%%|*}
        if [[ -z $listen ]]; then listen=0.0.0.0:53; fi
        jq -e --arg p "$port" --arg s "${DEN_CLIENT_SOCKS_DNS_PORT:-10808}" '
            .client.wireguard.listenPort | tostring | .!=$p and .!=$s' "$state" >/dev/null || return 1
    fi
    if [[ -z $listen ]]; then
        lan_ip=$("$ip" -4 -o addr show dev "$iface" scope global 2>/dev/null | awk 'NR==1 {sub(/\/.*/, "", $4); print $4}') || lan_ip=''
        if [[ $lan_ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            listen="$lan_ip:53"
        else
            listen=0.0.0.0:53
        fi
    fi
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 && $table =~ ^[1-9][0-9]{0,8}$ &&
       $listen =~ ^[a-zA-Z0-9.:_-]+:[0-9]+$ ]] && (( mark != fw && (table < 253 || table > 255) )) || return 1
    jq -e --argjson p "$port" --arg s "${DEN_CLIENT_SOCKS_DNS_PORT:-10808}" '
        .client.fwd0 | .enabled!=true or (.listenPort!=$p and (.listenPort|tostring)!=$s)' "$state" >/dev/null || return 1
    primary=$(den_state_get_primary_node "$state") || return 1
    local dns_mode result sp=0 st='' i=0 source
    result=$(den_client_resolve_dns_mode "$state") || return 1
    IFS='|' read -r dns_mode doh source <<< "$result"
    if [[ $dns_mode == socks ]]; then
        sp=${DEN_CLIENT_SOCKS_DNS_PORT:-10808}
        [[ $sp =~ ^[1-9][0-9]{0,4}$ && $sp -le 65535 && $sp != "$port" ]] || return 1
        st=socks-dns
        while jq -e --arg t "$st" 'any(.client.nodes[];.tag==$t)' "$state" >/dev/null; do
            st=den-socks-dns
            if (( i )); then st=${st}_$i; fi
            i=$((i+1))
        done
    fi
    jq --arg st "$st" --argjson sp "$sp" --argjson port "$port" --argjson mark "$((mark))" '
        .client | [.nodes[].tag] as $taken |
        def unique_tag($base):
            def pick($n): (if $n==0 then $base else "den-"+$base+"_"+($n|tostring) end) as $t |
                if ($taken|index($t))==null then $t else pick($n+1) end;
            pick(0);
        def node_outbound($n):
            {tag:$n.tag,protocol:"vless",settings:{vnext:[{address:$n.domain,port:$n.port,
             users:[{id:$n.uuid,encryption:"none"}]}]},streamSettings:{network:"xhttp",
             security:"tls",tlsSettings:{serverName:$n.sni},xhttpSettings:{path:$n.path},sockopt:{mark:$mark}}};
        .rproxyC as $r | .fwd0 as $f | .primaryTag as $pt |
        ([(.nodes[]|select(.tag==$pt)), (.nodes[]|select(.tag!=$pt))]) as $ordered |
        ($ordered|length) as $nc |
        unique_tag("proxy-failover") as $bal |
        (if $nc==0 then {outboundTag:"block"}
         elif $nc==1 then {outboundTag:$ordered[0].tag}
         else {balancerTag:$bal} end) as $route_target |
        ({inbounds:[{listen:(if .ipv6 then "::" else "0.0.0.0" end),port:$port,protocol:"dokodemo-door",
           settings:{network:"tcp,udp",followRedirect:true},
           sniffing:{enabled:true,destOverride:["http","tls","quic"],routeOnly:true},
           streamSettings:{sockopt:{tproxy:"tproxy"}}}],
          outbounds:([$ordered[]|node_outbound(.)]+[{tag:"direct",protocol:"freedom",streamSettings:{sockopt:{mark:$mark}}} +
           (if $f.enabled then {settings:{finalRules:[{ip:["127.0.0.0/8","::1/128"],action:"block"},{action:"allow"}]}} else {} end),
           {tag:"block",protocol:"blackhole"}]),
          routing:({domainStrategy:"IPIfNonMatch",rules:[
           {type:"field",ip:["geoip:private"],outboundTag:"direct"},
           {type:"field",domain:["geosite:cn"],outboundTag:"direct"},
           {type:"field",ip:["geoip:cn"],outboundTag:"direct"},
           ({type:"field",network:"tcp,udp"} + $route_target)]} +
           (if $nc>=2 then {balancers:[{tag:$bal,
             selector:(if $nc==2 then [$ordered[0].tag] else [$ordered[].tag] end),
             strategy:{type:"leastPing"},
             fallbackTag:(if $nc==2 then $ordered[1].tag else $ordered[0].tag end)}]}
            else {} end))} +
         (if $nc>=2 then {observatory:{subjectSelector:[$ordered[].tag],
            probeURL:"https://www.gstatic.com/generate_204",probeInterval:"30s",enableConcurrency:true}}
          else {} end)) |
        if $f.enabled then
          .inbounds += [{tag:unique_tag("fwd0"),listen:"127.0.0.1",port:$f.listenPort,protocol:"vless",
            settings:{decryption:"none",clients:[$f.users[]|{id:.uuid}]},
            streamSettings:{network:"xhttp",security:"tls",xhttpSettings:{path:$f.path},
              tlsSettings:{alpn:["h2","http/1.1"],certificates:[
                {certificateFile:$f.cert.certFile,keyFile:$f.cert.keyFile}]}}}]
        else . end |
        if $r.enabled then
          unique_tag("bridge") as $bridge |
          [$r.mappings[] | .route=unique_tag("rproxy-map-"+.name)] as $maps |
          .outbounds += [{tag:unique_tag("rproxy-bridge"),protocol:"vless",
            settings:{address:$r.serverHost,port:$r.serverPort,id:$r.uuid,encryption:"none",reverse:{tag:$bridge}},
            streamSettings:({network:"tcp",security:$r.security,
              sockopt:{mark:$mark,tcpNoDelay:true,tcpKeepAliveInterval:15,tcpKeepAliveIdle:60}} +
              (if $r.security=="tls" then {tlsSettings:{serverName:$r.sni}} else {} end))}] |
          .outbounds += [$maps[]|{tag:.route,protocol:"freedom",
            settings:{redirect:(.targetHost+":"+(.targetPort|tostring)),finalRules:[{action:"allow"}]},streamSettings:{sockopt:{mark:$mark}}}] |
          .routing.rules = ([$maps[]|{type:"field",inboundTag:[$bridge],ip:["127.0.0.1"],
            port:(.extPort|tostring),network:.proto,outboundTag:.route}] +
            [{type:"field",inboundTag:[$bridge],outboundTag:"block"}] + .routing.rules)
        else . end |
        if $sp==0 then . else
          .inbounds += [{tag:$st,listen:"127.0.0.1",port:$sp,protocol:"socks",settings:{udp:true}}] |
          .routing.rules = ([({type:"field",inboundTag:[$st]} + $route_target)]+.routing.rules)
        end' "$state" > "$stage/xray-client.json" || return 1

    printf 'plugins:\n' > "$stage/mosdns-client.yaml" || return 1
    if [[ $adblock == true ]]; then
        {
            cat <<EOF
  - tag: adblock_allow
    type: domain_set
    args:
      files:
        - "$allow_file"
  - tag: adblock_block
    type: domain_set
    args:
      files:
        - "$block_file"
EOF
            if [[ -s $rules/adblock-list.txt ]]; then printf '        - "%s/adblock-list.txt"\n' "$rules"; fi
            cat <<'EOF'
  - tag: adblock_check
    type: sequence
    args:
      - matches: "qname $adblock_block"
        exec: reject 3
EOF
        } >> "$stage/mosdns-client.yaml" || return 1
    fi
    cat >> "$stage/mosdns-client.yaml" <<EOF || return 1
  - tag: dns_cache
    type: cache
    args:
      size: 4096
      lazy_cache_ttl: 86400
  - tag: direct_list
    type: domain_set
    args:
      files:
        - "$rules/direct-list.txt"
  - tag: china_upstream
    type: forward
    args:
      upstreams:
EOF
    jq -r '.client.chinaDns[] | "        - addr: \"\(.)\""' "$state" >> "$stage/mosdns-client.yaml" || return 1
    if [[ -n $doh ]]; then
        cat >> "$stage/mosdns-client.yaml" <<EOF || return 1
  - tag: remote_upstream
    type: forward
    args:
      upstreams:
        - addr: $(jq -Rn --arg a "$doh" '$a')
          idle_timeout: 60
EOF
        if [[ $dns_mode == socks ]]; then
            printf '          socks5: "127.0.0.1:%s"\n' "$sp"
        else
            printf '          bootstrap: "%s"\n' "$(jq -r '.client.chinaDns[0]' "$state")"
        fi >> "$stage/mosdns-client.yaml" || return 1
    fi
    cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
  - tag: main
    type: sequence
    args:
EOF
    if [[ $adblock == true ]]; then
        cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
      - matches: "!qname $adblock_allow"
        exec: jump adblock_check
      - matches: has_resp
        exec: accept
EOF
    fi
    if [[ $ipv6 == false ]]; then
        cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
      - matches: qtype 28
        exec: reject 0
EOF
    fi
    cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
      - exec: $dns_cache
      - matches: has_resp
        exec: accept
      - matches: "qname $direct_list"
        exec: $china_upstream
EOF
    if [[ -n $doh ]]; then
        cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
      - matches: "!qname $direct_list"
        exec: $remote_upstream
EOF
    fi
    cat >> "$stage/mosdns-client.yaml" <<'EOF' || return 1
      - matches: has_resp
        exec: accept
      - exec: reject 2
EOF
    for server in udp tcp; do
        cat >> "$stage/mosdns-client.yaml" <<EOF || return 1
  - tag: ${server}_in
    type: ${server}_server
    args:
      entry: main
      listen: "$listen"
EOF
    done
    local reserved6='{ ::1/128, fc00::/7, fe80::/10, ff00::/8 }'
    cat > "$stage/nft-tproxy.conf" <<EOF || return 1
table inet den_tproxy {}
flush table inet den_tproxy
table inet den_tproxy {
EOF
    if [[ $flowtable == true ]]; then
        cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    flowtable den_ft {
        hook ingress priority filter;
        devices = { "$iface" };
    }
EOF
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
EOF
    if [[ $wireguard == true ]]; then
        printf '        iifname "%s" ip saddr %s goto prerouting_ipv4\n' "$wg_if" "$wg_net" >> "$stage/nft-tproxy.conf" || return 1
    fi
    printf '        iifname != "%s" return\n' "$iface" >> "$stage/nft-tproxy.conf" || return 1
    if [[ $ipv6 == true ]]; then
        printf '%s\n' '        meta nfproto ipv6 meta l4proto { tcp, udp } goto prerouting_ipv6' >> "$stage/nft-tproxy.conf" || return 1
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
        meta nfproto != ipv4 return
        ip saddr != $cidr return
EOF
    if [[ $wireguard == true ]]; then
        cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
        goto prerouting_ipv4
    }
    chain prerouting_ipv4 {
EOF
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
        meta l4proto != { tcp, udp } return
        fib daddr type local th dport 53 return
        fib daddr type { local, broadcast, multicast } return
        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } return
        ip daddr $cidr return
EOF
    if [[ $wireguard == true ]]; then
        printf '        ip daddr %s return\n' "$wg_net" >> "$stage/nft-tproxy.conf" || return 1
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
        meta l4proto { tcp, udp } meta mark set $fw tproxy ip to :$port accept
    }
EOF
    if [[ $wireguard == true ]]; then
        cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    chain wg_postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr $wg_net oifname "$iface" masquerade
    }
EOF
    fi
    if [[ $ipv6 == true ]]; then
        cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    chain prerouting_ipv6 {
        fib daddr type local th dport 53 return
        fib daddr type { local, broadcast, multicast } return
        ip6 daddr $reserved6 return
        meta l4proto { tcp, udp } meta mark set $fw tproxy ip6 to [::1]:$port accept
    }
EOF
    fi
    if [[ $ipv6 == false || $flowtable == true ]]; then
        cat >> "$stage/nft-tproxy.conf" <<'EOF' || return 1
    chain forward {
        type filter hook forward priority filter; policy accept;
EOF
        if [[ $ipv6 == false ]]; then
            printf '        meta nfproto ipv6 ip6 daddr != %s counter reject\n' "$reserved6" >> "$stage/nft-tproxy.conf" || return 1
        fi
        if [[ $flowtable == true ]]; then
            local protocol='ip protocol'
            if [[ $ipv6 == true ]]; then protocol='meta l4proto'; fi
            printf '        %s { tcp, udp } ct state established flow add @den_ft\n' "$protocol" >> "$stage/nft-tproxy.conf" || return 1
        fi
        cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    }
EOF
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
    chain output {
        type route hook output priority mangle; policy accept;
EOF
    if [[ $ipv6 == false ]]; then
        printf '        meta nfproto ipv6 ip6 daddr != %s counter reject\n' "$reserved6" >> "$stage/nft-tproxy.conf" || return 1
    fi
    cat >> "$stage/nft-tproxy.conf" <<EOF || return 1
        meta mark $mark return
    }
}
EOF
    cat > "$stage/tproxy-route.sh" <<EOF || return 1
#!/bin/sh
set -eu
case "\$1" in
    start)
        $ip route replace local 0.0.0.0/0 dev lo table $table
        existing=\$($ip rule show fwmark $fw lookup $table)
        [ -n "\$existing" ] || $ip rule add fwmark $fw lookup $table
EOF
    if [[ $ipv6 == true ]]; then
        cat >> "$stage/tproxy-route.sh" <<EOF || return 1
        $ip -6 route replace local ::/0 dev lo table $table || { "\$0" stop; exit 1; }
        existing6=\$($ip -6 rule show fwmark $fw lookup $table) || { "\$0" stop; exit 1; }
        [ -n "\$existing6" ] || $ip -6 rule add fwmark $fw lookup $table || { "\$0" stop; exit 1; }
EOF
    fi
    cat >> "$stage/tproxy-route.sh" <<EOF || return 1
        $nft -f $nc || { "\$0" stop; exit 1; }
EOF
    if [[ $cake == true ]]; then
        printf '        %s qdisc replace dev %s root cake%s besteffort nat wash || { "$0" stop; exit 1; }\n' \
            "$tc" "$iface" "$bandwidth" >> "$stage/tproxy-route.sh" || return 1
    fi
    cat >> "$stage/tproxy-route.sh" <<EOF || return 1
        ;;
    stop)
EOF
    if [[ $cake == true ]]; then
        printf '        %s qdisc del dev %s root 2>/dev/null || true\n' "$tc" "$iface" >> "$stage/tproxy-route.sh" || return 1
    fi
    if [[ $ipv6 == true ]]; then
        cat >> "$stage/tproxy-route.sh" <<EOF || return 1
        existing6=\$($ip -6 rule show fwmark $fw lookup $table 2>/dev/null || true)
        [ -z "\$existing6" ] || $ip -6 rule del fwmark $fw lookup $table 2>/dev/null || true
        $ip -6 route del local ::/0 dev lo table $table 2>/dev/null || true
EOF
    fi
    cat >> "$stage/tproxy-route.sh" <<EOF || return 1
        if $nft list table inet den_tproxy >/dev/null 2>&1; then
            $nft delete table inet den_tproxy
        fi
        existing=\$($ip rule show fwmark $fw lookup $table)
        [ -z "\$existing" ] || $ip rule del fwmark $fw lookup $table
        $ip route del local 0.0.0.0/0 dev lo table $table
        ;;
    *) exit 2 ;;
esac
EOF
    cat > "$stage/99-den-client.conf" <<EOF || return 1
net.ipv4.ip_forward=1
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.$iface.send_redirects=0
net.core.default_qdisc=$qdisc
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_default=262144
net.core.wmem_default=262144
net.core.rmem_max=8388608
net.core.wmem_max=8388608
net.core.somaxconn=8192
net.core.netdev_max_backlog=16384
net.ipv4.tcp_rmem=4096 262144 8388608
net.ipv4.tcp_wmem=4096 262144 8388608
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_notsent_lowat=131072
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_sack=1
net.ipv4.tcp_window_scaling=1
EOF
    if [[ $ipv6 == true ]]; then
        printf 'net.ipv6.conf.all.forwarding=1\nnet.ipv6.conf.%s.forwarding=1\n' "$iface" >> "$stage/99-den-client.conf" || return 1
    fi
    chmod 0600 "$stage/xray-client.json" "$stage/mosdns-client.yaml" &&
        chmod 0644 "$stage/nft-tproxy.conf" "$stage/99-den-client.conf" &&
        chmod 0755 "$stage/tproxy-route.sh" || return 1
    cat > "$manifest" <<EOF || return 1
xray-client.json|$xc|0600
mosdns-client.yaml|$mc|0600
nft-tproxy.conf|$nc|0644
tproxy-route.sh|$route|0755
99-den-client.conf|$sys|0644
EOF
    if [[ $adblock == true ]]; then
        printf 'adblock-allow.txt|%s|0644\nadblock-block.txt|%s|0644\n' "$allow_file" "$block_file" >> "$manifest" || return 1
    fi
    for name in den-xray den-mosdns den-tproxy; do
        unit=$name$suffix
        case $name in
            den-xray) bin=$xray; args="run -config $xc" ;;
            den-mosdns) bin=$mos; args="start -c $mc" ;;
            den-tproxy) bin=$route; args=start ;;
        esac
        if [[ $DEN_INIT == systemd ]]; then
            {
                printf '[Unit]\nDescription=%s\nWants=network-online.target\nAfter=network-online.target\n' "$name"
                if [[ $name == den-tproxy ]]; then
                    printf 'StartLimitIntervalSec=0\nRequires=den-xray.service den-mosdns.service\nAfter=den-xray.service den-mosdns.service\n'
                    printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStop=%s stop\n' "$route"
                else
                    printf '[Service]\nRestart=on-failure\n'
                fi
                if [[ $name == den-xray ]]; then printf 'Environment=XRAY_LOCATION_ASSET=%s\n' "$rules"; fi
                printf 'ExecStart=%s %s\n[Install]\nWantedBy=multi-user.target\n' "$bin" "$args"
            } > "$stage/$unit" || return 1
        else
            {
                printf '#!/sbin/openrc-run\n'
                if [[ $name == den-tproxy ]]; then
                    printf 'depend() { need den-xray den-mosdns; }\nstart() { %s start; }\nstop() { %s stop; }\n' "$route" "$route"
                else
                    if [[ $name == den-xray ]]; then printf 'export XRAY_LOCATION_ASSET=%s\n' "$rules"; fi
                    printf 'depend() { need net; }\ncommand="%s"\ncommand_args="%s"\ncommand_background=yes\npidfile="/run/%s.pid"\n' "$bin" "$args" "$name"
                fi
            } > "$stage/$unit" || return 1
        fi
        chmod "$mode" "$stage/$unit" && printf '%s|%s/%s|%s\n' "$unit" "$units" "$unit" "$mode" >> "$manifest" || return 1
    done
    if [[ $wireguard == true ]]; then den_client_wg_render "$state" "$stage" "$manifest" || return 1; fi
)

den_client_validate() (
    local stage=$2 mos=${DEN_MOSDNS_BIN:-mosdns} expected file dest pid
    local yaml=$stage/mosdns-client.yaml
    umask 077
    expected=$(mktemp -d "$stage/.expected.XXXXXXXX") || return 1
    trap 'rm -rf "$expected"' EXIT
    # 与可信模板逐项比较，拒绝额外上游、回落规则和未授权的表操作。
    den_client_render "$1" "$expected" "$expected/manifest" || return 1
    if [[ -f $stage/fwd0-fullchain.pem || -f $stage/fwd0-privkey.pem ]]; then
        _den_cert_pair_check "$stage/fwd0-fullchain.pem" "$stage/fwd0-privkey.pem" || return 1
        den_home_cert_manifest "$1" fwd0 >> "$expected/manifest" || return 1
    fi
    cmp -s "$3" "$expected/manifest" || return 1
    while IFS='|' read -r file dest _; do
        if [[ $file == fwd0-fullchain.pem || $file == fwd0-privkey.pem ]]; then
            [[ -s $stage/$file && ! -L $stage/$file ]] || return 1
        elif [[ $file == adblock-allow.txt || $file == adblock-block.txt ]]; then
            [[ -f $stage/$file && ! -L $stage/$file ]] && cmp -s "$stage/$file" "$expected/$file" || return 1
        elif [[ $file == wg0.conf ]]; then
            [[ -f $stage/$file && ! -L $stage/$file && $(_den_file_mode "$stage/$file") == 600 ]] &&
                cmp -s "$stage/$file" "$expected/$file" || return 1
        else
            [[ -s $stage/$file ]] && cmp -s "$stage/$file" "$expected/$file" || return 1
        fi
    done < "$expected/manifest"
    jq -e 'type=="object" and ([..|objects|keys[]|select(test("^(burstObservatory|api|RoutingService)$"))]|length==0)' \
        "$stage/xray-client.json" >/dev/null || return 1
    XRAY_LOCATION_ASSET=${DEN_RULES_DIR:-$DEN_ETC_DIR/rules} _den_xray_test_staged "$stage/xray-client.json" "$stage/fwd0" ||
        { den_log_error 'xray 客户端校验失败'; return 1; }
    grep -Fq 'table inet den_tproxy' "$stage/nft-tproxy.conf" &&
        ! grep -Eq 'flush[[:space:]]+ruleset' "$stage/nft-tproxy.conf" &&
        "${DEN_NFT_BIN:-nft}" -c -f "$stage/nft-tproxy.conf" || return 1
    if [[ -f $expected/adblock-allow.txt ]]; then
        awk -v allow="${DEN_CLIENT_ADBLOCK_ALLOW_FILE:-$DEN_ETC_DIR/adblock-allow.txt}" \
            -v block="${DEN_CLIENT_ADBLOCK_BLOCK_FILE:-$DEN_ETC_DIR/adblock-block.txt}" -v dir="$expected" '
            $0 == "        - \"" allow "\"" { $0="        - \"" dir "/adblock-allow.txt\"" }
            $0 == "        - \"" block "\"" { $0="        - \"" dir "/adblock-block.txt\"" }
            { print }
        ' "$yaml" > "$expected/adblock-probe.yaml" || return 1
        yaml=$expected/adblock-probe.yaml
    fi
    if [[ -n ${DEN_MOSDNS_VALIDATE_CMD:-} ]]; then
        "$DEN_MOSDNS_VALIDATE_CMD" "$yaml"
    elif command -v "$mos" >/dev/null; then
        sed 's/^      listen:.*/      listen: "127.0.0.1:0"/' "$yaml" > "$expected/probe.yaml" || return 1
        "$mos" start -c "$expected/probe.yaml" >/dev/null 2>&1 &
        pid=$!
        sleep 1
        if ! kill "$pid" 2>/dev/null; then wait "$pid" || :; return 1; fi
        wait "$pid" || :
    fi
)

den_client_rproxy_enable() {
    (( $# >= 4 && $# <= 6 )) || return 1
    local out=${!#} ep sni
    set -- "${@:1:$#-1}"
    ep=$(den_server_parse_endpoint "$2") || return 1
    sni=${5:-}
    if [[ ${4:-tls} == tls && -z $sni ]]; then sni=${ep%|*}; fi
    _den_client_edit "$1" "$out" --arg serverHost "${ep%|*}" --argjson serverPort "${ep#*|}" \
        --arg uuid "$3" --arg security "${4:-tls}" --arg sni "$sni" '
        .client.rproxyC |= ({enabled:true,$serverHost,$serverPort,$uuid,$security,mappings:(.mappings//[])} +
            (if $sni=="" then {} else {$sni} end))'
}

den_client_rproxy_disable() { _den_client_edit "$1" "$2" '.client.rproxyC.enabled=false'; }

den_client_rproxy_add() {
    (( $# >= 6 && $# <= 8 )) && [[ $3 =~ ^[0-9]+$ && $5 =~ ^[0-9]+$ ]] || return 1
    local out=${!#}
    set -- "${@:1:$#-1}"
    _den_client_edit "$1" "$out" --arg name "$2" --arg p "$3" --arg targetHost "$4" \
        --arg tp "$5" --arg proto "${6:-tcp}" --arg tag "${7:-$2}" '
        select(.client.rproxyC.enabled) | .client.rproxyC.mappings +=
        [{$name,$proto,$tag,extPort:($p|tonumber),$targetHost,targetPort:($tp|tonumber)}]'
}

den_client_rproxy_del() {
    _den_client_edit "$1" "$3" --arg n "$2" 'select(.client.rproxyC.enabled and any(.client.rproxyC.mappings[];.name==$n)) |
        .client.rproxyC.mappings |= map(select(.name!=$n))'
}

den_client_rproxy_list() {
    _den_client_check "$1" && jq -r '.client.rproxyC|select(.enabled)|.mappings[]|
        [.name,.proto,.extPort,"\(.targetHost):\(.targetPort)",.tag]|join("|")' "$1"
}

den_client_fwd0_enable() {
    (( $# >= 5 && $# <= 11 )) || return 1
    local out=${!#} dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl} uuid path
    set -- "${@:1:$#-1}"
    [[ $4 =~ ^[0-9]+$ && ${5:-18443} =~ ^[0-9]+$ ]] || return 1
    uuid=${8:-}
    path=${6:-}
    [[ -n $uuid ]] || uuid=$(den_server_gen_uuid) || return 1
    [[ -n $path ]] || path=$(den_server_default_path "$uuid") || return 1
    _den_client_edit "$1" "$out" --arg domain "$2" --arg publicHost "$3" --arg pp "$4" \
        --arg lp "${5:-18443}" --arg path "$path" --arg id "${7:-main}" --arg uuid "$uuid" \
        --arg certFile "${9:-$dir/fwd0-fullchain.pem}" --arg keyFile "${10:-$dir/fwd0-privkey.pem}" '
        .client.fwd0={enabled:true,$domain,$publicHost,publicPort:($pp|tonumber),listenPort:($lp|tonumber),
          $path,users:[{$id,$uuid}],cert:{$certFile,$keyFile}}'
}

den_client_fwd0_disable() { _den_client_edit "$1" "$2" '.client.fwd0.enabled=false'; }

den_client_fwd0_user_add() {
    local uuid=''
    case $# in 3) ;; 4) uuid=$3 ;; *) return 1 ;; esac
    [[ -n $uuid ]] || uuid=$(den_server_gen_uuid) || return 1
    _den_client_edit "$1" "${!#}" --arg id "$2" --arg uuid "$uuid" '
        select(.client.fwd0.enabled) | .client.fwd0.users += [{$id,$uuid}]'
}

den_client_fwd0_user_del() {
    _den_client_edit "$1" "$3" --arg id "$2" '
        select(.client.fwd0.enabled and any(.client.fwd0.users[];.id==$id)) |
        .client.fwd0.users |= map(select(.id!=$id))'
}

den_client_fwd0_user_list() {
    _den_client_check "$1" && jq -r '.client.fwd0|select(.enabled)|.users[].id' "$1"
}

den_client_fwd0_share_info() {
    local state=$1 id='' qr=0 bin=${DEN_QRENCODE_BIN:-qrencode} domain listen host port uuid path link
    shift
    if [[ $# -gt 0 && $1 != --qr ]]; then id=$1; shift; fi
    if [[ ${1:-} == --qr ]]; then qr=1; shift; fi
    [[ $# == 0 ]] && _den_client_check "$state" && jq -e '.client.fwd0.enabled' "$state" >/dev/null || return 1
    IFS='|' read -r domain listen host port <<< "$(jq -r '.client.fwd0 |
        [.domain,.listenPort,.publicHost,.publicPort]|join("|")' "$state")"
    path=$(jq -r .client.fwd0.path "$state") || return 1
    [[ -n $id ]] || id=$(jq -er '.client.fwd0.users[0].id' "$state") || return 1
    uuid=$(jq -er --arg id "$id" '.client.fwd0.users[]|select(.id==$id)|.uuid' "$state") || return 1
    link="vless://$uuid@$host:$port?encryption=none&security=tls&type=xhttp&sni=$domain&path=$(den_server_url_encode "$path")#$(den_server_url_encode "$id")"
    printf 'Address: %s\nDomain: %s\nListenPort: %s\nPublicHost: %s\nPublicPort: %s\nUUID: %s\nPath: %s\nTLS: tls\nSNI: %s\nTransport: xhttp\nDoH: none\nLink: %s\n' \
        "$(den_format_endpoint "$host" "$port")" "$domain" "$listen" "$host" "$port" "$uuid" "$path" "$domain" "$link"
    if [[ $qr == 1 ]] && command -v "$bin" >/dev/null; then "$bin" -t UTF8 -s 1 -m 1 "$link"; fi
}

