#!/usr/bin/env bash

den_server_parse_endpoint() {
    local input="${1:-}" domain port=443 LC_ALL=C
    domain=${input%%:*}
    [[ $input != *:* ]] || port=${input#*:}
    [[ $domain =~ ^[a-zA-Z0-9.-]+$ && ${#domain} -le 253 ]] || return 1
    case "$domain" in .*|*.|-*|*-|*..*|*.-*|*-.*) return 1 ;; esac
    den_format_endpoint "$domain" "$port" >/dev/null || return 1
    printf '%s|%d\n' "$domain" "$((10#$port))"
}

den_server_gen_uuid() {
    local uuid hex
    if [[ -r /proc/sys/kernel/random/uuid ]] && read -r uuid </proc/sys/kernel/random/uuid; then
        printf '%s\n' "$uuid"
    elif uuid=$(uuidgen 2>/dev/null); then
        printf '%s\n' "$uuid" | tr A-F a-f
    else
        hex=$("${DEN_OPENSSL_BIN:-openssl}" rand -hex 16) || return 1
        [[ $hex =~ ^[0-9a-f]{32}$ ]] || return 1
        printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" \
            "$((8 + 16#${hex:16:1} % 4))" "${hex:17:3}" "${hex:20}"
    fi
}

den_server_default_path() {
    [[ $1 =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || return 1
    printf '/%s\n' "${1: -6}"
}

den_server_url_encode() {
    jq -nr --arg value "$1" '$value | @uri'
}

_den_server_check() {
    den_state_validate "$1" && jq -e '
        .role == "server" and (.server |
            (.domain | test("\\A[A-Za-z0-9.-]+\\z")) and
            (.path | test("\\A/[A-Za-z0-9_./~+@=-]+\\z") and
                (test("//|/\\.{1,2}(/|$)") | not)) and
            all(.users[].id; test("\\S") and (test("[[:cntrl:]]")|not)) and
            all(.cert.certFile,.cert.keyFile; test("\\A/[A-Za-z0-9_./+-]+\\z"))
        )' "$1" >/dev/null
}

den_server_build_state() (
    local endpoint path dir="${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}" tmp
    endpoint=$(den_server_parse_endpoint "$1") || return 1
    path=${4:-$(den_server_default_path "$3")} || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-state.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -n --arg domain "${endpoint%|*}" --argjson port "${endpoint#*|}" \
        --arg id "$2" --arg uuid "$3" --arg path "$path" \
        --arg certFile "${5:-$dir/fullchain.pem}" --arg keyFile "${6:-$dir/privkey.pem}" \
        '{schemaVersion:1,role:"server",server:{$domain,$port,$path,users:[{$id,$uuid}],cert:{$certFile,$keyFile}}}' \
        > "$tmp" && _den_server_check "$tmp" && cat "$tmp"
)

_den_user_edit() (
    local kind=$1
    shift
    local input=$1 id=$2 uuid=$3 out=$4 tmp
    [[ -n $id && ! $input -ef $out && ! -d $out ]] && "_den_${kind}_check" "$input" || return 1
    umask 077
    tmp=$(mktemp "$out.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq -e --arg kind "$kind" --arg id "$id" --arg uuid "$uuid" '
        if $uuid != "" then .[$kind].users += [{$id,$uuid}]
        elif any(.[$kind].users[]; .id == $id) then .[$kind].users |= map(select(.id != $id))
        else empty end' "$input" > "$tmp" &&
        "_den_${kind}_check" "$tmp" && den_atomic_write_file "$out" "$tmp" 0600
)

_den_user_add() {
    local kind=$1 uuid=''
    shift
    case $# in 3) ;; 4) uuid=$3 ;; *) return 1 ;; esac
    [[ -n $uuid ]] || uuid=$(den_server_gen_uuid) || return 1
    _den_user_edit "$kind" "$1" "$2" "$uuid" "${!#}"
}

den_server_user_add() { _den_user_add server "$@"; }
den_server_user_del() { _den_user_edit server "$1" "$2" '' "$3"; }
den_server_user_list() { _den_server_check "$1" && jq -r '.server.users[].id' "$1"; }

den_server_share_info() {
    local file=$1 id='' qr=0 bin=${DEN_QRENCODE_BIN:-qrencode} domain port path uuid label link
    shift
    if [[ $# -gt 0 && $1 != --qr ]]; then id=$1; shift; fi
    if [[ ${1:-} == --qr ]]; then qr=1; shift; fi
    [[ $# == 0 ]] && _den_server_check "$file" || return 1
    domain=$(jq -r '.server.domain' "$file") || return 1
    port=$(jq -r '.server.port' "$file") || return 1
    path=$(jq -r '.server.path' "$file") || return 1
    [[ -n $id ]] || id=$(jq -er '.server.users[0].id' "$file") || return 1
    uuid=$(jq -er --arg id "$id" '.server.users[] | select(.id==$id) | .uuid' "$file") || return 1
    label=$(den_server_url_encode "$id") || return 1
    link="vless://$uuid@$domain:$port?encryption=none&security=tls&type=xhttp&sni=$domain&path=$(den_server_url_encode "$path")#$label"
    printf 'Address: %s\nDomain: %s\nPort: %s\nUUID: %s\nPath: %s\nTLS: tls\nSNI: %s\nTransport: xhttp\nDoH: %s\nLink: %s\n' \
        "$(den_format_endpoint "$domain" "$port")" "$domain" "$port" "$uuid" "$path" "$domain" "$(den_format_doh_url "$domain" "$port")" "$link"
    if [[ $qr == 1 ]] && command -v "$bin" >/dev/null; then
        "$bin" -t UTF8 -s 1 -m 1 "$link"
    fi
}

den_server_ipv6_set() { _den_ipv6_set server "$@"; }
den_server_ipv6_status() { _den_ipv6_status server "$@"; }

den_server_render() (
    local state=$1 stage=$2 manifest=$3 domain port path cert key
    local xconf=${DEN_SERVER_XRAY_CONF:-$DEN_ETC_DIR/xray-server.json}
    local mconf=${DEN_SERVER_MOSDNS_CONF:-$DEN_ETC_DIR/mosdns-server.yaml}
    local sock=${DEN_SERVER_XRAY_SOCK:-/run/den/xray-xhttp.sock} www=${DEN_SERVER_WWW_DIR:-/var/www/den}
    local dns=${DEN_SERVER_UPSTREAM_DNS:-1.1.1.1} mp=${DEN_SERVER_MOSDNS_PORT:-1053}
    local name bin args unit units mode value setup listen6=''
    umask 077
    _den_server_check "$state" || return 1
    IFS='|' read -r domain port path cert key <<< "$(jq -r '.server | [.domain,.port,.path,.cert.certFile,.cert.keyFile]|join("|")' "$state")" || return 1
    den_server_parse_endpoint "$domain:$port" >/dev/null && den_format_endpoint localhost "$mp" >/dev/null || return 1
    [[ $dns =~ ^[a-zA-Z0-9.:-]+$ ]] || return 1
    for value in "$sock" "$www" "$xconf" "$mconf" "${DEN_XRAY_BIN:-xray}" "${DEN_MOSDNS_BIN:-mosdns}"; do
        [[ $value =~ ^[a-zA-Z0-9_./+-]+$ ]] || return 1
    done
    jq --arg sock "$sock" '.server | {
        inbounds:[{listen:$sock,protocol:"vless",settings:{decryption:"none",clients:[.users[]|{id:.uuid}]},
            streamSettings:{network:"xhttp",xhttpSettings:{path:.path}}}],
        outbounds:[{protocol:"freedom"}]}' "$state" > "$stage/xray-server.json" || return 1
    cat > "$stage/mosdns-server.yaml" <<EOF || return 1
plugins:
  - tag: upstream
    type: forward
    args:
      upstreams:
        - addr: "$dns"
  - tag: doh
    type: http_server
    args:
      listen: "127.0.0.1:$mp"
      src_ip_header: "X-Real-IP"
      entries:
        - path: "/dq"
          exec: upstream
EOF
    if jq -e '.server.ipv6==true' "$state" >/dev/null; then
        listen6=$'    listen [::]:'"$port"$' ssl;\n'
    fi
    cat > "$stage/nginx.conf" <<EOF || return 1
upstream den_doh {
    server 127.0.0.1:$mp;
    keepalive 16;
}

server {
    listen $port ssl;
${listen6}    http2 on;
    server_name $domain;
    ssl_certificate $cert;
    ssl_certificate_key $key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:secp384r1;
    ssl_session_cache shared:DEN_SSL:10m;
    ssl_session_timeout 6h;
    ssl_session_tickets off;
    ssl_buffer_size 4k;
    location $path {
        client_max_body_size 0;
        grpc_socket_keepalive on;
        grpc_buffer_size 16k;
        grpc_pass grpc://unix:$sock;
        grpc_set_header Host \$host;
        grpc_set_header X-Real-IP \$remote_addr;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
    }
    location = /dq {
        proxy_pass http://den_doh/dq;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_buffering off;
        proxy_connect_timeout 60s;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }
    location / {
        root $www;
        index index.html;
    }
}
EOF
    den_render_bbr > "$stage/99-den-bbr.conf" || return 1
    chmod 0600 "$stage/xray-server.json" "$stage/mosdns-server.yaml" &&
        chmod 0644 "$stage/nginx.conf" "$stage/99-den-bbr.conf" || return 1
    local nginx_conf=${DEN_NGINX_CONF:-}
    if [[ -z $nginx_conf ]]; then
        if [[ ${DEN_OS:-} == alpine ]]; then
            nginx_conf=/etc/nginx/http.d/den.conf
        else
            nginx_conf=/etc/nginx/conf.d/den.conf
        fi
    fi
    cat > "$manifest" <<EOF || return 1
xray-server.json|$xconf|0600
mosdns-server.yaml|$mconf|0600
nginx.conf|$nginx_conf|0644
99-den-bbr.conf|${DEN_SERVER_SYSCTL_CONF:-/etc/sysctl.d/99-den-bbr.conf}|0644
EOF
    # Manage only den's own directory. Custom parents must allow worker traversal.
    for name in den-xray den-mosdns; do
        setup=''
        if [[ $name == den-xray ]]; then
            bin=${DEN_XRAY_BIN:-$(command -v xray 2>/dev/null || echo xray)}; args="run -config $xconf"
        else
            bin=${DEN_MOSDNS_BIN:-$(command -v mosdns 2>/dev/null || echo mosdns)}; args="start -c $mconf"
        fi
        case ${DEN_INIT:-} in
            systemd)
                units=${DEN_SERVER_UNIT_DIR_SYSTEMD:-/etc/systemd/system}
                unit=$name.service; mode=0644
                if [[ $name == den-xray ]]; then
                    setup=$'Group=www-data\nUMask=0007'
                    if [[ ${sock%/*} == /run/den ]]; then
                        setup+=$'\nExecStartPre=/bin/install -d -m 0710 -g www-data /run/den'
                    fi
                fi
                cat > "$stage/$unit" <<EOF || return 1
[Unit]
After=network.target
[Service]
$setup
ExecStart=$bin $args
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
                ;;
            openrc)
                units=${DEN_SERVER_UNIT_DIR_OPENRC:-/etc/init.d}
                unit=$name; mode=0755
                if [[ $name == den-xray ]]; then
                    setup=$'command_user="root:nginx"\nstart_stop_daemon_args="-k 007"'
                    if [[ ${sock%/*} == /run/den ]]; then
                        setup+=$'\nstart_pre() { checkpath -d -m 0710 -o root:nginx /run/den; }'
                    fi
                fi
                cat > "$stage/$unit" <<EOF || return 1
#!/sbin/openrc-run
command="$bin"
command_args="$args"
command_background=yes
pidfile="/run/$name.pid"
$setup
depend() { need net; }
EOF
                ;;
            *) return 1 ;;
        esac
        chmod "$mode" "$stage/$unit" &&
            printf '%s|%s/%s|%s\n' "$unit" "$units" "$unit" "$mode" >> "$manifest" || return 1
    done
)

den_server_validate() (
    local stage mos=${DEN_MOSDNS_BIN:-mosdns} yaml pid rc=0
    stage=$(cd -P "$2" && pwd -P) || return 1
    yaml=$stage/mosdns-server.yaml
    _den_server_check "$1" && jq -se 'length == 1 and (.[0]|type=="object")' "$stage/xray-server.json" >/dev/null &&
        "${DEN_XRAY_BIN:-xray}" run -test -config "$stage/xray-server.json" >/dev/null 2>&1 || return 1
    printf 'error_log stderr;\npid "%s/nginx.pid";\nevents {}\nhttp { access_log off; include "%s/nginx.conf"; }\n' \
        "$stage" "$stage" > "$stage/nginx-main.conf" || return 1
    "${DEN_NGINX_BIN:-nginx}" -t -c "$stage/nginx-main.conf" >/dev/null 2>&1 || return 1
    [[ -s $yaml ]] && grep -Fq 'type: http_server' "$yaml" &&
        grep -Eq '^[[:space:]]*- path: "/dq"$' "$yaml" &&
        [[ $(grep -E '^[[:space:]]*listen:' "$yaml") == "      listen: \"127.0.0.1:${DEN_SERVER_MOSDNS_PORT:-1053}\"" ]] &&
        ! grep -Eq '^[[:space:]-]*(cert|key)[[:space:]]*:' "$yaml" || return 1
    if [[ -n ${DEN_MOSDNS_VALIDATE_CMD:-} ]]; then
        "$DEN_MOSDNS_VALIDATE_CMD" "$yaml" >/dev/null 2>&1
    elif command -v "$mos" >/dev/null; then
        sed 's/listen: "127\.0\.0\.1:[0-9]*"/listen: "127.0.0.1:0"/' "$yaml" > "$stage/probe.yaml" || return 1
        "$mos" start -c "$stage/probe.yaml" >/dev/null 2>&1 &
        pid=$!
        sleep 1
        if kill "$pid" 2>/dev/null; then
            wait "$pid" || :
        else
            wait "$pid" || rc=$?
            return "$rc"
        fi
    fi
)

den_server_save_cf_token() (
    set +x
    umask 077
    local file=${2:-${DEN_CF_TOKEN_FILE:-$DEN_ETC_DIR/cf-token.env}} tmp
    [[ ${1:-} =~ ^[a-zA-Z0-9_.+=/-]+$ && ! -d $file ]] || return 1
    mkdir -p "$(dirname "$file")" || return 1
    tmp=$(mktemp "$file.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    printf "CF_Token='%s'\n" "$1" > "$tmp" && chmod 0600 "$tmp" && mv -f "$tmp" "$file"
)

den_ensure_acme() {
    local domain=${1:-} acme_home=${DEN_ACME_HOME:-/root/.acme.sh} stage url
    if [[ -n ${DEN_ACME_BIN:-} ]]; then return 0; fi
    if command -v acme.sh >/dev/null 2>&1; then return 0; fi
    if [[ -x $acme_home/acme.sh ]]; then
        DEN_ACME_BIN=$acme_home/acme.sh
        export DEN_ACME_BIN
        return 0
    fi
    if [[ -n ${DEN_SVC_RUNNER:-} ]]; then return 0; fi
    den_log_info "未检测到 acme.sh，正在安装官方 acme.sh ${DEN_ACME_VERSION:-3.1.8}..."
    umask 077
    stage=$(mktemp -d "${TMPDIR:-/tmp}/den-acme-get.XXXXXXXX") || return 1
    url="${DEN_MIRROR_PREFIX:-}https://github.com/acmesh-official/acme.sh/archive/refs/tags/${DEN_ACME_VERSION:-3.1.8}.tar.gz"
    if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 60 "$url" -o "$stage/acme.tar.gz" ||
        ! tar -xzf "$stage/acme.tar.gz" -C "$stage" --strip-components=1 ||
        ! (cd "$stage" && ./acme.sh --install -m "admin@${domain#*.}" >/dev/null 2>&1); then
        rm -rf "$stage"
        den_log_error 'acme.sh 自动安装失败，请检查网络或设置 DEN_MIRROR_PREFIX'
        return 1
    fi
    rm -rf "$stage"
    "$acme_home/acme.sh" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
    DEN_ACME_BIN=$acme_home/acme.sh
    export DEN_ACME_BIN
}

den_server_cert_issue() { _den_cert_issue server "$@"; }
den_client_cert_issue() { _den_cert_issue client "$@"; }

_den_cert_issue() (
    local kind=$1
    shift
    set +x
    umask 077
    local domain=$1 file=$2 dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}
    den_ensure_acme "$domain" || return 1
    local acme=${DEN_ACME_BIN:-acme.sh}
    local cert=${3:-$dir/fullchain.pem} key=${4:-$dir/privkey.pem} line lib hook CF_Token
    [[ $domain != *:* && -f $file && ! -L $file && $(_den_file_mode "$file") == 600 ]] &&
        den_server_parse_endpoint "$domain" >/dev/null || return 1
    line=$(cat "$file") || return 1
    local pattern="^CF_Token='([a-zA-Z0-9_.+=/-]+)'$"
    [[ $line =~ $pattern ]] || return 1
    CF_Token=${BASH_REMATCH[1]}
    export CF_Token
    lib=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P) || return 1
    [[ $lib =~ ^[a-zA-Z0-9_./+-]+$ && $cert =~ ^/[a-zA-Z0-9_./+-]+$ && $key =~ ^/[a-zA-Z0-9_./+-]+$ && $cert != "$key" ]] || return 1
    mkdir -p "$(dirname "$cert")" "$(dirname "$key")" || return 1
    # acme.sh persists this command for later unattended renewals.
    local extra=''
    if [[ $kind == landing ]]; then extra="source $lib/landing.sh && "; fi
    hook="bash -c 'source $lib/common.sh && source $lib/platform.sh && source $lib/service.sh && source $lib/txn.sh && source $lib/server.sh && ${extra}den_detect_os && den_detect_init && den_${kind}_cert_renew_hook $cert.next $key.next $cert $key'"
    local issue_rc=0 cert_main=$domain issue_args=(-d "$domain") issue_log parent err_tail
    if [[ $domain == *.*.* ]]; then
        parent=${domain#*.}
        cert_main="*.$domain"
        issue_args=(-d "*.$domain" -d "*.$parent" -d "$parent")
    elif [[ $domain == *.* ]]; then
        issue_args=(-d "$domain" -d "*.$domain")
    fi
    issue_log=$(mktemp "${TMPDIR:-/tmp}/den-acme.XXXXXXXX") || return 1
    "$acme" --issue --dns dns_cf "${issue_args[@]}" >"$issue_log" 2>&1 || issue_rc=$?
    if [[ $issue_rc != 0 && $issue_rc != 2 ]]; then
        den_log_error 'acme.sh 签发证书失败，请检查域名解析与 Cloudflare Token 权限'
        err_tail=$(grep -v '^[[:space:]]*$' "$issue_log" | tail -n 6 || true)
        if [[ -n $err_tail ]]; then
            [[ -z $CF_Token ]] || err_tail=${err_tail//"$CF_Token"/[REDACTED]}
            den_log_error "$err_tail"
        fi
        rm -f "$issue_log"
        return 1
    fi
    rm -f "$issue_log"
    "$acme" --install-cert -d "$cert_main" --fullchain-file "$cert.next" --key-file "$key.next" \
        --reloadcmd "$hook" >/dev/null 2>&1
)

_den_cert_sync_file() { printf '%s\n' "${DEN_CERT_SYNC_FILE:-$DEN_ETC_DIR/cert-sync.tsv}"; }

den_cert_sync_list() {
    local file
    file=$(_den_cert_sync_file)
    [[ -f $file ]] || return 0
    awk -F '\t' 'NF==3 {print $1 "|" $2 "|" $3}' "$file"
}

den_cert_sync_add() (
    local name=${1:-} target=${2:-} port=${3:-22} file tmp
    [[ $name =~ ^[A-Za-z0-9_-]+$ ]] || { den_log_error '非法同步目标名称'; return 1; }
    [[ $target =~ ^[A-Za-z0-9._@:-]+$ && $target != -* ]] || { den_log_error '非法 SSH 目标'; return 1; }
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || { den_log_error '非法 SSH 端口'; return 1; }
    file=$(_den_cert_sync_file)
    mkdir -p "$(dirname "$file")" || return 1
    if [[ -f $file ]] && awk -F '\t' -v n="$name" '$1==n {found=1} END {exit !found}' "$file"; then
        den_log_error "同步目标已存在: $name"
        return 1
    fi
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-sync.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    if [[ -f $file ]]; then cat "$file" > "$tmp" || return 1; fi
    printf '%s\t%s\t%s\n' "$name" "$target" "$port" >> "$tmp" &&
        den_atomic_write_file "$file" "$tmp" 0600
)

den_cert_sync_del() (
    local name=${1:-} file tmp
    [[ $name =~ ^[A-Za-z0-9_-]+$ ]] || return 1
    file=$(_den_cert_sync_file)
    [[ -f $file ]] && awk -F '\t' -v n="$name" '$1==n {found=1} END {exit !found}' "$file" || {
        den_log_error "同步目标不存在: $name"
        return 1
    }
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-sync.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    awk -F '\t' -v n="$name" '$1!=n' "$file" > "$tmp" &&
        den_atomic_write_file "$file" "$tmp" 0600
)

den_cert_sync_push() (
    local cert=${1:-} key=${2:-} only=${3:-} file ltmp ssh_bin=${DEN_SSH_BIN:-ssh}
    local name target port matched=0 failed=0 remote_cmd
    file=$(_den_cert_sync_file)
    [[ -s $file ]] || {
        if [[ -n $only ]]; then den_log_error "同步目标不存在: $only"; return 1; fi
        return 0
    }
    _den_cert_pair_check "$cert" "$key" || { den_log_error '证书过期、不可读或私钥不匹配'; return 1; }
    umask 077
    ltmp=$(mktemp -d "${TMPDIR:-/tmp}/den-cert-push.XXXXXXXX") || return 1
    trap 'rm -rf "$ltmp"' EXIT
    cp "$cert" "$ltmp/fullchain.pem" && cp "$key" "$ltmp/privkey.pem" &&
        chmod 600 "$ltmp/fullchain.pem" "$ltmp/privkey.pem" || return 1
    remote_cmd='set -eu; umask 077; t=$(mktemp -d); trap "rm -rf \"$t\"" EXIT; tar -xf - -C "$t"; den cert import --cert "$t/fullchain.pem" --key "$t/privkey.pem"'
    while IFS=$'\t' read -r name target port; do
        [[ -n $name ]] || continue
        if [[ -n $only && $name != "$only" ]]; then continue; fi
        matched=$((matched+1))
        if tar -C "$ltmp" -cf - fullchain.pem privkey.pem |
            "$ssh_bin" -o BatchMode=yes -o ConnectTimeout=10 -p "$port" -- "$target" "$remote_cmd" >/dev/null 2>&1; then
            den_log_info "已同步证书到 $name"
        else
            den_log_warn "同步证书到 $name 失败"
            failed=1
        fi
    done < "$file"
    if [[ -n $only && $matched == 0 ]]; then
        den_log_error "同步目标不存在: $only"
        return 1
    fi
    [[ $failed == 0 ]]
)

_den_cert_renew_with_sync() {
    local kind=$1 dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}
    shift
    _den_cert_replace "$kind" 1 "$@" || return 1
    local sync_file
    sync_file=$(_den_cert_sync_file)
    if [[ -s $sync_file ]]; then
        den_cert_sync_push "${3:-$dir/fullchain.pem}" "${4:-$dir/privkey.pem}" ||
            den_log_warn '部分远端证书同步失败（本机续签已生效）'
    fi
}

den_server_cert_renew_hook() { _den_cert_renew_with_sync server "$@"; }
den_server_cert_import() { _den_cert_replace server 0 "$@"; }
den_client_cert_renew_hook() { _den_cert_renew_with_sync client "$@"; }

_den_cert_pair_check() (
    local ssl=${DEN_OPENSSL_BIN:-openssl} pub1 pub2
    "$ssl" x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1 || return 1
    pub1=$("$ssl" x509 -in "$1" -pubkey -noout 2>/dev/null) || return 1
    pub2=$("$ssl" pkey -in "$2" -pubout </dev/null 2>/dev/null) || return 1
    [[ -n $pub1 && $pub1 == "$pub2" ]]
)

_den_cert_replace() (
    local kind=$1 activate=$2 restart=0 mode=0644 dir=${DEN_CERT_DIR:-$DEN_ETC_DIR/ssl}
    local conf=${DEN_LANDING_XRAY_CONF:-$DEN_ETC_DIR/xray-landing.json}
    shift 2
    if [[ $kind != server ]]; then mode=0600; fi
    case $kind in
        relay) conf=${DEN_RELAY_XRAY_CONF:-$DEN_ETC_DIR/xray-relay.json} ;;
        client) conf=${DEN_CLIENT_XRAY_CONF:-$DEN_ETC_DIR/xray-client.json}
            export XRAY_LOCATION_ASSET=${DEN_RULES_DIR:-$DEN_ETC_DIR/rules} ;;
    esac
    umask 077
    local cert=${3:-$dir/fullchain.pem} key=${4:-$dir/privkey.pem} backup failed=0
    [[ $cert != "$key" && ! -L $cert && ! -L $key && ! -d $cert && ! -d $key ]] || return 1
    _den_cert_pair_check "$1" "$2" || { den_log_error "证书过期、不可读或私钥不匹配"; return 1; }
    mkdir -p "$(dirname "$cert")" || return 1
    backup=$(mktemp -d "$(dirname "$cert")/.renew.XXXXXXXX") || return 1
    trap 'if [[ $failed == 0 ]]; then rm -rf "$backup"; fi' EXIT
    if [[ -e $cert ]]; then den_atomic_write_file "$backup/cert" "$cert" 0600 || return 1; fi
    if [[ -e $key ]]; then den_atomic_write_file "$backup/key" "$key" 0600 || return 1; fi
    if den_atomic_write_file "$cert" "$1" "$mode" && den_atomic_write_file "$key" "$2" 0600; then
        if [[ $activate == 0 ]]; then return 0; fi
        if [[ $kind == server ]]; then
            "${DEN_NGINX_BIN:-nginx}" -t >/dev/null 2>&1 && den_svc_reload nginx && return 0
        elif [[ ! -f $conf ]]; then
            return 0
        elif "${DEN_XRAY_BIN:-xray}" run -test -config "$conf" >/dev/null 2>&1; then
            restart=1
            den_svc_restart den-xray && return 0
        fi
    fi
    if [[ -f $backup/key ]]; then
        den_atomic_write_file "$key" "$backup/key" 0600 || failed=1
    else
        rm -f "$key" || failed=1
    fi
    if [[ -f $backup/cert ]]; then
        den_atomic_write_file "$cert" "$backup/cert" "$mode" || failed=1
    else
        rm -f "$cert" || failed=1
    fi
    if [[ $failed == 0 && $restart == 1 && -f $backup/cert && -f $backup/key ]]; then
        den_svc_restart den-xray || den_log_error '恢复旧证书后重启失败'
    fi
    den_log_error '证书替换或激活失败'
    [[ $failed == 0 ]] || den_log_error "证书回滚失败，备份保留在 $backup"
    return 1
)

den_render_bbr() {
    cat <<'EOF'
net.core.default_qdisc=fq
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
}

_den_xray_test_staged() (
    local conf=$1 prefix=$2 c=$2-fullchain.pem k=$2-privkey.pem
    umask 077
    jq -se 'length==1 and (.[0]|type=="object")' "$conf" >/dev/null || return 1
    if [[ -f $c || -f $k ]]; then
        [[ -s $c && -s $k ]] || return 1
        jq -e --arg c "$c" --arg k "$k" '
            (.inbounds[] | select(.streamSettings.tlsSettings.certificates!=null) |
             .streamSettings.tlsSettings.certificates) = [{certificateFile:$c,keyFile:$k}]' \
            "$conf" > "${prefix%/*}/test.json" || return 1
        conf=${prefix%/*}/test.json
    fi
    "${DEN_XRAY_BIN:-xray}" run -test -config "$conf" >/dev/null 2>&1
)

den_home_cert_manifest() {
    jq -r --arg p "$2" '(if $p=="fwd0" then .client.fwd0 else .relay.rproxyS end).cert |
        "\($p)-fullchain.pem|\(.certFile)|0600","\($p)-privkey.pem|\(.keyFile)|0600"' "$1"
}
