#!/usr/bin/env bash

DEN_SCHEMA_VERSION=1
DEN_STATE_FILE="${DEN_STATE_FILE:-${DEN_ETC_DIR}/state.json}"
DEN_STATE_PREV_FILE="${DEN_STATE_PREV_FILE:-${DEN_ETC_DIR}/state.prev.json}"
_DEN_INITIAL_ETC_DIR="$DEN_ETC_DIR"

den_require_jq() {
    command -v jq >/dev/null || { den_log_error '需要 jq'; return 1; }
}

den_format_endpoint() {
    local domain="${1:-}" port="${2:-}"
    [[ -n "$domain" && "$port" =~ ^[0-9]+$ ]] || return 1
    port="${port#"${port%%[!0]*}"}"
    [[ -n "$port" && ${#port} -le 5 && "$port" -le 65535 ]] || return 1
    if [[ "$port" == 443 ]]; then
        printf '%s\n' "$domain"
    else
        printf '%s:%s\n' "$domain" "$port"
    fi
}

den_format_doh_url() {
    local endpoint
    endpoint=$(den_format_endpoint "$@") || return 1
    printf 'https://%s/dq\n' "$endpoint"
}

den_state_validate() {
    local file="${1:-}"
    den_require_jq || return 1
    if [[ -f "$file" && -r "$file" ]] && jq -se '
        def text: type == "string" and length > 0;
        def token: text and (test("\\s") | not);
        def domain: token and (contains("/") | not);
        def path: token and startswith("/");
        def port: type == "number" and floor == . and . >= 1 and . <= 65535;
        def uuid: text and test("\\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z"; "i");
        def distinct(f): length == (unique_by(f) | length);
        def ipv4: split(".") | length == 4 and all(.[];
            test("\\A(0|[1-9][0-9]{0,2})\\z") and tonumber <= 255);
        def ipv6:
            def groups: if .=="" then [] else split(":") end;
            text and contains(":") and
            ((contains(".")|not) or (split(":")[-1] | ipv4)) and (
                (if contains(".") then sub("[^:]+\\z";"0:0") else . end) |
                split("::") as $parts |
                ([$parts[] | groups[]]) as $groups |
                all($groups[];test("\\A[0-9A-Fa-f]{1,4}\\z")) and
                (if ($parts|length)==1 then ($groups|length)==8
                 else ($parts|length)==2 and ($groups|length)<8 end)
            );
        def ipv6_option: (has("ipv6")|not) or (.ipv6|type=="boolean");
        def cidr: text and (split("/") | length == 2 and (.[0] | ipv4)
            and (.[1] | test("\\A(0|[1-9][0-9]?)\\z") and tonumber <= 32));
        def dns: text and (split(":") | (.[0] | ipv4) and (length == 1 or
            (length == 2 and (.[1] | test("\\A[0-9]+\\z") and (tonumber | port)))));
        def server: type == "object" and (.domain | domain) and (.port | port)
            and (.path | path and . != "/" and . != "/dq" and (startswith("/dq/") | not))
            and (.users | type == "array" and all(.[]; type == "object" and
                (.id | text) and (.uuid | uuid)) and distinct(.id) and distinct(.uuid | ascii_downcase))
            and (.cert | type == "object" and (.certFile | text) and (.keyFile | text));
        def hostname: token and length<=253 and test("[A-Za-z]") and
            (split(".") | all(.[]; test("\\A[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\z")));
        def host: text and (ipv4 or hostname);
        def landing: type=="object" and ipv6_option and (.domain|hostname) and
            (.listenPort|port) and (.publicPort|port) and
            (.path|test("[[:cntrl:]]|\\.\\.|//")|not) and
            ((.port=.listenPort)|server) and
            ((has("connectHost")|not) or (.connectHost|host)) and
            ((has("connectPort")|not) or (.connectPort|port));
        def forward: type=="object" and (.name|text and test("\\A[A-Za-z0-9_-]+\\z")) and
            (.listenPort|port) and (.publicPort|port) and (.targetHost|host or ipv6) and
            (.targetPort|port) and (.proto=="tcp" or .proto=="udp" or .proto=="tcp,udp");
        def feature(k; check): (has(k)|not) or
            (.[k] | type=="object" and (.enabled==false or (.enabled==true and check)));
        def domain_list(k): (has(k)|not) or
            (.[k] | type=="array" and all(.[];hostname) and distinct(.));
        def adblock: type=="object" and (.enabled|type=="boolean") and domain_list("allow") and domain_list("block");
        def ddns: .provider=="cloudflare" and (.domain|hostname) and (.tokenFile|text)
            and (.ipv4|type=="boolean") and (.ipv6|type=="boolean") and (.ipv4 or .ipv6)
            and (.proxied|type=="boolean")
            and (.intervalMin|type=="number" and floor==. and .>=1 and .<=1440);
        def certificate: type=="object" and (.certFile|text) and (.keyFile|text);
        def mapping: type=="object" and all([.name,.tag][]; text and test("\\A[A-Za-z0-9_-]+\\z")) and
            (.extPort|port) and (.proto=="tcp" or .proto=="udp" or .proto=="tcp,udp");
        def sockets: .extPort as $p | .proto | split(",")[] | [.,$p];
        def tunnel: (.uuid|uuid) and (.security=="tls" or .security=="none") and
            (.mappings|type=="array" and all(.[];mapping) and distinct(.name) and distinct(.tag));
        def rps: tunnel and (.listenPort|port) and (.publicPort|port) and
            ((.security=="none" and (has("domain")|not)) or (.domain|hostname)) and
            ((.security=="none" and (has("cert")|not)) or (.cert|certificate));
        def rpc: tunnel and (.serverHost|host) and (.serverPort|port) and
            ((.security=="none" and (has("sni")|not)) or (.sni|hostname)) and
            all(.mappings[]; (.targetHost|host) and (.targetPort|port)) and
            ([.mappings[]|sockets]|distinct(.));
        def fwd0: (.domain|hostname) and (.publicHost|host) and (.publicPort|port) and
            (.listenPort!=12345 and .listenPort!=10808) and
            (.path|test("[[:cntrl:]]|\\.\\.|//")|not) and ((.port=.listenPort)|server);
        def wg_key: type=="string" and test("\\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\\z");
        def wg_subnet: cidr and (split("/") | (.[1]|tonumber) as $prefix |
            (pow(2;32-$prefix)) as $size |
            ((.[0] | split(".") | reduce .[] as $octet (0; . * 256 + ($octet|tonumber))) % $size) as $offset |
            $prefix>=8 and $prefix<=30 and $offset>0 and $offset<($size-1));
        def wg_peer: type=="object" and (.name|text and test("\\A[A-Za-z0-9_-]+\\z")) and
            (.address|cidr and endswith("/32")) and (.publicKey|wg_key) and
            ((has("privateKeyFile")|not) or (.privateKeyFile|type=="string"));
        def wg($client):
            (.interface|text and test("\\A[a-zA-Z0-9_-]{1,15}\\z") and .!=$client.lanInterface) and
            (.endpointHost|host or ipv6) and (.listenPort|port and .!=12345 and .!=10808 and
                ($client.fwd0.enabled!=true or .!=$client.fwd0.listenPort)) and (.publicPort|port) and
            (.subnetCidr|wg_subnet) and (.mtu|type=="number" and floor==. and .>=1280 and .<=1500) and
            (.privateKeyFile|text) and (.publicKey|wg_key) and
            (.peers|type=="array" and all(.[];wg_peer) and distinct(.name) and distinct(.address) and distinct(.publicKey));
        def relay: type=="object" and ipv6_option and (.engine=="auto" or .engine=="nft" or .engine=="xray") and
            (.forwards|type=="array" and all(.[];forward) and distinct(.name)) and
            feature("rproxyS";rps) and
            ([(.forwards[] | .extPort=.listenPort | sockets),
              (.rproxyS | select(.enabled==true) | ["tcp",.listenPort],(.mappings[]|sockets))] | distinct(.));
        def node: type == "object" and (.tag | text and test("\\A[a-zA-Z0-9_-]+\\z"))
            and (.domain | domain) and (.port | port) and (.uuid | uuid) and (.path | path)
            and ((has("hasDoH")|not) or (.hasDoH|type=="boolean")) and .protocol == "vless" and .transport == "xhttp" and .tls == true and (.sni | token);
        def perf: type=="object"
            and ((has("flowtable")|not) or (.flowtable|type=="boolean"))
            and ((has("cake")|not) or (.cake|type=="boolean"))
            and ((has("cakeBandwidth")|not) or
                (.cakeBandwidth | type=="string" and (.=="" or test("\\A[1-9][0-9]*[kKmMgG]?bit\\z"))));
        def client: type == "object" and ipv6_option and (.lanInterface | token) and (.lanCidr | cidr)
            and feature("rproxyC";rpc) and feature("fwd0";fwd0)
            and ((has("perf")|not) or (.perf|perf))
            and ((has("wireguard")|not) or (.wireguard|type=="object"))
            and (. as $client | .wireguard.enabled!=true or feature("wireguard";wg($client)))
            and ((has("adblock")|not) or (.adblock|adblock))
            and (.chinaDns | type == "array" and length > 0 and all(.[]; dns))
            and ((has("fallbackDoh")|not) or (.fallbackDoh|token and test("\\Ahttps://[A-Za-z0-9.-]+(:[0-9]+)?([/?][^|[:cntrl:]]*)?\\z")))
            and (.nodes | type == "array" and all(.[]; node) and distinct(.tag))
            and (.primaryTag as $primary | if .nodes == [] then $primary == ""
                else any(.nodes[]; .tag == $primary) end);
        length == 1 and (.[0] | type == "object" and .schemaVersion == 1 and feature("ddns";ddns) and
            ((.role=="landing" and (.landing|landing)) or (.role=="relay" and (.relay|relay)) or
            (.role == "server" and (.server | server and ipv6_option)) or (.role == "client" and (.client | client))))
    ' < "$file" >/dev/null 2>&1; then
        return 0
    fi
    den_log_error '状态文件不可读或不符合 schema v1'
    return 1
}

_den_ipv6_set() (
    local role=$1 state=$2 enabled=$3 out=$4 tmp
    [[ $enabled == true || $enabled == false ]] &&
        [[ ! $state -ef $out ]] && "_den_${role}_check" "$state" || return 1
    umask 077
    tmp=$(mktemp "${TMPDIR:-/tmp}/den-ipv6.XXXXXXXX") || return 1
    trap 'rm -f "$tmp"' EXIT
    jq --arg role "$role" --argjson ipv6 "$enabled" '.[$role].ipv6=$ipv6' "$state" > "$tmp" &&
        den_atomic_write_file "$out" "$tmp" 0600
)

_den_ipv6_status() {
    jq -r --arg role "$1" '.[$role].ipv6 |
        if .==true then "IPv6: on"
        elif .==false and $role=="client" then "IPv6: off (strict leak guard)"
        elif .==false then "IPv6: off"
        else "IPv6: off (legacy ipv4-only)" end' "$2"
}

den_state_get_primary_node() {
    den_state_validate "$1" || return 1
    jq -c 'select(.role == "client") | .client | .primaryTag as $tag | .nodes[] | select(.tag == $tag)' < "$1"
}
