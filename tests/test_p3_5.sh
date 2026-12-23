#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -P "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.p3_5.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
source "$root/lib/menu.sh"

den_load_state() { role=$menu_role; }
den_menu_run() {
    printf '<%s>' "$@" >> "$tmp/dispatch"
    printf '\n' >> "$tmp/dispatch"
}
den_log_error() { printf '%s\n' "$*" >&2; }
read() {
    if [[ ${2:-} == token ]]; then printf '%s\n' "$1" >> "$tmp/token-read"; fi
    builtin read "$@"
}

passed=0
check() {
    if ! "$@"; then
        printf '失败 行 %s (%s)\n' "${BASH_LINENO[0]}" "$1" >&2
        exit 1
    fi
    passed=$((passed+1))
}
menu() {
    local menu_role=$1 input=$2
    : > "$tmp/dispatch"
    : > "$tmp/token-read"
    den_cmd_menu > "$tmp/out" 2> "$tmp/err" <<< "$input"
}
dispatch() {
    printf '%s\n' "$@" > "$tmp/expected"
    diff -u "$tmp/expected" "$tmp/dispatch"
}
labels() {
    local label
    while IFS= read -r label; do
        grep -Fq -- "$label" "$tmp/err" || { printf '缺少菜单文字 %s\n' "$label" >&2; return 1; }
    done
}

for menu_role in server landing; do
    menu "$menu_role" $'9\n1\n0\n10\n1\n0\n11\n1\n0\n0'
    check dispatch '<ipv6><status>' '<ddns><status>' '<kernel><status>'
    check labels <<'LABELS'
1) 查看状态  2) 列出用户  3) 查看用户配对信息与二维码
8) 更新 den
LABELS
    if [[ $menu_role == server ]]; then
        check labels <<'LABELS'
4) 新增用户  5) 删除用户  6) 应用当前配置  7) 导入/更换证书
LABELS
    else
        check labels <<'LABELS'
4) 新增用户  5) 删除用户  6) 导入/更换证书  7) 应用当前配置
LABELS
    fi
done

menu relay $'10\n1\n0\n11\n1\n0\n12\n1\n0\n0'
check dispatch '<ipv6><status>' '<ddns><status>' '<kernel><status>'
check labels <<'LABELS'
1) 查看状态  2) 列出 L4 转发  3) 新增 L4 转发  4) 删除 L4 转发
5) 刷新域名转发  6) 内网穿透服务端 (RproxyS)  7) 导入/更换 RproxyS 证书
8) 应用当前配置  9) 更新 den
LABELS

menu client $'17\n1\n0\n18\n1\n0\n19\n1\n0\n20\n1\n0\n21\n1\n0\n22\n1\n0\n0'
check dispatch '<adblock><status>' '<wg><status>' '<ipv6><status>' '<ddns><status>' '<perf><status>' '<kernel><status>'
check labels <<'LABELS'
1) 查看状态  2) 列出节点  3) 导入 vless:// 链接新增节点
4) 逐项手填新增节点  5) 手动切换主节点  6) 单节点测延迟
7) 删除节点  8) 更新分流规则  9) 应用当前配置
10) 新增落地节点（无 DoH）  11) 内网穿透客户端 (RproxyC)
12) 回家代理 (FWD0)  13) 导入/更换 FWD0 证书
14) 申请 SSL 证书 (Cloudflare DNS-01)  15) 证书同步管理 (SSH 推送)
16) 更新 den
LABELS

menu server $'9\n1\n2\n3\n0\n0'
check dispatch '<ipv6><status>' '<ipv6><enable>' '<ipv6><disable>'

menu landing $'10\n1\n2\nhome.example.com\n\n\n\n\n\n3\n4\n5\n0\n0'
check dispatch '<ddns><status>' '<ddns><enable><--domain><home.example.com><--ipv4><--no-ipv6><--interval><5>' \
    '<ddns><disable>' '<ddns><run>' '<ddns><run><--force>'
check grep -Fxq -- '-rs' "$tmp/token-read"

: > "$tmp/dispatch"
: > "$tmp/token-read"
(
    menu_role=client
    set -x
    den_cmd_menu
) > "$tmp/out" 2> "$tmp/err" <<'INPUT'
20
2
home.example.com
fake-ddns-token-p3-5
N
Y
y
15
0
0
INPUT
check dispatch '<ddns><enable><--domain><home.example.com><--cf-token><fake-ddns-token-p3-5><--no-ipv4><--ipv6><--proxied><--interval><15>'
check grep -Fxq -- '-rs' "$tmp/token-read"
no_token_output() { ! grep -Fq 'fake-ddns-token-p3-5' "$tmp/out" "$tmp/err"; }
check no_token_output

for response in '' n yes; do
    menu relay $'12\n2\n'"$response"$'\n3\n\n'"$response"$'\n0\n0'
    check test ! -s "$tmp/dispatch"
    check test "$(grep -c '不会自动重启 (y/N)' "$tmp/err")" -eq 2
    check test "$(grep -c '已取消安装内核' "$tmp/err")" -eq 2
done
menu relay $'12\n1\n2\ny\n3\n\ny\n3\nx64v1\nY\n0\n0'
check dispatch '<kernel><status>' '<kernel><install><zabbly><--yes>' \
    '<kernel><install><xanmod><--variant><x64v3><--yes>' '<kernel><install><xanmod><--variant><x64v1><--yes>'

menu client $'17\n1\n2\n3\n4\n5\nallow.example.com\n6\nallow.example.com\n7\nblock.example.com\n8\nblock.example.com\n0\n0'
check dispatch '<adblock><status>' '<adblock><enable>' '<adblock><disable>' '<adblock><list>' \
    '<adblock><allow><allow.example.com>' '<adblock><unallow><allow.example.com>' \
    '<adblock><block><block.example.com>' '<adblock><unblock><block.example.com>'

menu client $'18\n1\n2\nhome.example.com\n\n\n\n\n\n2\nhome.example.com\n51821\n51822\n172.16.67.1/24\n1380\nwg1\n3\n4\n5\nphone\n\n\n5\nlaptop\n172.16.67.5/32\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n6\nphone\n7\n\n7\nlaptop\n0\n0'
check dispatch '<wg><status>' '<wg><enable><--endpoint><home.example.com>' \
    '<wg><enable><--endpoint><home.example.com><--listen-port><51821><--public-port><51822><--subnet><172.16.67.1/24><--mtu><1380><--iface><wg1>' \
    '<wg><disable>' '<wg><peer><list>' '<wg><peer><add><phone>' \
    '<wg><peer><add><laptop><--address><172.16.67.5/32><--public-key><AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=>' \
    '<wg><peer><del><phone>' '<wg><peer><show><--qr>' '<wg><peer><show><laptop><--qr>'

menu client $'21\n1\n2\n3\n4\n\n4\n500mbit\n5\n0\n0'
check dispatch '<perf><status>' '<perf><flowtable><enable>' '<perf><flowtable><disable>' \
    '<perf><cake><enable>' '<perf><cake><enable><--bandwidth><500mbit>' '<perf><cake><disable>'

printf 'p3_5: %d passed, 0 failed\n' "$passed"
