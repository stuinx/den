#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d "$root/tests/.step2.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export TMPDIR="$tmp" DEN_ETC_DIR="$tmp/etc" DEN_RUN_DIR="$tmp/run"
unset DEN_STATE_FILE DEN_STATE_PREV_FILE DEN_TXN_CRASH_AFTER_SWAP_N
source "$root/lib/common.sh"
source "$root/lib/state.sh"
source "$root/lib/txn.sh"
passed=0
failed=0
check() {
    if "$@" >out 2>err; then
        passed=$((passed + 1))
    else
        printf 'FAIL: %s\n' "$*" >&2
        cat err >&2
        failed=$((failed + 1))
    fi
}
reject() { ! "$@"; }
invalid() {
    jq "$2" "$1" >bad && reject den_state_validate bad
}

jq -n '{schemaVersion:1, role:"server", server:{domain:"test.invalid",port:443,path:"/api",
    users:[{id:"one",uuid:"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}],cert:{certFile:"cert",keyFile:"key"}}}' >server
jq -n '{schemaVersion:1,role:"client",client:{lanInterface:"eth0",lanCidr:"10.0.0.0/24",
    chinaDns:["10.0.0.1","10.0.0.2:53"],primaryTag:"two",nodes:[("one","two") as $tag |
    {tag:$tag,domain:"test.invalid",port:443,path:"/api",uuid:"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    protocol:"vless",transport:"xhttp",tls:true,sni:"test.invalid"}]}}' >client
jq '.client |= (.nodes=[] | .primaryTag="")' client >empty
for file in server client empty; do check den_state_validate "$file"; done
printf '{' >bad
check reject den_state_validate bad
for rule in '.schemaVersion="1"' '.schemaVersion=2' '.role="bad"' '.server.port=0' '.server.port=65536' \
    '.server.port=1.5' '.server.path="/"' '.server.path="/dq"' '.server.path="/dq/x"' '.server.domain="a/b"' \
    '.server.users += [.server.users[0] | .uuid="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"]' \
    '.server.users += [.server.users[0] | .id="two" | .uuid |= ascii_upcase]' '.server.cert.keyFile=""'; do
    check invalid server "$rule"
done
for rule in '.lanCidr="256.0.0.0/24"' '.lanCidr="1.2.3.4/33"' '.chinaDns=[]' '.chinaDns=["a"]' \
    '.chinaDns=["1.2.3.4:65536"]' '.nodes[1].tag="one"' '.primaryTag="missing"' '.nodes=[]' \
    '.nodes[0].protocol="other"' '.nodes[0].transport="ws"' '.nodes[0].tls=false' '.nodes[0].tag="!"'; do
    check invalid client ".client |= ($rule)"
done
check test "$(den_format_endpoint host 443)" = host
check test "$(den_format_endpoint host 8443)" = host:8443
check test "$(den_format_doh_url host 443)" = https://host/dq
check test "$(den_format_doh_url host 8443)" = https://host:8443/dq
check reject den_format_endpoint host 0
check reject den_format_endpoint host 65536
check reject den_format_endpoint '' 443
check test "$(den_state_get_primary_node client)" = "$(jq -c '.client.nodes[1]' client)"
den_state_get_primary_node empty >primary
check test ! -s primary

first="$tmp/live/a"
second="$tmp/live/b"
mkdir live "$DEN_ETC_DIR"
printf old1 > "$first"
printf old2 > "$second"
chmod 0644 "$second"
cp server "$DEN_STATE_FILE"
render() {
    printf new1 > "$2/a" && printf new2 > "$2/b" &&
        printf 'a|%s|0600\n\nb|%s|0600\n' "$first" "$second" > "$3"
}
unsafe() {
    ln -s "$tmp/live" "$2/link" && printf 'link/a|%s|0600\n' "$second" > "$3"
}
blocked_parent() {
    render "$@" && printf 'b|%s/child|0600\n' "$first" >> "$3"
}
rolled_back() { printf yes >hook_called; }
clean() {
    [[ ! -e "$DEN_TXN_DIR" && ! -e "$DEN_TXN_LOCK_DIR" ]] && ! compgen -G "$DEN_ETC_DIR/.staging.*"
}
unchanged() {
    [[ $(cat "$first") == old1 && $(cat "$second") == old2 && $(_den_file_mode "$first") == 600 &&
        $(_den_file_mode "$second") == 644 ]] && cmp server "$DEN_STATE_FILE" && clean
}
crash() { DEN_TXN_CRASH_AFTER_SWAP_N=1 den_txn_apply client render true true; }
check reject den_txn_apply bad render true true
check unchanged
check reject den_txn_apply client unsafe true true
check unchanged
check reject den_txn_apply client render false true
check unchanged
check reject den_txn_apply client blocked_parent true true '' rolled_back
check test -s hook_called
check unchanged
for stage in activate health; do
    activate=true health=true
    if [[ "$stage" == activate ]]; then activate=false; else health=false; fi
    rm -f hook_called
    check reject den_txn_apply client render true "$activate" "$health" rolled_back
    check test -s hook_called
    check unchanged
done
check reject crash
check test "$(cat "$first")" = new1
check test "$(cat "$second")" = old2
check jq -e '.phase=="prepared" and .isFirstInstall==false' "$DEN_TXN_JOURNAL"
for file in "$DEN_TXN_DIR" "$DEN_TXN_BACKUP_DIR"; do check test "$(_den_file_mode "$file")" = 700; done
for file in "$DEN_TXN_JOURNAL" "$DEN_TXN_BACKUP_DIR"/*; do check test "$(_den_file_mode "$file")" = 600; done
check den_txn_recover_if_needed
check unchanged
check reject crash
mv "$DEN_TXN_BACKUP_DIR/1" saved
check reject den_txn_recover_if_needed
check test -f "$DEN_TXN_JOURNAL"
mv saved "$DEN_TXN_BACKUP_DIR/1"
check den_txn_recover_if_needed
check unchanged
check reject crash
check reject den_txn_apply client render false true
check unchanged
check reject den_txn_apply client render true false '' false
check test -f "$DEN_TXN_JOURNAL"
check den_txn_recover_if_needed
check unchanged
check den_txn_lock
check reject den_txn_apply client render true true
check test -s "$DEN_TXN_LOCK_DIR/pid"
check den_txn_unlock
check unchanged
check den_txn_apply client render true true true
check cmp server "$DEN_STATE_PREV_FILE"
check cmp client "$DEN_STATE_FILE"
check test "$(cat "$first")" = new1
check test "$(cat "$second")" = new2
for file in "$first" "$second" "$DEN_STATE_FILE" "$DEN_STATE_PREV_FILE"; do check test "$(_den_file_mode "$file")" = 600; done
check clean
DEN_ETC_DIR="$tmp/fresh"
DEN_RUN_DIR="$tmp/fresh-run"
first="$tmp/new/a"
second="$tmp/new/b"
first_install_failed() { touch "$DEN_ETC_DIR/state.json"; return 1; }
check reject den_txn_apply client render true first_install_failed
check test ! -e "$first"
check test ! -e "$second"
check test ! -e "$DEN_ETC_DIR/state.json"
check reject crash
check jq -e '.isFirstInstall' "$DEN_ETC_DIR/.txn/journal.json"
check den_txn_recover_if_needed
check test ! -e "$first"
check test ! -e "$second"
check test ! -e "$DEN_ETC_DIR/state.json"
check clean
printf 'step2: %d passed, %d failed\n' "$passed" "$failed"
[[ "$failed" == 0 ]]
