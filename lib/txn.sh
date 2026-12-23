#!/usr/bin/env bash

_den_txn_paths() {
    DEN_TXN_DIR="$DEN_ETC_DIR/.txn"
    DEN_TXN_JOURNAL="$DEN_TXN_DIR/journal.json"
    DEN_TXN_BACKUP_DIR="$DEN_TXN_DIR/backup"
    DEN_TXN_LOCK_DIR="$DEN_RUN_DIR/apply.lock"
}
_den_txn_paths

_den_file_mode() {
    local mode
    mode=$(stat -f '%Lp' "$1" 2>/dev/null) && [[ "$mode" =~ ^[0-7]{1,4}$ ]] && {
        printf '%s\n' "$mode"; return 0
    }
    stat -c '%a' "$1"
}

den_txn_lock() {
    _den_txn_paths
    (umask 077; mkdir -p "$DEN_RUN_DIR" && mkdir "$DEN_TXN_LOCK_DIR") 2>/dev/null || {
        den_log_error '无法获取事务锁，可能已有事务运行'; return 1
    }
    (umask 077; printf '%s\n' "$$" > "$DEN_TXN_LOCK_DIR/pid") || {
        den_txn_unlock; return 1
    }
}

den_txn_unlock() {
    local lock_dir="$DEN_RUN_DIR/apply.lock"
    rm -f "$lock_dir/pid" && rmdir "$lock_dir"
}

den_atomic_write_file() (
    local dest="$1" src="$2" mode="$3" parent tmp
    umask 077
    [[ -f "$src" && ! -d "$dest" && "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    parent=$(dirname "$dest") || return 1
    mkdir -p "$parent" || return 1
    tmp=$(mktemp "$parent/.den.XXXXXXXX") || return 1
    chmod "$mode" "$tmp" && cat < "$src" > "$tmp" && mv -f "$tmp" "$dest" && return 0
    rm -f "$tmp"
    return 1
)

_den_txn_restore() {
    local entry="$1" dest backup mode
    dest=$(jq -er '.dest | select(type == "string" and startswith("/"))' <<< "$entry") || return 1
    case $(jq -r '.existed | select(type == "boolean")' <<< "$entry") in
        true)
            backup=$(jq -er '.backup' <<< "$entry") || return 1
            mode=$(jq -er '.mode' <<< "$entry") || return 1
            [[ "$backup" == "$DEN_TXN_BACKUP_DIR/"* && -f "$backup" ]] || return 1
            den_atomic_write_file "$dest" "$backup" "$mode" ;;
        false)
            if [[ -e "$dest" || -L "$dest" ]]; then rm -f "$dest"; fi ;;
        *) return 1 ;;
    esac
}

_den_txn_rollback() (
    local hook="${1:-}" before_restore="${2:-}" entries entry failed=0 index=0
    _den_txn_paths
    umask 077
    local TMPDIR="$DEN_TXN_DIR"
    export TMPDIR
    entries=$(jq -cse '
        if length != 1 or (.[0].files | type) != "array" then error("journal") else
        .[0] | (.files | reverse[]),
        {dest:.stateFile, existed:.stateExisted, backup:.stateBackup, mode:.stateMode} end
    ' "$DEN_TXN_JOURNAL" 2>/dev/null) || { den_log_error '事务日志无法读取，保留事务'; return 1; }
    if [[ -n $before_restore ]]; then
        "$before_restore" || { den_log_error '恢复文件前的回滚钩子失败，保留事务'; return 1; }
    fi
    while IFS= read -r entry; do
        index=$((index + 1))
        if ! _den_txn_restore "$entry"; then
            den_log_error "逆序恢复第 $index 项失败"
            failed=1
        fi
    done <<< "$entries"
    if [[ -n "$hook" ]]; then
        "$hook" || { den_log_error "回滚钩子失败，退出码 $?"; failed=1; }
    fi
    if [[ "$failed" != 0 ]]; then
        den_log_error '回滚未完成，保留 .txn 以便重试'
        return 1
    fi
    rm -rf "$DEN_TXN_DIR"
)

den_txn_recover_if_needed() {
    _den_txn_paths
    [[ -e "$DEN_TXN_JOURNAL" ]] || return 0
    den_log_warn '发现未提交事务，开始回滚'
    _den_txn_rollback "$@"
}

_den_txn_manifest() {
    local staging="$1" manifest="$2" line relative dest mode parent
    [[ -f "$manifest" && ! -L "$manifest" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        [[ "$line" =~ ^([^|]+)\|(/[^|]+)\|(0?[0-7]{3})$ ]] || return 1
        relative=${BASH_REMATCH[1]}
        dest=${BASH_REMATCH[2]}
        mode=${BASH_REMATCH[3]}
        [[ "$relative" != /* && "$relative" != *..* && -f "$staging/$relative" && ! -L "$staging/$relative" ]] || return 1
        parent=$(cd -P "$staging/$(dirname "$relative")" && pwd -P) || return 1
        [[ "$parent/" == "$staging/"* ]] || return 1
        [[ "$dest" != */ && "$dest/" != */../* && "$dest" != "$state_file" && "$dest" != "$prev_file" ]] || return 1
        [[ "$dest" != "$DEN_TXN_DIR/"* && "$dest" != "$staging/"* && "$dest" != "$DEN_TXN_LOCK_DIR/"* ]] || return 1
        printf '%s|%s|%s\n' "$relative" "$dest" "$mode" || return 1
    done < "$manifest"
}

_den_txn_snapshot() {
    local dest="$1" backup="$DEN_TXN_BACKUP_DIR/$2" existed=false mode=600
    [[ ! -L "$dest" ]] || return 1
    if [[ -e "$dest" ]]; then
        [[ -f "$dest" ]] || return 1
        mode=$(_den_file_mode "$dest") || return 1
        den_atomic_write_file "$backup" "$dest" 0600 || return 1
        existed=true
    fi
    jq -cn --arg dest "$dest" --arg backup "$backup" --arg mode "$mode" --argjson existed "$existed" \
        '{dest:$dest, backup:$backup, mode:$mode, existed:$existed}'
}

_den_txn_prepare() {
    local relative dest mode count=0
    mkdir "$DEN_TXN_BACKUP_DIR" || return 1
    _den_txn_snapshot "$state_file" state > "$DEN_TXN_DIR/entries" || return 1
    while IFS='|' read -r relative dest mode; do
        count=$((count + 1))
        _den_txn_snapshot "$dest" "$count" >> "$DEN_TXN_DIR/entries" || return 1
    done < "$plan"
    if [[ -f "$state_file" ]]; then
        _den_txn_snapshot "$prev_file" previous >> "$DEN_TXN_DIR/entries" || return 1
    fi
    jq -s '.[0] as $state | {phase:"prepared", files:.[1:], stateFile:$state.dest,
        stateBackup:$state.backup, stateMode:$state.mode, stateExisted:$state.existed,
        isFirstInstall:($state.existed | not)}' "$DEN_TXN_DIR/entries" > "$DEN_TXN_DIR/prepared" || return 1
    den_atomic_write_file "$DEN_TXN_JOURNAL" "$DEN_TXN_DIR/prepared" 0600
}

_den_txn_activate() {
    jq '.phase = "swapped"' "$DEN_TXN_JOURNAL" > "$DEN_TXN_DIR/swapped" || return 1
    den_atomic_write_file "$DEN_TXN_JOURNAL" "$DEN_TXN_DIR/swapped" 0600 || return 1
    "$activate_fn" || return 1
    if [[ -n "$health_fn" ]]; then "$health_fn" || return 1; fi
    if [[ -f "$DEN_TXN_BACKUP_DIR/state" ]]; then
        den_atomic_write_file "$prev_file" "$DEN_TXN_BACKUP_DIR/state" 0600 || return 1
    fi
    den_atomic_write_file "$state_file" "$candidate" 0600
}

den_txn_apply() (
    local candidate="$1" render_fn="$2" validate_fn="$3" activate_fn="$4" health_fn="${5:-}" hook="${6:-}"
    local before_restore=${7:-}
    local staging='' manifest plan relative dest mode count=0 state_file="$DEN_STATE_FILE" prev_file="$DEN_STATE_PREV_FILE"
    if [[ "$state_file" == "$_DEN_INITIAL_ETC_DIR/state.json" ]]; then state_file="$DEN_ETC_DIR/state.json"; fi
    if [[ "$prev_file" == "$_DEN_INITIAL_ETC_DIR/state.prev.json" ]]; then prev_file="$DEN_ETC_DIR/state.prev.json"; fi
    umask 077
    den_require_jq && den_txn_lock || return 1
    trap 'if [[ -n "$staging" ]]; then rm -rf "$staging"; fi; den_txn_unlock' EXIT
    den_txn_recover_if_needed "$hook" "$before_restore" || return 1
    den_state_validate "$candidate" || return 1
    mkdir -p "$DEN_ETC_DIR" || return 1
    local base
    base=$(cd -P "$DEN_ETC_DIR" && pwd -P) || return 1
    staging=$(mktemp -d "$base/.staging.XXXXXXXX") || return 1
    manifest="$staging/manifest"
    "$render_fn" "$candidate" "$staging" "$manifest" || return 1
    plan=$(mktemp "$staging/.plan.XXXXXXXX") || return 1
    _den_txn_manifest "$staging" "$manifest" > "$plan" || { den_log_error '候选文件清单无效'; return 1; }
    "$validate_fn" "$candidate" "$staging" "$manifest" || return 1
    mkdir "$DEN_TXN_DIR" || return 1
    _den_txn_prepare || { rm -rf "$DEN_TXN_DIR"; return 1; }
    while IFS='|' read -r relative dest mode; do
        if ! den_atomic_write_file "$dest" "$staging/$relative" "$mode"; then
            _den_txn_rollback "$hook" "$before_restore" || return 1
            return 1
        fi
        count=$((count + 1))
        if [[ "${DEN_TXN_CRASH_AFTER_SWAP_N:-}" == "$count" ]]; then
            den_log_error "模拟中断：已替换 $count 个文件"
            return 1
        fi
    done < "$plan"
    if ! _den_txn_activate; then
        _den_txn_rollback "$hook" "$before_restore" || return 1
        return 1
    fi
    rm -rf "$DEN_TXN_DIR"
)
