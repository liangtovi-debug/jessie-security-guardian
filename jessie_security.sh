#!/bin/bash
# Jessie Security Guardian — user-level macOS scan.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    export PATH='/usr/bin:/bin:/usr/sbin:/sbin'
fi

guardian_dir=$(CDPATH='' cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || return 1 2>/dev/null || exit 1
# shellcheck source=lib/checks.sh
. "$guardian_dir/lib/checks.sh" || { return 1 2>/dev/null || exit 1; }

system_log() { /usr/bin/log "$@"; }

report() {
    local line
    line="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    if ! printf '%s\n' "$line" >> "$REPORT_FILE"; then
        ERROR_WRITING=1
        printf '%s\n' '无法写入扫描报告。' >&2
    fi
    printf '%s\n' "$line"
}

alert() {
    ALERTS=$((ALERTS + 1))
    report "告警：$1"
    if ! printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$ALERT_FILE"; then
        ERROR_WRITING=1
        printf '%s\n' '无法写入告警日志。' >&2
    fi
}

unavailable() {
    INCOMPLETE=$((INCOMPLETE + 1))
    report "检查未完成：$1"
}

# Only tighten permissions on the two dedicated output directories.
# Shared ancestors must already be controlled by the account running the scan.
prepare_directories() {
    local dir unsafe
    for dir in "$HOME/.openclaw" "$HOME/.openclaw/logs" "$HOME/.openclaw/state" "$LOG_DIR" "$STATE_DIR"; do
        if [[ ! -e $dir && ! -L $dir ]]; then
            mkdir -m 700 "$dir" || [[ -d $dir ]] || return 1
        fi
        [[ -d $dir && ! -L $dir && -O $dir ]] || return 1
        if [[ $dir == "$LOG_DIR" || $dir == "$STATE_DIR" ]]; then
            chmod 700 "$dir" || return 1
        else
            unsafe=$(find "$dir" -prune \( -perm -020 -o -perm -002 \) -print) || return 1
            [[ -z $unsafe ]] || return 1
        fi
    done
}

rotate_alerts() {
    local file_day archive
    if [[ -e $ALERT_FILE || -L $ALERT_FILE ]]; then
        [[ -f $ALERT_FILE && ! -L $ALERT_FILE && -O $ALERT_FILE ]] || return 1
        chmod 600 "$ALERT_FILE" || return 1
        file_day=$(date -r "$ALERT_FILE" +%Y%m%d) || return 1
        if [[ $file_day != "$(date +%Y%m%d)" ]]; then
            archive="$LOG_DIR/alerts_${file_day}_${WORK_DIR##*.}.log"
            [[ ! -e $archive && ! -L $archive ]] || return 1
            mv "$ALERT_FILE" "$archive" || return 1
        fi
    fi
}

main() (
    if [[ $# != 0 || $(uname -s) != Darwin ]]; then
        printf '%s\n' '用法：在 macOS 当前用户会话运行 bash jessie_security.sh。' >&2
        return 1
    fi
    if [[ ${HOME:-} != /* || $HOME == / || ! -d $HOME ]]; then
        printf '%s\n' '无法确定当前用户的主目录。' >&2
        return 1
    fi
    umask 077
    LC_ALL=C
    export LC_ALL
    LOG_DIR="$HOME/.openclaw/logs/security"
    STATE_DIR="$HOME/.openclaw/state/jessie-security"
    ALERT_FILE="$LOG_DIR/alerts.log"
    ALERTS=0
    INCOMPLETE=0
    ERROR_WRITING=0
    if ! prepare_directories; then
        printf '%s\n' '无法准备私有目录。请检查 ~/.openclaw 的所属用户、目录权限及符号链接。' >&2
        return 1
    fi
    # $$ can refer to the parent when sourced. Ask a child for this scan's PID.
    local scan_pid lock stamp
    scan_pid=$(/bin/sh -c 'printf "%s" "$PPID"') || return 1
    lock="$STATE_DIR/scan.lock"
    if ! shlock -p "$scan_pid" -f "$lock"; then
        printf '%s\n' '已有扫描在运行，或无法取得扫描锁。' >&2
        return 1
    fi
    WORK_DIR=''
    trap 'if [[ -n $WORK_DIR ]]; then rm -rf -- "$WORK_DIR"; fi; rm -f -- "$lock"' EXIT
    trap 'exit 1' HUP INT TERM
    WORK_DIR=$(mktemp -d "$STATE_DIR/.run.XXXXXXXX") || return 1
    stamp=$(date +%Y%m%d_%H%M%S) || return 1
    REPORT_FILE="$LOG_DIR/security_report_${stamp}_${WORK_DIR##*.}.log"
    (set -C; : > "$REPORT_FILE") || return 1
    if ! rotate_alerts; then
        printf '%s\n' '无法安全打开或归档 alerts.log。' >&2
        return 1
    fi
    report "杰西安全卫士：开始扫描"
    if ! run_checks; then
        unavailable "检查函数异常结束"
    fi
    if ! find "$LOG_DIR" -maxdepth 1 -type f \( \
        \( -name 'security_report_*.log' -mtime +6 \) -o \
        \( -name 'alerts_*.log' -mtime +29 \) \) -delete; then
        unavailable "过期日志清理失败"
    fi
    report "扫描汇总 alerts=$ALERTS incomplete=$INCOMPLETE"
    if (( ERROR_WRITING || INCOMPLETE )); then
        return 1
    fi
    if (( ALERTS == 0 )); then
        report "本次已检查项目未发现异常"
    fi
    (( ERROR_WRITING == 0 ))
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
