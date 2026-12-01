#!/bin/bash
# Run with /bin/bash tests/scan.sh. All simulated host state lives under TMPDIR.
set -u

REPO_DIR=$(cd "$(dirname "$0")/.." && pwd) || exit 1
HOST_OS=$(uname -s)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/jessie-scan.XXXXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

assert_count() {
    local actual
    actual=$(awk 'END { print NR + 0 }' "$2") || fail "cannot read fixture log"
    [ "$actual" = "$1" ] || fail "expected $1 entries in ${2##*/}, found $actual"
}

file_mode() {
    case "$HOST_OS" in
        Darwin) command stat -f '%Lp' "$1" ;;
        *) command stat -c '%a' "$1" ;;
    esac
}

assert_mode() {
    [ "$(file_mode "$2")" = "$1" ] || fail "expected permissions $1 on ${2##*/}"
}

prepare_home() {
    HOME="$WORK/$1 home"
    export HOME
    mkdir -p "$HOME/Library/LaunchAgents" "$HOME/.openclaw" || fail 'cannot create fixture home'
    JESSIE_HOSTS_FILE="$HOME/hosts"
    JESSIE_SSH_CONFIG="$HOME/sshd_config"
    printf '127.0.0.1 localhost\n' > "$JESSIE_HOSTS_FILE"
    printf 'PasswordAuthentication no\n' > "$JESSIE_SSH_CONFIG"
    export JESSIE_HOSTS_FILE JESSIE_SSH_CONFIG
    AUTH_N=0 SUDO_N=0 AUTH_ERROR=0 ADMIN_GROUP='root alice' HTTP_STATUS=200
    PROCESS_NAME='/usr/bin/sleep'
}

# Compact log fixtures contain the real per-event timestamp, a header, and
# non-record text. Message bodies deliberately include a private marker.
fixture_log() {
    local n phrase i
    case " $* " in
        *"authentication failure"*) n=$AUTH_N; phrase='authentication failure' ;;
        *"user not in sudoers"*) n=$SUDO_N; phrase='user not in sudoers' ;;
        *) return 64 ;;
    esac
    printf 'Timestamp               Ty Process[PID:TID]\n'
    printf 'Filtering the log data using "%s"\n' "$phrase"
    for ((i=0; i<n; i++)); do
        printf '2026-05-30 14:12:15.123 Df authd[42:abc] %s private-event-marker\n' "$phrase"
    done
    printf '    continuation: %s private-event-marker\n' "$phrase"
    printf '2026-05-30 note about %s without an event timestamp\n' "$phrase"
    printf '2026-05-30 14:12:15.456 Df authd[42:abc] unrelated event\n'
    if [ "$phrase" = 'authentication failure' ] && [ "$AUTH_ERROR" = 1 ]; then
        printf 'fixture access denied: private-event-marker\n' >&2
        return 1
    fi
    return 0
}

# Source the scanner before installing these fixture commands so the real
# system_log wrapper and every helper can first acquire its normal definition.
mock_host() {
    uname() { printf 'Darwin\n'; }
    if [ "$HOST_OS" != Darwin ]; then
        shlock() {
            [ "$1" = '-p' ] && [ "$3" = '-f' ] && [ ! -e "$4" ] || return 1
            printf '%s\n' "$2" > "$4"
        }
    fi
    ps() {
        case " $* " in
            *comm=*) printf '%s\n' "$PROCESS_NAME" ;;
            *) printf 'alice 123 /usr/bin/sleep --document keylogger-review.txt\n' ;;
        esac
    }
    pgrep() { return 0; }
    curl() { printf '%s' "$HTTP_STATUS"; }
    dscl() {
        case "$*" in
            '. -read /Groups/admin GroupMembership') printf 'GroupMembership: %s\n' "$ADMIN_GROUP" ;;
            '. -list /Users UniqueID') printf 'root 0\nalice 501\n' ;;
            *'accountPolicyData creationTime') printf 'creationTime: 1600000000\n' ;;
            *) return 1 ;;
        esac
    }
    lsof() { return 1; } # No matching sockets; stderr is empty.
}

load_scanner() {
    . "$REPO_DIR/jessie_security.sh" || fail 'could not source scanner'
    system_log() { fixture_log "$@"; }
    mock_host
}

capture_checks() {
    CAPTURE="$HOME/capture"
    WORK_DIR="$HOME/work"
    mkdir "$CAPTURE" "$WORK_DIR" || fail 'cannot create capture directories'
    : > "$CAPTURE/alerts"; : > "$CAPTURE/incomplete"; : > "$CAPTURE/reports"
    report() { printf '%s\n' "$*" >> "$CAPTURE/reports"; }
    alert() { printf '%s\n' "$*" >> "$CAPTURE/alerts"; }
    unavailable() { printf '%s\n' "$*" >> "$CAPTURE/incomplete"; }
}

check_log_case() {
    prepare_home "$1"
    load_scanner
    capture_checks
    AUTH_N=$2 SUDO_N=$3 AUTH_ERROR=$4
    check_system_logs
    assert_count "$5" "$CAPTURE/alerts"
    assert_count "$6" "$CAPTURE/incomplete"
    if grep -Fq 'private-event-marker' "$CAPTURE"/*; then
        fail 'raw event or private diagnostic copied into reports'
    fi
}

check_admin_baseline() {
    prepare_home admin
    load_scanner
    capture_checks
    STATE_DIR="$HOME/.openclaw/state/jessie-security"
    mkdir -p "$STATE_DIR" || fail 'cannot create state'
    check_accounts
    assert_count 0 "$CAPTURE/incomplete"
    assert_count 0 "$CAPTURE/alerts"
    [ -s "$STATE_DIR/admin-members" ] || fail 'missing baseline'
    assert_mode 600 "$STATE_DIR/admin-members"
    cp "$STATE_DIR/admin-members" "$HOME/original" || fail 'cannot copy initial baseline'
    ADMIN_GROUP='alice root'
    check_accounts
    assert_count 0 "$CAPTURE/alerts"
    ADMIN_GROUP='root alice new-admin'
    check_accounts
    assert_count 1 "$CAPTURE/alerts"
    cmp -s "$STATE_DIR/admin-members" "$HOME/original" || fail 'unexpected admin was trusted automatically'
}

check_process_match() {
    prepare_home process
    load_scanner
    capture_checks
    check_processes
    assert_count 0 "$CAPTURE/alerts"
    PROCESS_NAME='/opt/homebrew/bin/logkeys'
    check_processes
    assert_count 1 "$CAPTURE/alerts"
    assert_count 0 "$CAPTURE/incomplete"
}

check_full_scan() {
    local log_dir report_file result
    prepare_home full
    load_scanner
    log_dir="$HOME/.openclaw/logs/security"
    [ ! -e "$log_dir" ] || fail 'sourcing scanner created logs'
    AUTH_N=20 SUDO_N=3
    (umask 022; main) > "$HOME/first-output" 2>&1 || fail 'healthy simulated scan failed'
    set -- "$log_dir"/security_report_*.log
    [ "$#" = 1 ] && [ -f "$1" ] || fail 'expected one scan report'
    report_file=$1
    grep -Fq 'alerts=0 incomplete=0' "$report_file" || fail 'healthy summary has wrong counts'
    grep -Fq '本次已检查项目未发现异常' "$report_file" || fail 'healthy summary is missing'
    assert_mode 700 "$log_dir"
    assert_mode 700 "$HOME/.openclaw/state/jessie-security"
    assert_mode 600 "$report_file"

    HTTP_STATUS=503
    (umask 022; main) > "$HOME/second-output" 2>&1 || fail 'completed scan with an alert must return 0'
    report_file=$(grep -l 'alerts=1 incomplete=0' "$log_dir"/security_report_*.log) ||
        fail 'unhealthy gateway absent from summary'
    grep -Fq '503' "$log_dir/alerts.log" || fail 'HTTP failure absent from alert log'
    assert_mode 600 "$report_file"
    assert_mode 600 "$log_dir/alerts.log"

    HTTP_STATUS=200 AUTH_ERROR=1
    result=0
    (umask 022; main) > "$HOME/third-output" 2>&1 || result=$?
    [ "$result" = 1 ] || fail 'partial scan must return 1'
    report_file=$(grep -l 'alerts=0 incomplete=1' "$log_dir"/security_report_*.log) ||
        fail 'failed log query absent from summary'
    if grep -Fq '本次已检查项目未发现异常' "$report_file"; then
        fail 'partial scan reported a clean result'
    fi
    assert_mode 600 "$report_file"
    if grep -Fq 'private-event-marker' "$log_dir"/* "$HOME"/*-output; then
        fail 'full scan disclosed raw event data'
    fi
}

check_archive_retention() {
    local log_dir yesterday retained
    prepare_home archive
    load_scanner
    TZ=UTC0; export TZ
    case "$HOST_OS" in
        Darwin) yesterday=$(date -v-1d +%Y%m%d) ;;
        *) yesterday=$(date -d yesterday +%Y%m%d) ;;
    esac
    log_dir="$HOME/.openclaw/logs/security"
    mkdir -p "$log_dir/nested" || fail 'cannot create archive fixtures'
    printf 'previous-day alert\n' > "$log_dir/alerts.log"
    touch -t "${yesterday}1200" "$log_dir/alerts.log" || fail 'cannot set prior alert date'
    touch -t 200001011200 "$log_dir/security_report_expired.log" "$log_dir/alerts_expired.log" \
        "$log_dir/unrelated.log" "$log_dir/nested/security_report_expired.log" || fail 'cannot age fixtures'
    touch "$log_dir/security_report_recent.log" "$log_dir/alerts_recent.log" || fail 'cannot create recent logs'

    HTTP_STATUS=503
    main > "$HOME/output" 2>&1 || fail 'scan did not rotate alert log'
    set -- "$log_dir"/alerts_"${yesterday}"_*.log
    [ "$#" = 1 ] && [ -f "$1" ] || fail 'missing unique previous-day archive'
    [ "$(cat "$1")" = 'previous-day alert' ] || fail 'archive contents were changed'
    assert_mode 600 "$1"
    grep -Fq '503' "$log_dir/alerts.log" || fail 'new alert was not written to current log'
    if grep -Fq 'previous-day alert' "$log_dir/alerts.log"; then fail 'old alert remains in current log'; fi
    [ ! -e "$log_dir/security_report_expired.log" ] && [ ! -e "$log_dir/alerts_expired.log" ] ||
        fail 'expired scanner logs were retained'
    for retained in security_report_recent.log alerts_recent.log unrelated.log nested/security_report_expired.log; do
        [ -f "$log_dir/$retained" ] || fail "retention removed $retained"
    done
}

check_alert_symlink() {
    local log_dir target result
    prepare_home symlink
    load_scanner
    log_dir="$HOME/.openclaw/logs/security"
    target="$HOME/private-target"
    mkdir -p "$log_dir" || fail 'cannot create symlink fixture'
    printf 'unchanged\n' > "$target"
    chmod 644 "$target" || fail 'cannot set target mode'
    ln -s "$target" "$log_dir/alerts.log" || fail 'cannot create alert symlink'
    HTTP_STATUS=503
    result=0
    main > "$HOME/output" 2>&1 || result=$?
    [ "$result" = 1 ] || fail 'scan accepted a symbolic alert path'
    [ -L "$log_dir/alerts.log" ] || fail 'scan replaced an unexpected symlink'
    [ "$(cat "$target")" = unchanged ] || fail 'scan wrote through a symlink'
    assert_mode 644 "$target"
}

check_private_aggregates() {
    prepare_home aggregates
    load_scanner
    capture_checks
    lsof() {
        printf '%s\n' 'n127.0.0.1:5001->192.0.2.44:443' 'n127.0.0.1:5002->192.0.2.44:8444' \
            'n[::1]:5003->[2001:db8::42]:8444' 'n[::1]:5004->[2001:db8::42]:443' \
            'n127.0.0.1:5005->10.0.0.8:443' 'n[::1]:5006->[fd12::1]:443'
    }
    check_network
    grep -Fq '外部对端数：2；非常用远端端口数：1' "$CAPTURE/reports" ||
        fail 'duplicate peers, private networks, or repeated ports counted incorrectly'
    mkdir "$HOME/.ssh" || fail 'cannot create key fixtures'
    touch "$HOME/.ssh/id_private-fixture" "$HOME/.ssh/id_private-fixture.pub" "$HOME/private-fixture.pem"
    touch -t 200001011200 "$HOME/old-private-fixture.pem" || fail 'cannot age key fixture'
    check_sensitive_files
    grep -Fq '敏感文件数：2' "$CAPTURE/reports" || fail 'incorrect recent sensitive file count'
    assert_count 0 "$CAPTURE/incomplete"
    if grep -Eq 'private-fixture|192[.]0[.]2[.]44|2001:db8::42' "$CAPTURE"/*; then
        fail 'private file name or remote address leaked into the summary'
    fi
}

run_case() {
    local label=$1
    shift
    ("$@") || exit 1
    printf 'ok - %s\n' "$label"
}

run_case '20 authentication and 3 sudo events stay below the alert cutoffs' check_log_case at-limit 20 3 0 0 0
run_case '21 authentication events alert independently' check_log_case auth-excess 21 0 0 1 0
run_case '4 sudo events alert independently' check_log_case sudo-excess 0 4 0 1 0
run_case 'failed query discards partial output, preserving the other alert' check_log_case inaccessible 21 4 1 1 1
run_case 'admin changes are compared with the original private baseline' check_admin_baseline
run_case 'process names distinguish a named tool from a command argument' check_process_match
run_case 'full scan handles non-2xx responses, incomplete checks and private logs' check_full_scan
run_case 'prior alerts rotate and retention preserves unrelated files' check_archive_retention
run_case 'symbolic alert log paths cannot modify the target' check_alert_symlink
run_case 'private files and network peers are reported only as counts' check_private_aggregates
