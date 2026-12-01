#!/bin/bash
# Install or remove the current user's launchd agent.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
case "${1:-install}" in
    install|uninstall) action=${1:-install} ;;
    *) fail "Usage: bash install.sh [install|uninstall]" ;;
esac
[ "$#" -le 1 ] || fail "Usage: bash install.sh [install|uninstall]"
[[ "${HOME:-}" = /* && "$HOME" != / && -d "$HOME" ]] || fail "Invalid HOME"
uid=$(id -u)
[ "$uid" != 0 ] || fail "Run this as the signed-in user, without sudo."
domain="gui/$uid"
label=com.jessie.security
service="$domain/$label"
launchctl print "$domain" >/dev/null || fail "No access to the current user's launchd GUI domain."

repo=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
base="$HOME/.openclaw"
agents="$HOME/Library/LaunchAgents"
logs="$base/logs/security"
state="$base/.jessie-security-installed"
marker=jessie-security-install-v1
sources=("$repo/jessie_security.sh" "$repo/lib/checks.sh" "$repo/$label.plist")
targets=("$base/scripts/jessie_security.sh" "$base/scripts/lib/checks.sh" "$agents/$label.plist")
modes=(700 600 600)
# POSIX cksum of the original manually installed script and plist.
legacy=("2401732339 6312" "" "3868520799 743")

directory() {
    [ ! -L "$1" ] || fail "Refusing a symbolic link: $1"
    if [ -e "$1" ]; then
        [ -d "$1" ] || fail "Expected a directory: $1"
        [ -O "$1" ] || fail "Directory is owned by another user: $1"
        local writable
        writable=$(find "$1" -prune \( -perm -0020 -o -perm -0002 \) -print) || fail "Cannot inspect permissions: $1"
        [ -z "$writable" ] || fail "Directory is group- or world-writable: $1"
    elif [ "${2:-$action}" = install ]; then
        mkdir -p "$1"
    fi
}

regular_or_absent() {
    [[ ! -L "$1" && ( ! -e "$1" || -f "$1" ) ]] || fail "Expected a regular file: $1"
}

directory "$HOME"
if [[ "$action" = uninstall && ! -e "$state" && ! -e "${targets[0]}" && ! -e "${targets[1]}" && ! -e "${targets[2]}" ]]; then
    printf 'No installed files found.\n'
    exit 0
fi
directory "$base" install
directory "$base/state" install
directory "$base/state/jessie-security" install
lock="$base/state/jessie-security/install.lock"
regular_or_absent "$lock"
if [ -f "$lock" ]; then
    [ -O "$lock" ] || fail "Unexpected owner of installer lock: $lock"
    lock_pid=$(cat "$lock")
    [[ "$lock_pid" =~ ^[[:space:]]*[1-9][0-9]*[[:space:]]*$ ]] || fail "Unrecognized installer lock: $lock"
fi
shlock -p "$$" -f "$lock" || fail "Another installation is running or the installer lock is unavailable."
pending=''
cleanup() {
    if [ -n "$pending" ]; then rm -f "$pending"; fi
    rm -f "$lock"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for dir in "$base/scripts" "$base/scripts/lib" "$HOME/Library" "$agents"; do
    directory "$dir"
done
if [ "$action" = install ]; then
    directory "$base/logs"
    directory "$logs"
    chmod 700 "$logs"
fi
regular_or_absent "$state"
if [ -f "$state" ]; then
    [ "$(sed -n '1p' "$state")" = "$marker" ] || fail "Unrecognized installer record: $state"
fi

remove=(0 0 0)
for i in 0 1 2; do
    dest=${targets[i]}
    regular_or_absent "$dest"
    if [ "$action" = install ]; then
        [ -f "${sources[i]}" ] || fail "Missing release file: ${sources[i]}"
    fi
    [ -f "$dest" ] || continue
    actual=$(cksum < "$dest")
    expected=''
    if [ -f "$state" ]; then expected=$(sed -n "$((i + 2))p" "$state"); fi
    if [[ "$actual" = "$expected" || "$actual" = "${legacy[i]}" ]]; then
        remove[i]=1
    elif [ "$action" = uninstall ]; then
        printf 'Keeping unmanaged or edited file: %s\n' "$dest" >&2
    elif ! cmp -s "$dest" "${sources[i]}"; then
        fail "Keeping unmanaged or edited file: $dest. Move it aside before installing."
    fi
done

# Stop the registered job before changing the files it reads.
if [[ "$action" = install || -f "$state" || "${remove[2]}" = 1 ]]; then
    if service_info=$(LC_ALL=C launchctl print "$service" 2>&1); then
        launchctl bootout "$service" || fail "Could not unload $service; installed files were kept."
    else
        status=$?
        # launchctl uses ESRCH or its service-not-found code for an absent job.
        case "$status:$service_info" in
            3:*|113:*|*'Could not find service'*) ;;
            *) fail "Could not inspect $service (launchctl $status): $service_info" ;;
        esac
    fi
fi

if [ "$action" = uninstall ]; then
    for i in 0 1 2; do
        if [ "${remove[i]}" = 1 ]; then rm -f "${targets[i]}"; fi
    done
    rm -f "$state"
    printf 'Uninstalled. Existing reports remain under %s.\n' "$logs"
    exit 0
fi

# Rename a private temporary file on the destination filesystem. An interrupted
# install can be retried because unchanged and desired content are both accepted.
for i in 0 1 2; do
    dest=${targets[i]}
    pending=$(mktemp "$dest.XXXXXXXX")
    cat "${sources[i]}" > "$pending"
    chmod "${modes[i]}" "$pending"
    mv -f "$pending" "$dest"
    pending=''
done
pending=$(mktemp "$state.XXXXXXXX")
{
    printf '%s\n' "$marker"
    for file in "${targets[@]}"; do cksum < "$file"; done
} > "$pending"
mv -f "$pending" "$state"
pending=''
launchctl enable "$service"
launchctl bootstrap "$domain" "${targets[2]}" || fail "Registration failed. Retry bash install.sh after resolving the launchctl error."
printf 'Installed %s in %s.\n' "$label" "$domain"
