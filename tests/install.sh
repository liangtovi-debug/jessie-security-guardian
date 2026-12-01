#!/bin/bash
# Exercise the installer using a fixture release and a simulated GUI domain.
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)
box=$(mktemp -d)
trap 'rm -rf "$box"' EXIT
export HOME="$box/home with & <xml> characters"
export MOCK="$box/launchctl-state"
mkdir -p "$HOME" "$MOCK" "$box/bin" "$box/release/lib"
export PATH="$box/bin:$PATH"
if ! command -v shlock >/dev/null; then
    cat > "$box/bin/shlock" <<'SHLOCK'
#!/bin/bash
set -eu
[ "$1" = -p ] && [ "$3" = -f ] || exit 2
if [ -f "$4" ]; then
    read -r old < "$4"
    if kill -0 "$old" 2>/dev/null; then exit 1; fi
fi
printf '%s\n' "$2" > "$4"
SHLOCK
    chmod +x "$box/bin/shlock"
fi
cp "$root/install.sh" "$root/com.jessie.security.plist" "$box/release/"
printf 'echo fixture-v1\n' > "$box/release/jessie_security.sh"
printf '# check v1\n' > "$box/release/lib/checks.sh"
cat > "$box/bin/id" <<'ID'
#!/bin/bash
[ "$1" = -u ] && echo 501
ID
cat > "$box/bin/launchctl" <<'LAUNCH'
#!/bin/bash
set -eu
domain=gui/501
service="$domain/com.jessie.security"
case "$1" in
    print)
        case "$2" in
            "$domain") [ ! -f "$MOCK/no-domain" ] ;;
            "$service")
                [ ! -f "$MOCK/fail-print" ] || exit 5
                [ -f "$MOCK/loaded" ] || exit 113 ;;
            *) exit 22 ;;
        esac ;;
    enable) [ "$2" = "$service" ] ;;
    bootout)
        [ "$2" = "$service" ] && [ -f "$MOCK/loaded" ] && [ ! -f "$MOCK/fail-bootout" ] || exit 5
        rm "$MOCK/loaded" ;;
    bootstrap)
        [ "$2" = "$domain" ] && [ "$3" = "$HOME/Library/LaunchAgents/com.jessie.security.plist" ] || exit 22
        [ -f "$3" ] && [ -f "$HOME/.openclaw/scripts/jessie_security.sh" ] && [ -f "$HOME/.openclaw/scripts/lib/checks.sh" ] || exit 2
        [ ! -f "$MOCK/loaded" ] && [ ! -f "$MOCK/fail-bootstrap" ] || exit 5
        touch "$MOCK/loaded" ;;
    *) exit 22 ;;
esac
LAUNCH
chmod +x "$box/bin/id" "$box/bin/launchctl"
install_agent() { bash "$box/release/install.sh" "$@"; }
must_fail() { if "$@"; then echo "Unexpected success: $*" >&2; exit 1; fi; }

main="$HOME/.openclaw/scripts/jessie_security.sh"
checks="$HOME/.openclaw/scripts/lib/checks.sh"
plist="$HOME/Library/LaunchAgents/com.jessie.security.plist"
logs="$HOME/.openclaw/logs/security"
touch "$MOCK/no-domain"
must_fail install_agent
[ ! -d "$HOME/.openclaw" ]
rm "$MOCK/no-domain"

mkdir -p "$HOME/.openclaw/state/jessie-security"
lock="$HOME/.openclaw/state/jessie-security/install.lock"
printf '%s\n' "$$" > "$lock"
must_fail install_agent
sleep 0 & dead_pid=$!
wait "$dead_pid"
printf '%s\n' "$dead_pid" > "$lock"
# BSD shlock waits until a dead lock is older than its own one-second timestamp.
if [ "$(uname -s)" = Darwin ]; then sleep 1; fi
install_agent
[ ! -e "$lock" ]
[ -f "$MOCK/loaded" ]
cmp "$box/release/jessie_security.sh" "$main"
cmp "$box/release/lib/checks.sh" "$checks"
cmp "$box/release/com.jessie.security.plist" "$plist"
case "$(uname -s)" in
    Linux|Darwin)
        chmod 775 "$HOME/.openclaw/scripts"
        must_fail install_agent
        [ -f "$MOCK/loaded" ]
        chmod 700 "$HOME/.openclaw/scripts"
        if [ "$EUID" = 0 ]; then
            chown 65534 "$HOME/.openclaw/scripts/lib"
            must_fail install_agent
            chown 0 "$HOME/.openclaw/scripts/lib"
        fi
        chmod 755 "$logs"
        install_agent
        [ "$(find "$logs" -prune -perm 0700 -print)" = "$logs" ]
        ;;
esac
if [ -x /usr/libexec/PlistBuddy ]; then
    plutil -lint "$plist"
    [ "$(/usr/libexec/PlistBuddy -c 'Print :StartInterval' "$plist")" = 300 ]
    [ "$(/usr/libexec/PlistBuddy -c 'Print :RunAtLoad' "$plist")" = false ]
    launch_command=$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:2' "$plist")
    [ "$(bash -c "$launch_command")" = fixture-v1 ]
fi
printf 'retain me' > "$logs/alerts.log"
printf 'other tool' > "$HOME/.openclaw/scripts/lib/other.sh"
printf 'echo fixture-v2\n' > "$box/release/jessie_security.sh"
touch "$MOCK/fail-print"
must_fail install_agent
grep -q fixture-v1 "$main"
rm "$MOCK/fail-print"
touch "$MOCK/fail-bootout"
must_fail install_agent
grep -q fixture-v1 "$main"
[ -f "$MOCK/loaded" ]
rm "$MOCK/fail-bootout"

touch "$MOCK/fail-bootstrap"
must_fail install_agent
[ ! -f "$MOCK/loaded" ]
rm "$MOCK/fail-bootstrap"
install_agent
grep -q fixture-v2 "$main"
[ -f "$MOCK/loaded" ]
printf 'user edit\n' >> "$checks"
must_fail install_agent
[ -f "$MOCK/loaded" ]
install_agent uninstall
[ ! -f "$MOCK/loaded" ]
[ ! -e "$main" ]
[ ! -e "$plist" ]
grep -q 'user edit' "$checks"
grep -q 'retain me' "$logs/alerts.log"
grep -q 'other tool' "$HOME/.openclaw/scripts/lib/other.sh"
install_agent uninstall
must_fail install_agent
[ ! -e "$main" ]
if ln -s "$logs/alerts.log" "$main" 2>/dev/null && [ -L "$main" ]; then
    must_fail install_agent
    [ "$(cat "$logs/alerts.log")" = "retain me" ]
fi
echo 'Installer tests passed.'
