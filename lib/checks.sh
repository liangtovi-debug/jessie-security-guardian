# Read-only checks for macOS. The caller supplies report, alert, unavailable,
# system_log, and private STATE_DIR and WORK_DIR directories.

check_processes() {
    local count
    if ! count=$(set -o pipefail
        ps -axo comm= 2>/dev/null | awk '
            { sub(/^[[:space:]]+/, ""); sub(/^.*\//, ""); name = tolower($0); if (length(name)) seen=1 }
            name ~ /^(metasploit|msfconsole|msfvenom|keylog|keylogger|logkeys)$/ { n++ }
            END { if (!seen) exit 1; print n+0 }'
    ); then
        unavailable "进程列表读取失败"
    elif [ "$count" -gt 0 ]; then
        alert "发现 $count 个匹配监视名单的进程，请核实用途"
    else
        report "未发现匹配监视名单的进程"
    fi
}

check_integrity() {
    local hosts_file ssh_file setting
    hosts_file=${JESSIE_HOSTS_FILE:-/etc/hosts}
    ssh_file=${JESSIE_SSH_CONFIG:-/etc/ssh/sshd_config}
    if [ ! -f "$hosts_file" ] || [ ! -s "$hosts_file" ]; then
        alert "hosts 文件不存在、为空或不是普通文件"
    elif [ ! -r "$hosts_file" ]; then
        unavailable "hosts 文件不可读"
    else
        report "hosts 文件存在、非空且可读"
    fi
    if [ ! -e "$ssh_file" ]; then
        unavailable "SSH 服务端配置文件不存在，无法检查显式密码认证设置"
        return
    fi
    # sshd reads the first setting for the global context. Includes and Match
    # blocks need a separate effective-config check for the actual connection.
    if ! setting=$(awk '
        { sub(/#.*/, ""); sub(/^[[:space:]]+/, ""); sub(/[[:space:]]*=[[:space:]]*/, " "); key=tolower($1) }
        key=="match" { exit }
        key=="passwordauthentication" { print tolower($2); exit }
    ' "$ssh_file" 2>/dev/null); then
        unavailable "SSH 配置读取失败"
    elif [ "$setting" = yes ]; then
        alert "SSH 主配置全局段显式允许密码认证，请核实实际策略"
    elif [ -z "$setting" ] || [ "$setting" = no ]; then
        report "SSH 主配置全局段未显式允许密码认证；Include 和 Match 的有效策略需单独核实"
    else
        unavailable "SSH 主配置中的密码认证值无法识别"
    fi
}

check_admin_members() {
    local baseline members additions
    baseline="$STATE_DIR/admin-members"
    members="$WORK_DIR/admin-current"
    # Do not turn denied reads, malformed records or the error text into a baseline.
    if ! (set -o pipefail
        dscl . -read /Groups/admin GroupMembership 2>/dev/null | awk '
            NR==1 { if ($1!="GroupMembership:") exit 1; $1="" }
            { for (i=1; i<=NF; i++) {
                if ($i ~ /[[:cntrl:]:]/) exit 1
                print $i; count++
            } }
            END { if (!count) exit 1 }
        ' | LC_ALL=C sort -u > "$members"
    ); then
        unavailable "admin 直接成员读取失败，保留原基线"
        return
    fi
    if [ -L "$baseline" ]; then
        unavailable "admin 基线是符号链接，跳过比较"
        return
    fi
    if [ ! -e "$baseline" ]; then
        # Stage beside the destination so link(2) also works when the run
        # directory is on another filesystem. Never overwrite an existing baseline.
        local staged
        if ! staged=$(mktemp "$STATE_DIR/.admin-members.XXXXXXXX"); then
            unavailable "admin 基线临时文件创建失败"
            return
        fi
        if chmod 600 "$staged" && cat "$members" > "$staged" && ln "$staged" "$baseline" 2>/dev/null; then
            report "已记录首次观察到的 admin 直接成员基线，请人工核对"
        else
            unavailable "admin 基线创建失败，已有基线保留"
        fi
        rm -f "$staged"
        return
    fi
    if [ ! -f "$baseline" ] || [ ! -O "$baseline" ] || [ ! -s "$baseline" ] ||
       ! chmod 600 "$baseline" || ! LC_ALL=C sort -cu "$baseline" 2>/dev/null; then
        unavailable "admin 基线无效或不可访问"
        return
    fi
    if ! additions=$(set -o pipefail
        LC_ALL=C comm -13 "$baseline" "$members" | awk 'END { print NR+0 }'
    ); then
        unavailable "admin 基线比较失败"
    elif [ "$additions" -gt 0 ]; then
        alert "发现 $additions 个基线之外的 admin 直接成员，请人工核实"
    else
        report "未发现基线之外的 admin 直接成员"
    fi
}

check_recent_users() {
    local users now name created recent unknown
    users="$WORK_DIR/local-users"
    if ! (set -o pipefail
        dscl . -list /Users UniqueID 2>/dev/null | awk '
            NF!=2 || $2 !~ /^-?[0-9]+$/ { bad=1; next }
            { seen=1 }
            $2>=501 && $2<65534 && $1 !~ /^_/ { print $1 }
            END { if (!seen || bad) exit 1 }
        ' > "$users"
    ) || ! now=$(date +%s); then
        unavailable "近期账户清单读取失败"
        return
    fi
    recent=0
    unknown=0
    while IFS= read -r name; do
        if ! created=$(set -o pipefail
            dscl . -readpl "/Users/$name" accountPolicyData creationTime 2>/dev/null | awk '
                $1=="creationTime:" && $2 ~ /^[0-9]+([.][0-9]+)?$/ { printf "%.0f\n", int($2); seen=1 }
                END { if (!seen) exit 1 }
            '
        ) || ! [[ $created =~ ^[0-9]+$ ]] || [ "$created" -le 0 ] || [ "$created" -gt "$now" ]; then
            unknown=$((unknown + 1))
        elif [ "$created" -ge "$((now - 7 * 86400))" ]; then
            recent=$((recent + 1))
        fi
    done < "$users"
    report "最近 7 天确认创建的本地用户账户数：$recent"
    if [ "$unknown" -gt 0 ]; then
        unavailable "$unknown 个本地账户缺少可用的创建时间"
    fi
}

check_accounts() {
    check_admin_members
    check_recent_users
}

private_mode() {
    # BSD stat on macOS. Validate before using the value in shell arithmetic.
    local value
    value=$(stat -L -f %Lp "$1" 2>/dev/null) || return 1
    [[ $value =~ ^[0-7]{3,4}$ ]] || return 1
    printf '%s\n' "$value"
}

check_launch_agents() {
    local directory file mode count writable unknown
    directory="$HOME/Library/LaunchAgents"
    count=0; writable=0; unknown=0
    if [ -e "$directory" ] && { [ ! -d "$directory" ] || [ ! -r "$directory" ] || [ ! -x "$directory" ]; }; then
        unavailable "LaunchAgents 目录不可访问"
        return
    fi
    for file in "$directory"/*.plist; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        count=$((count + 1))
        if [ ! -f "$file" ] || ! mode=$(private_mode "$file"); then
            unknown=$((unknown + 1))
        elif (( (8#$mode & 0022) != 0 )); then
            writable=$((writable + 1))
        fi
    done
    report "用户 LaunchAgents 配置文件数量：$count"
    if [ "$writable" -gt 0 ]; then
        alert "$writable 个 LaunchAgents 配置允许组或其他用户写入"
    fi
    if [ "$unknown" -gt 0 ]; then
        unavailable "$unknown 个 LaunchAgents 配置无法核对权限"
    fi
}

check_openclaw() {
    local process_status url code file mode found
    # Anchor to the executable (or Node entry point), not arbitrary arguments or
    # the guard's own path under .openclaw. pgrep excludes its own process.
    if pgrep -f '^([^[:space:]]*/)?openclaw(-gateway)?([[:space:]]|$)|^([^[:space:]]*/)?node[[:space:]]+([^[:space:]]*/)?(openclaw([.]m?js)?|openclaw/dist/index[.]js)([[:space:]]|$)' >/dev/null 2>&1; then
        report "已发现 OpenClaw 进程"
    else
        process_status=$?
        if [ "$process_status" -eq 1 ]; then
            alert "未发现 OpenClaw 进程"
        else
            unavailable "OpenClaw 进程查询失败"
        fi
    fi
    url=${JESSIE_GATEWAY_URL:-http://localhost:8080/health}
    if ! command -v curl >/dev/null 2>&1; then
        unavailable "OpenClaw Gateway 缺少 curl"
    elif ! code=$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
            --proto '=http,https' --connect-timeout 3 --max-time 5 -- "$url" 2>/dev/null); then
        alert "OpenClaw Gateway 健康检查连接失败"
    else
        case "$code" in
            2[0-9][0-9]) report "OpenClaw Gateway 健康检查 HTTP $code" ;;
            [0-9][0-9][0-9]) alert "OpenClaw Gateway 健康检查 HTTP $code" ;;
            *) unavailable "OpenClaw Gateway 返回了无效状态码" ;;
        esac
    fi
    found=0
    for file in "$HOME/.openclaw/config.yaml" "$HOME/.openclaw/openclaw.json"; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        found=1
        if [ ! -f "$file" ] || ! mode=$(private_mode "$file"); then
            unavailable "OpenClaw 配置文件权限读取失败"
        elif [ ! -O "$file" ] || { [ "$mode" != 600 ] && [ "$mode" != 400 ]; }; then
            alert "OpenClaw 配置应归当前用户所有，权限应为 600 或 400"
        else
            report "OpenClaw 配置权限为 ${mode}，归当前用户所有"
        fi
    done
    if [ "$found" -eq 0 ]; then
        report "默认路径下未发现 OpenClaw 配置文件"
    fi
}

check_sensitive_files() {
    local directory count total partial
    total=0; partial=0
    # Look only at immediate children of the home directory and key stores.
    # No file contents or paths are retained. The counted timestamp is mtime.
    for directory in "$HOME" "$HOME/.ssh" "$HOME/.gnupg/private-keys-v1.d" "$HOME/.openclaw/credentials"; do
        [ -d "$directory" ] || continue
        if count=$(set -o pipefail
            find "$directory" -maxdepth 1 -type f -mmin -60 \
                \( -name 'id_*' ! -name '*.pub' ! -name '*-cert.pub' -o \
                -iname '*.key' -o -iname '*.pem' -o -iname '*.p12' -o -iname '*.crt' \
                -o -iname '*.keychain' -o -iname '*.wallet' \) -print0 2>/dev/null |
                LC_ALL=C tr -cd '\000' | wc -c
        ); then
            total=$((total + count))
        else
            partial=$((partial + 1))
        fi
    done
    report "最近 60 分钟内在检查目录中确认修改的敏感文件数：$total"
    if [ "$partial" -gt 0 ]; then
        unavailable "$partial 个敏感文件目录读取不完整"
    fi
}

count_log_events() {
    local label phrase threshold count
    label=$1; phrase=$2; threshold=$3
    if ! count=$(set -o pipefail
        system_log show --info --style compact --last 1h --predicate "eventMessage CONTAINS[c] \"$phrase\"" 2>/dev/null |
            awk -v phrase="$phrase" '
                /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9][.[:space:]]/ &&
                index(tolower($0), phrase) { n++ }
                END { print n+0 }'
    ); then
        unavailable "$label 系统日志查询失败"
    elif [ "$count" -gt "$threshold" ]; then
        alert "过去一小时 ${label}：$count 次（阈值 ${threshold}）"
    else
        report "过去一小时 ${label}：$count 次"
    fi
}

check_system_logs() {
    count_log_events "认证失败" "authentication failure" 20
    count_log_events "sudo 授权失败" "user not in sudoers" 3
}

check_network() {
    local counts status
    # lsof returns 1 with no diagnostic if it finds no matching sockets.
    # Keep only aggregate information; never persist peer addresses.
    if ! counts=$(set -o pipefail
        { lsof -nP -a -iTCP -sTCP:ESTABLISHED -Fn 2>"$WORK_DIR/lsof-error" ||
            { status=$?; [ "$status" -eq 1 ] && [ ! -s "$WORK_DIR/lsof-error" ]; }; } |
        awk '
            function local_address(s) {
                sub(/^::ffff:/, "", s)
                return s ~ /^(127[.]|10[.]|192[.]168[.]|169[.]254[.]|172[.](1[6-9]|2[0-9]|3[01])[.])/ ||
                       s ~ /^(::1|::)$/ || s ~ /^(f[cd]|fe[89ab]|ff)[[:xdigit:]]*:/
            }
            /^n/ && /->/ {
                peer=$0; sub(/^.*->/, "", peer)
                if (!match(peer, /:[0-9]+$/)) next
                port=substr(peer, RSTART+1); addr=tolower(substr(peer, 1, RSTART-1))
                gsub(/^\[|\]$/, "", addr)
                if (!local_address(addr) && !(addr in peers)) { peers[addr]=1; external++ }
                if (port !~ /^(443|80|8080|8443|22|993|995|587|5222|5228|3478|3479|3480)$/ &&
                    !(port in ports)) { ports[port]=1; unusual++ }
            }
            END { printf "%d %d\n", external+0, unusual+0 }'
    ) || [ -s "$WORK_DIR/lsof-error" ]; then
        unavailable "TCP 网络连接枚举失败或不完整"
    else
        report "可见 TCP 已建立连接中的外部对端数：${counts% *}；非常用远端端口数：${counts#* }"
    fi
}

run_checks() {
    report "[1/8] 可疑进程"
    check_processes
    report "[2/8] 系统完整性与 SSH 配置"
    check_integrity
    report "[3/8] 管理员和近期账户"
    check_accounts
    report "[4/8] 用户启动项"
    check_launch_agents
    report "[5/8] OpenClaw 自身保护"
    check_openclaw
    report "[6/8] 敏感文件修改"
    check_sensitive_files
    report "[7/8] 认证与 sudo 日志"
    check_system_logs
    report "[8/8] 网络连接观测"
    check_network
}
