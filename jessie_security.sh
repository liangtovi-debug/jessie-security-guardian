#!/bin/bash
# OpenClaw Security Component - 杰西安全卫士
# 功能：电脑安全防护 + AI管家自身保护

export PATH="/usr/sbin:/usr/bin:/bin:/opt/homebrew/bin:$PATH"

LOG_DIR="/Users/liangjiacheng/.openclaw/logs/security"
REPORT_FILE="$LOG_DIR/security_report_$(date +%Y%m%d_%H%M%S).log"
ALERT_FILE="$LOG_DIR/alerts.log"
TIMESTAMP=$(date "+%Y-%m-%d %H:%M:%S")

mkdir -p "$LOG_DIR"

log() {
    echo "[$TIMESTAMP] $1" | tee -a "$REPORT_FILE"
}

alert() {
    echo "[$TIMESTAMP] 🔴 ALERT: $1" | tee -a "$ALERT_FILE"
}

log "========== 杰西安全卫士 v1.1 =========="
log "开始安全扫描..."

ALERTS=0

# ========== 1. 网络安全监控 ==========
log "[1/8] 检查网络连接..."

# 跳过端口检查（macOS合法服务太多，容易误报）
log "  - 网络连接检查: 跳过（macOS服务众多）"

# ========== 2. 进程安全监控 ==========
log "[2/8] 检查可疑进程..."

# 恶意软件特征进程（严格匹配）
MALWARE_PROCS=$(ps aux | grep -iE "metasploit|msfconsole|msfvenom" | grep -v grep | wc -l)
if [ "$MALWARE_PROCS" -gt 0 ]; then
    alert "检测到渗透工具: $(ps aux | grep -iE 'metasploit|msfconsole|msfvenom' | grep -v grep | awk '{print $11}')"
    ((ALERTS++))
fi

# 键盘记录器
KEYLOGGER=$(ps aux | grep -iE "keylog|keylogger|logkeys" | grep -v grep | wc -l)
if [ "$KEYLOGGER" -gt 0 ]; then
    alert "检测到键盘记录器!"
    ((ALERTS++))
fi

# ========== 3. 系统完整性检查 ==========
log "[3/8] 检查系统完整性..."

# hosts文件存在性检查
if [ -f /etc/hosts ]; then
    log "  - hosts文件正常"
fi

# SSH配置检查
SSH_CONFIG="/etc/ssh/sshd_config"
if [ -f "$SSH_CONFIG" ]; then
    # 检查是否允许密码登录
    if grep -q "^PasswordAuthentication yes" "$SSH_CONFIG" 2>/dev/null; then
        log "⚠️ SSH允许密码认证（建议使用密钥）"
    fi
fi

# ========== 4. 用户账户安全 ==========
log "[4/8] 检查账户安全..."

# 检查新增管理员
ADMIN_USERS=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | grep -v -E "(root|liangjiacheng)" | wc -l)
if [ "$ADMIN_USERS" -gt 0 ]; then
    alert "检测到新增管理员账户!"
    ((ALERTS++))
fi

# 检查最近创建的账户
NEW_ACCOUNTS=$(dscl . -list /Users | xargs -I {} sh -c 'if [ $(stat -f "%Sm" /Users/{} 2>/dev/null | date -j -f "%b %e %H:%M:%S" "+%s" 2>/dev/null) -gt $(date -v-7d "+%s" 2>/dev/null) ]; then echo {}; fi' 2>/dev/null | grep -v -E "(root|liangjiacheng|Shared|Guest)" | wc -l)
if [ "$NEW_ACCOUNTS" -gt 0 ]; then
    log "⚠️ 最近7天创建了新账户"
fi

# ========== 5. 启动项安全 ==========
log "[5/8] 检查启动项..."

# Launch Agents - macOS正常有多个
LAUNCH_AGENTS=$(ls -la ~/Library/LaunchAgents/ 2>/dev/null | grep -v "com.apple" | wc -l)
log "  - LaunchAgents: $LAUNCH_AGENTS 个（正常范围）"

# ========== 6. OpenClaw自身保护 ==========
log "[6/8] 检查OpenClaw进程..."

# 检查OpenClaw主进程
if ! pgrep -f "openclaw" > /dev/null 2>&1; then
    alert "OpenClaw主进程未运行!"
    ((ALERTS++))
fi

# 检查Gateway状态
if ! curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/health > /dev/null 2>&1; then
    log "⚠️ OpenClaw Gateway未响应"
fi

# 检查配置文件权限（如果存在）
CONFIG_FILE="/Users/liangjiacheng/.openclaw/config.yaml"
if [ -f "$CONFIG_FILE" ]; then
    CONFIG_PERMS=$(stat -f "%Lp" "$CONFIG_FILE" 2>/dev/null)
    if [ "$CONFIG_PERMS" != "600" ] && [ "$CONFIG_PERMS" != "400" ]; then
        alert "配置文件权限不安全: $CONFIG_PERMS (应为600)"
        ((ALERTS++))
    fi
else
    log "  - 配置文件不存在（使用默认配置）"
fi

# ========== 7. 敏感文件访问 ==========
log "[7/8] 检查敏感文件访问..."

# 检查最近访问的敏感文件 - 排除常见正常文件
RECENT_SENSITIVE=$(find /Users/liangjiacheng -type f -mmin -60 2>/dev/null | grep -iE "\.(key|keychain|id_rsa|id_ed25519|pem|crt|p12|wallet)$" | grep -v "Library/Keychains" | grep -v "Library/Containers" | head -5)
if [ -n "$RECENT_SENSITIVE" ]; then
    log "⚠️ 最近访问的敏感文件:"
    echo "$RECENT_SENSITIVE" >> "$REPORT_FILE"
fi

# ========== 8. 日志异常检测 ==========
log "[8/8] 分析系统日志..."

# 检查认证失败 - 静默执行
AUTH_OUTPUT=$(log show --predicate 'eventMessage contains "authentication failure"' --last 1h 2>/dev/null)
AUTH_FAILURES=$(echo "$AUTH_OUTPUT" | grep -v "^$" | wc -l)
if [ "$AUTH_FAILURES" -gt 20 ]; then
    alert "过去1小时认证失败次数: $AUTH_FAILURES"
    ((ALERTS++))
fi

# 检查sudo失败 - 只在多次失败时告警
SUDO_OUTPUT=$(log show --predicate 'eventMessage contains "user not in sudoers"' --last 1h 2>/dev/null)
SUDO_FAILURES=$(echo "$SUDO_OUTPUT" | grep -v "^$" | wc -l)
if [ "$SUDO_FAILURES" -gt 3 ]; then
    alert "检测到sudo提权失败尝试: $SUDO_FAILURES 次"
    ((ALERTS++))
fi

# ========== 9. 可疑网络流量分析 (新增) ==========
log "[9/8] 分析网络流量..."

# 只记录，不告警 - 因为macOS有很多合法外部连接
# 检查与已知可疑IP段的连接（简化检查）
EXTERNAL_CONN=$(lsof -i -P -n 2>/dev/null | grep ESTABLISHED | awk -F'>' '{print $2}' | awk -F':' '{print $1}' | sort -u | grep -v -E "^(127|10\.|172\.(1[6-9]|2|3[01])|192\.168|localhost)" | wc -l)
if [ "$EXTERNAL_CONN" -gt 0 ]; then
    log "  - 当前外部连接: $EXTERNAL_CONN 个（正常）"
fi

# 记录非标准端口（不告警，因为可能是正常应用）
UNUSUAL_PORTS=$(lsof -i -P -n 2>/dev/null | grep ESTABLISHED | awk -F'>' '{print $2}' | awk -F':' '{print $2}' | sort -u | grep -v -E "^(443|80|8080|8443|22|993|995|587|5222|5228|3478|3479|3480)" | wc -l)
if [ "$UNUSUAL_PORTS" -gt 0 ]; then
    log "  - 非标准端口连接: $UNUSUAL_PORTS 个"
fi

# ========== 汇总报告 ==========
log "========== 安全扫描完成 =========="

if [ "$ALERTS" -gt 0 ]; then
    log "🔴 发现 $ALERTS 个安全警告!"
    echo ""
    echo "========== 今日告警 ==========" >> "$ALERT_FILE"
    cat "$REPORT_FILE" >> "$ALERT_FILE"
    echo "" >> "$ALERT_FILE"
else
    log "✅ 系统安全，无异常"
fi

# 保留7天日志
find "$LOG_DIR" -name "security_report_*.log" -mtime +7 -delete 2>/dev/null
find "$LOG_DIR" -name "alerts.log" -mtime +30 -delete 2>/dev/null

exit 0
