# 🤵 杰西安全卫士 (Jessie Security Guardian)

macOS 系统安全监控工具，为 AI 管家提供实时安全防护。

## 功能特性

| 模块 | 功能 |
|------|------|
| 🔍 可疑进程检测 | 渗透工具、键盘记录器等恶意软件 |
| 🛡️ 系统完整性 | hosts 文件、SSH 配置检查 |
| 👤 账户安全 | 新增管理员账户检测 |
| 📋 启动项监控 | LaunchAgents 可疑项检测 |
| 🔐 自身保护 | OpenClaw 进程监控、配置权限 |
| 📁 敏感文件 | 密钥/钱包文件访问监控 |
| 📊 日志分析 | 认证失败、sudo 提权检测 |
| 🌐 网络流量 | 外部连接、非标准端口监控 |

## 系统要求

- macOS 10.15+
- Bash 3.2+
- 管理员权限（部分检查）

## 安装

```bash
# 克隆仓库
git clone https://github.com/yourusername/jessie-security-guardian.git
cd jessie-security-guardian

# 赋予执行权限
chmod +x jessie_security.sh

# 运行测试
./jessie_security.sh
```

## 使用方法

### 手动运行

```bash
./jessie_security.sh
```

### 定时任务 (cron)

```bash
# 每5分钟运行一次
*/5 * * * * /path/to/jessie_security.sh >> /var/log/jessie_security.log 2>&1
```

### LaunchAgent (macOS 用户级)

```bash
# 复制 LaunchAgent
cp com.jessie.security.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.jessie.security.plist
```

## 日志位置

- 报告日志: `~/.openclaw/logs/security/security_report_*.log`
- 告警日志: `~/.openclaw/logs/security/alerts.log`

## 告警阈值

| 检测项 | 阈值 | 说明 |
|--------|------|------|
| 渗透工具 | >0 | 立即告警 |
| 键盘记录器 | >0 | 立即告警 |
| 新增管理员 | >0 | 立即告警 |
| sudo 失败 | >3 | 1小时内超过3次告警 |
| 认证失败 | >20 | 1小时内超过20次告警 |

## 配置

编辑脚本开头部分修改配置：

```bash
LOG_DIR="/Users/liangjiacheng/.openclaw/logs/security"
ALERT_THRESHOLD=3  # sudo失败告警阈值
```

## 安全说明

- 本工具仅用于合法安全监控
- 请勿用于未经授权的系统渗透测试
- 定期检查日志确保正常运行

## License

MIT License

## 作者

Jessie (杰西) - AI Butler for OpenClaw
