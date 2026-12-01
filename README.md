# 🤵 杰西安全卫士 (Jessie Security Guardian)

在当前 macOS 用户会话中检查 OpenClaw 和主机的安全状态。可以手动运行，也可以安装为每 5 分钟执行一次的 LaunchAgent。每次扫描都会生成一份报告，区分已发现的告警和未能完成的检查。

## 快速开始

需要 macOS 10.15 或更新版本及系统自带的 `/bin/bash`。用运行 OpenClaw 的普通用户执行。系统日志和网络连接的可见范围取决于该用户的权限。

```bash
git clone https://github.com/liangtovi-debug/jessie-security-guardian.git
cd jessie-security-guardian
/bin/bash jessie_security.sh
```

安装、更新或卸载定时任务，在该用户已登录 macOS 桌面时运行：

```bash
/bin/bash install.sh
launchctl print "gui/$(id -u)/com.jessie.security"

# 卸载定时任务，保留历史报告
/bin/bash install.sh uninstall
```

更新时先拉取代码，再运行同一个安装命令。安装器同时部署主脚本和 `lib/checks.sh`，支持主目录名含空格。安装器会保留手工修改过的受管文件并提示处理。任务首次调度在安装后约 5 分钟；要立即核查，可以手动运行脚本。旧版 cron 用户应只保留一种调度方式。若继续使用 cron，请指向仓库内主脚本的绝对路径，并保留同级的 `lib/`。

## 检查内容

| 检查 | 记录或触发条件 |
| --- | --- |
| 进程 | 按可执行程序名称匹配预设观察名单。命中时提示核实该程序的用途。 |
| 系统文件 | 核对 hosts 文件是否存在、非空、可读；检查 sshd 主配置全局段中显式的密码认证设置。Include 和 Match 的最终策略需要单独核对。 |
| 账户 | 首次记录 admin 组的直接成员，此后对基线之外的成员持续告警。另统计能从本地账户策略确认的最近 7 天新增用户。 |
| 启动项 | 统计用户 LaunchAgents 中的 plist，检查是否允许同组或其他用户写入。 |
| OpenClaw | 检查进程、网关健康端点和现有 config.yaml / openclaw.json 的属主与权限。网关预期返回 HTTP 2xx；配置文件预期为当前用户所有、模式 600 或 400。 |
| 敏感文件 | 统计主目录、.ssh、.gnupg/private-keys-v1.d 和 .openclaw/credentials 的直接子文件中，最近 60 分钟修改过的匹配文件。不读取内容，报告只含数量。 |
| 系统日志 | 在最近 1 小时可见的统一日志中，认证失败超过 20 条或 sudo 拒绝未授权用户超过 3 条时分别告警。只统计符合条件的事件。 |
| 网络 | 统计当前可见的已建立 TCP 连接中的不同外部对端数和非常用远端端口数。报告只给出数量。 |

### 管理员基线

第一次扫描后，请核对当前成员和保存的基线。首次扫描时已经存在的成员会进入基线。

```bash
dscl . -read /Groups/admin GroupMembership
cat "$HOME/.openclaw/state/jessie-security/admin-members"
```

记录保存在当前用户的私有状态目录。确认管理员变更合法后，再人工更新基线，每行一个短用户名，按 `LC_ALL=C` 顺序排列并去重，权限保持为 `600`。读取失败会保留上次基线并标记检查未完成。

### 网关地址

默认沿用本项目的 `http://localhost:8080/health`。如果 OpenClaw 使用其他端口或路径，请设置实际健康端点。手动运行示例：

```bash
JESSIE_GATEWAY_URL=http://127.0.0.1:18789/healthz /bin/bash jessie_security.sh
```

对于已安装的 LaunchAgent，可用 `launchctl setenv JESSIE_GATEWAY_URL http://127.0.0.1:18789/healthz` 配置当前登录会话；重新登录后需重设。端点应无需在 URL 中携带凭据。

## 报告与退出状态

| 位置或字段 | 含义 |
| --- | --- |
| `~/.openclaw/logs/security/security_report_*.log` | 每次扫描单独生成报告，保留约 7 天。 |
| `~/.openclaw/logs/security/alerts.log` | 当日产生告警时写入。跨日后归档为 `alerts_*.log`，约 30 天后清理。 |
| `alerts=N` | 本次触发的告警项数。 |
| `incomplete=N` | 本次无法完成的检查项数，可在同一报告中查到原因。 |

完整扫描退出码为 `0`，有告警时查看报告和告警日志。检查不完整、启动失败、已有扫描持锁或日志写入失败时返回 `1`。LaunchAgent 的上次退出状态可通过上面的 `launchctl print` 命令查看。

报告和基线文件使用 `600`，各自的专用目录使用 `700`。安装目录和输出目录应由当前用户拥有并避免其他用户写入。系统日志正文、进程参数、敏感文件路径和对端 IP 不写入扫描报告。

## 验证

```bash
/bin/bash tests/scan.sh
/bin/bash tests/install.sh
```

回归测试使用临时主目录和模拟主机状态，覆盖告警阈值、采集失败、管理员基线、日志权限和 LaunchAgent 安装与卸载。GitHub Actions 另外在 macOS 上验证 Bash 脚本、plist 和系统统一日志查询。

## License

MIT License

## 作者

Jessie（杰西）— AI Butler for OpenClaw
