# security-baseline 部署文档

本文档介绍 security-baseline 的部署方式、系统要求、配置说明与运维指南。

## 系统要求

- **操作系统**：Linux（CentOS 7+/RHEL 7+/Ubuntu 18.04+/Debian 9+）
- **Python**：3.6+
- **权限**：root（加固操作需要修改系统配置）
- **依赖**：无外部依赖（零依赖设计）

## 安装方式

### RPM 包安装（推荐，0.1.1-10 起拆分为 4 个子包）

```bash
# 构建 RPM 包(产出 base/extra/improve/site 4 个)
rpmbuild -ba security-baseline.spec

# 按需安装:
#   最小化(基础加固):        yum install security-baseline-0*.rpm
#   等保/扩展项:             yum install security-baseline-extra-0*.rpm
#   快照/告警/定时:          yum install security-baseline-improve-0*.rpm
#   Web 面板(全功能, 自动带齐): yum install security-baseline-site-0*.rpm
yum install security-baseline-*.rpm   # 或一次装全部 4 个
```

> 子包依赖: extra/improve 依赖 base; site 依赖 base+extra+improve。
> 缺包优雅降级(未装 extra 自动只用内置 22 项)。详见 [../docs/PACKAGING.md](../docs/PACKAGING.md)。

### 二进制安装(setup.py, Docker 镜像内使用)

```bash
make install   # setup.py install, 装 launcher 到系统 PATH
```

### 源码安装

```bash
git clone https://gitlab.ctyun.cn/security/security-baseline.git
cd security-baseline
python3 setup.py install
```

## 配置说明

### 主配置文件

`/etc/security-baseline/security-baseline.cfg`：

```ini
# 企业微信机器人 webhook key(多个用逗号分隔)
wecom_notifier = key1,key2

# 告警历史文件路径
alert_history_file = /etc/security-baseline/alert_history.jsonl

# 告警配置文件路径
alert_config_file = /etc/security-baseline/alert_config.json

# 文件完整性基线文件路径
integrity_baseline_file = /etc/security-baseline/file_integrity_baseline.json

# 性能历史文件路径
perf_history_file = /etc/security-baseline/perf_history.jsonl
```

### 告警配置

`/etc/security-baseline/alert_config.json`：

```json
{
  "channels": {
    "wecom": {
      "enabled": true,
      "webhook_keys": ["key1", "key2"]
    },
    "webhook": {
      "enabled": false,
      "webhook_url": "https://example.com/webhook"
    },
    "script": {
      "enabled": false,
      "script_path": "/usr/local/bin/alert.sh"
    }
  },
  "rules": {
    "fix_failed": {"enabled": true, "level": "high"},
    "check_failed_high": {"enabled": true, "level": "medium"},
    "integrity_change": {"enabled": true, "level": "critical"},
    "cert_expiring": {"enabled": true, "level": "high"},
    "security_update": {"enabled": true, "level": "medium"},
    "disk_full": {"enabled": true, "level": "critical"},
    "service_failed": {"enabled": true, "level": "critical"}
  }
}
```

### 策略配置

`/etc/security-baseline/policy.json`：

```json
{
  "password_min_length": 8,
  "password_max_days": 90,
  "login_fail_lock_count": 5,
  "session_timeout": 300,
  "ssh_max_auth_tries": 3,
  "ssh_permit_root_login": false
}
```

## 运维指南

### 启动 Web 面板

```bash
# 启动 Web 面板(默认端口 8080)
security-baseline --mode web

# 指定端口
security-baseline --mode web --port 8080

# 守护进程模式(后台运行)
security-baseline --mode web --daemon
```

### 执行加固检测

```bash
# 检测全部加固项
security-baseline

# 检测指定加固项
security-baseline --items 1,2,3

# 检测并生成报告
security-baseline --mode report --format html
```

### 执行加固

```bash
# 加固全部未通过项
security-baseline --mode fix

# 加固指定项
security-baseline --mode fix --items 1,2,3

# 事务模式(失败自动回滚)
security-baseline --mode fix --atomic
```

### 执行还原

```bash
# 还原到最新快照
security-baseline --mode restore --snapshot latest

# 还原到指定快照
security-baseline --mode restore --snapshot <snapshot_id>

# 还原到滚动备份
security-baseline --mode restore --source backup
```

### 查看快照

```bash
# 列出全部快照
security-baseline --mode snapshot-list

# 对比两个快照
security-baseline --mode snapshot-diff --snapshot-a <id1> --snapshot-b <id2>

# 删除快照
security-baseline --mode snapshot-delete --snapshot <id>
```

### 查看日志

```bash
# 查看守护进程日志
security-baseline --mode daemon-log

# 清空守护进程日志
security-baseline --mode daemon-log --clear

# 查看审计日志
security-baseline --mode audit-log
```

### 一键巡检

```bash
# 执行全部告警检查(文件完整性/证书/安全更新/关键服务)
security-baseline --mode alert-check
```

## 监控与告警

### 告警触发

系统支持以下告警触发场景：

- **文件完整性变更**：监控关键文件（/etc/passwd、/etc/shadow 等）的 MD5/mtime/size/mode 变更
- **证书到期**：监控 SSL/TLS 证书到期时间（30 天内提醒）
- **安全更新**：监控安全更新可用性
- **关键服务失败**：监控 sshd/rsyslog/crond/auditd/firewalld 等关键服务状态

### 告警渠道

支持 3 个告警渠道：

- **企业微信机器人**：通过 webhook 发送告警到企业微信群
- **自定义 webhook**：发送告警到自定义 webhook URL
- **自定义脚本**：执行自定义脚本发送告警

### 告警历史

告警历史记录到 `/etc/security-baseline/alert_history.jsonl`，保留 500 条轮转。

## 性能优化

### 模板热重载节流

`_templates_changed()` 热重载检测已优化为 1 秒节流：1 秒内重复调用直接复用上次检测结果，超 1 秒重新扫；模板变更最多延迟 1 秒生效。

### 快照读取保护

`_read_text()` 大文件读取已优化为 5 万行上限保护：超出截断并标注，避免内存爆掉。

### 快照差异对比优化

`diff_snapshots()` 文件差异对比已优化为文件大小预判：大小不同直接报"有差异"（不用读内容，正确且更快），大小相同才读内容比较。

## 安全加固

### 危险命令黑名单

`add_cron_job()` 已加危险命令黑名单：rm/mkfs/dd/shutdown/poweroff/halt/reboot/init 0/init 6/> /dev/sda/> /dev/hda/chmod -R 777 //chown -R/passwd/userdel/usermod 等危险命令禁止添加为定时任务。

### 命令注入防护

`is_safe_command()` 已加命令注入防护：反引号/$()/管道符等命令注入被识别并拒绝。

### 危险操作确认

Web 面板危险操作（删除快照/删除组/移除监控文件/删除 cron 任务/结束进程/删除用户/重置策略/清空性能历史）已加二次确认。

## 故障排查

### 常见问题

1. **Web 面板无法访问**：检查防火墙是否放行 8080 端口
2. **加固失败**：检查是否有未通过的前置检查项（内存/SELinux/SSH）
3. **告警不发送**：检查告警渠道是否启用，告警规则是否启用
4. **快照恢复失败**：检查快照文件是否完整，是否有权限写入目标路径

### 日志查看

- **守护进程日志**：`/var/log/security-baseline/daemon.log`
- **审计日志**：`/var/log/security-baseline/audit.log`
- **告警历史**：`/etc/security-baseline/alert_history.jsonl`
- **性能历史**：`/etc/security-baseline/perf_history.jsonl`

## 单元测试

项目包含 180 个单元测试用例，覆盖 sysadmin 核心功能：

```bash
# 运行全部测试
python3 tests/run_tests.py

# 运行指定测试
python3 tests/run_tests.py -k alert
```

测试覆盖：系统信息/服务管理/证书管理/系统更新/文件完整性/告警触发/网络配置/终端执行/进程管理/日志查看/cron 任务/防火墙/SELinux/软件包/更新历史/磁盘 IO/性能历史/告警历史。

## 版本历史

- **0.1.1-8**：当前版本，包含 192 个加固项（89 个等保 2.0 项）、118 个 API 端点、180 个单元测试。
