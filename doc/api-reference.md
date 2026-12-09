# security-baseline Web API 参考文档

本文档列出 security-baseline Web 面板的全部 API 端点，供前端开发与第三方集成参考。

## 认证

所有 API 端点（除 `/api/login` 和 `/api/health`）都需要认证。认证方式：

- **Bearer Token**：`Authorization: Bearer <token>`（推荐）
- **Cookie**：`sb_token`（HttpOnly，8h 滑动过期）

登录获取 token：

```bash
curl -X POST http://localhost:8080/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "your-password"}'
```

## 系统管理 API

### 系统信息

- `GET /api/system/info` - 获取系统信息（主机名/OS/内核/运行时间/负载/CPU/内存/磁盘）

### 服务管理

- `GET /api/system/services` - 获取服务列表（limit 参数）
- `GET /api/system/services/<name>` - 获取服务状态
- `POST /api/system/services/<name>/action` - 服务操作（start/stop/restart/reload/enable/disable）
- `POST /api/system/services/action` - 服务操作（body 传 name/action）

### 进程管理

- `GET /api/system/processes` - 获取进程列表（sort_by/limit 参数）
- `GET /api/system/processes/<pid>` - 获取进程详情
- `POST /api/system/processes/<pid>/kill` - 结束进程
- `POST /api/system/processes/kill` - 结束进程（body 传 pid）
- `GET /api/system/processes/<pid>/tree` - 获取进程树
- `GET /api/system/processes/tree` - 获取进程树（pid 参数）
- `GET /api/system/processes/top` - 获取 TOP 进程

### 网络配置

- `GET /api/system/network/info` - 获取网络信息（接口/路由/DNS）
- `GET /api/system/network/connections` - 获取网络连接（limit 参数）
- `GET /api/system/network/config` - 获取网络配置
- `POST /api/system/network/hostname` - 设置主机名

### 日志查看

- `GET /api/system/logs` - 获取系统日志（source/lines/unit/priority 参数）

### cron 任务

- `GET /api/system/cron/jobs` - 获取 cron 任务列表
- `POST /api/system/cron/jobs` - 添加 cron 任务
- `POST /api/system/cron/jobs/delete` - 删除 cron 任务
- `POST /api/system/cron/delete` - 删除 cron 任务（body 传 job）
- `GET /api/system/cron/next-runs` - 计算 cron 表达式的下次运行时间

### 防火墙

- `GET /api/system/firewall/status` - 获取防火墙状态
- `GET /api/system/firewall/rules` - 获取防火墙规则汇总
- `GET /api/system/firewall/summary` - 获取防火墙规则摘要统计

### SELinux

- `GET /api/system/selinux/status` - 获取 SELinux 状态
- `POST /api/system/selinux/mode` - 设置 SELinux 模式

### 软件包

- `GET /api/system/packages` - 获取软件包列表（name_filter/limit 参数）
- `GET /api/system/packages/<name>` - 查询软件包

### 系统更新

- `GET /api/system/updates` - 获取更新列表（limit/security_only 参数）
- `GET /api/system/updates/security` - 检查安全更新
- `GET /api/system/updates/history` - 获取更新历史

### 证书管理

- `GET /api/system/certificates` - 获取证书列表（paths/warn_days 参数）
- `GET /api/system/certificates/<path>` - 获取证书详情
- `GET /api/system/certificates/expiry` - 检查证书到期

### 文件完整性

- `GET /api/system/integrity/baseline` - 获取完整性基线
- `POST /api/system/integrity/baseline` - 建立完整性基线
- `GET /api/system/integrity/check` - 检查文件完整性
- `POST /api/system/integrity/watch` - 添加监控文件
- `POST /api/system/integrity/unwatch` - 移除监控文件
- `GET /api/system/integrity/watch` - 获取监控文件列表

### 性能监控

- `GET /api/system/perf/sample` - 采集性能样本
- `GET /api/system/perf/history` - 获取性能历史（hours/limit 参数）
- `GET /api/system/perf/summary` - 获取性能汇总（hours 参数）
- `POST /api/system/perf/clear` - 清空性能历史

### sysctl 参数

- `GET /api/system/sysctl/params` - 获取 sysctl 参数列表（filter_prefix/limit 参数）
- `GET /api/system/sysctl/params/<name>` - 获取 sysctl 参数
- `GET /api/system/sysctl/security` - 获取 sysctl 安全参数

### 终端执行

- `POST /api/system/terminal/exec` - 执行终端命令（cmd/cwd/timeout 参数）

### 磁盘 IO

- `GET /api/system/disk/io/stats` - 获取磁盘 IO 统计
- `GET /api/system/disk/io/rates` - 获取磁盘 IO 速率（interval_ms 参数）

## 告警通知 API

### 告警配置

- `GET /api/system/alerts/config` - 获取告警配置
- `POST /api/system/alerts/channel` - 更新告警渠道
- `POST /api/system/alerts/rule` - 更新告警规则

### 告警历史

- `GET /api/system/alerts/history` - 获取告警历史（limit/level 参数）

### 告警测试

- `POST /api/system/alerts/test` - 发送测试告警

### 告警触发检查

- `POST /api/system/alerts/check` - 一键巡检（全部告警检查）
- `POST /api/system/alerts/check/integrity` - 文件完整性告警检查
- `POST /api/system/alerts/check/cert` - 证书到期告警检查
- `POST /api/system/alerts/check/update` - 安全更新告警检查
- `POST /api/system/alerts/check/service` - 关键服务失败告警检查
- `POST /api/system/alerts/check/disk_full` - 磁盘空间不足告警检查

### 告警配置备份恢复

- `GET /api/system/alerts/config/backups` - 列出告警配置备份
- `POST /api/system/alerts/config/restore` - 从最近备份恢复告警配置
- `POST /api/system/alerts/restore-backup` - 恢复告警配置（backup 参数指定）

### auditd 审计策略配置

- `GET /api/system/auditd/config` - 读取 auditd.conf 配置（17 键白名单）
- `POST /api/system/auditd/config` - 更新 auditd.conf 配置（白名单校验+备份+重启+审计日志）
- `POST /api/system/auditd/restore` - 从最近备份恢复 auditd.conf
- `POST /api/system/auditd/restore-backup` - 恢复 auditd.conf（backup 参数指定）
- `GET /api/system/auditd/log` - 读取 auditd 服务日志

### 内核参数配置

- `GET /api/system/sysctl/params` - 读取内核参数当前值（15 键安全白名单）
- `POST /api/system/sysctl/param` - 更新内核参数（persist=true 持久化，false 运行时临时）
- `POST /api/system/sysctl/reset` - 重置内核参数到安全基线值
- `POST /api/system/sysctl/restore-baseline` - 恢复内核参数到安全基线值

### 系统审计日志读取

- `GET /api/system/audit-log` - 读取 audit.log 统计与明细（hours 时间范围参数）

## 加固项 API

### 加固项管理

- `GET /api/items` - 获取加固项列表
- `GET /api/items/<id>` - 获取加固项详情
- `POST /api/check` - 执行检测
- `POST /api/fix` - 执行加固（支持 temp_duration 参数临时加固，到期自动回滚）
- `POST /api/restore` - 执行还原

### 快照管理

- `GET /api/snapshots` - 获取快照列表
- `POST /api/snapshots` - 创建快照
- `GET /api/snapshots/<id>` - 获取快照详情
- `POST /api/snapshots/<id>/restore` - 恢复快照
- `POST /api/snapshots/<id>/delete` - 删除快照
- `GET /api/snapshots/diff` - 对比快照差异（快照 ID 列表）
- `GET /api/snapshots-diff` - 对比两快照差异（a/b 参数）
- `GET /api/snapshots/file-content` - 查看快照中单个文件的备份内容（snapshot/path 参数，防路径穿越，max_size 截断）

### 加固执行与预览

- `POST /api/preview` - 加固预检（dry-run，不实际执行）
- `POST /api/dry-run` - 加固试运行
- `POST /api/risk-preview` - 风险预览
- `GET /api/check-state` - 检测状态查询
- `GET /api/fix-state` - 加固状态查询
- `GET /api/fix-progress` - 加固进度查询
- `POST /api/restore-fix` - 还原加固
- `POST /api/verify-rollback` - 验证回滚可行性
- `GET /api/fix-history-diff` - 加固历史差异
- `GET /api/timeline` - 操作时间线
- `GET /api/baseline-report` - 基线报告
- `POST /api/mark-baseline` - 标记为基线
- `POST /api/backup` - 创建备份
- `POST /api/recovery` - 恢复操作

### 加固项分组与导入导出

- `GET /api/groups` - 获取加固项分组
- `POST /api/groups/add-items` - 向分组添加加固项
- `POST /api/groups/remove-items` - 从分组移除加固项
- `GET /api/templates` - 获取加固项模板
- `GET /api/export-items` - 导出加固项（CSV）
- `POST /api/import-items` - 导入加固项（CSV）

### 报告导出

- `GET /api/report/export` - 导出报告（format 参数：html/json/xlsx/csv）
- `GET /api/report/sign` - 签名报告
- `GET /api/report/verify` - 验证报告签名

### 策略配置

- `GET /api/policy` - 获取策略配置
- `POST /api/policy` - 更新策略配置
- `POST /api/policy/reset` - 重置策略配置
- `GET /api/policy-history` - 获取策略变更历史（limit 参数，含旧值/新值/时间戳）

### 配置导入导出

- `GET /api/config-export` - 导出配置（policy/alerts/schedule，sections 参数选择）
- `GET /api/config-import` - 导入配置（sections 参数选择，含预览确认）

### 审计日志

- `GET /api/audit` - 获取审计日志（limit/action/item_id 参数）

### 磁盘 IO

- `GET /api/system/disk-io` - 磁盘 IO 统计
- `GET /api/system/disk-io/rates` - 磁盘 IO 速率

### 文件完整性

- `GET /api/system/integrity/watch-files` - 获取文件完整性监控文件列表

### 证书管理

- `GET /api/system/certificates/detail` - 获取证书详情（path 参数）

### 性能历史

- `POST /api/system/perf/collect` - 手动触发性能数据采集

## 其他 API

- `GET /api/health` - 健康检查（无需认证）
- `GET /api/version` - 版本信息
- `GET /api/capabilities` - 能力清单
- `GET /api/status` - 系统状态汇总
- `GET /api/system/status-summary` - 系统状态汇总（系统管理）
- `GET /api/env` - 环境信息
- `GET /api/deps` - 依赖清单
- `GET /api/logs` - 获取 Web 面板运行日志
- `GET /api/daemon-log` - 获取守护进程日志
- `GET /api/schedule` - 获取定时任务列表
- `GET /api/current-user` - 获取当前登录用户信息
- `POST /api/logout` - 登出
- `POST /api/users` - 用户管理（创建/更新）
- `POST /api/users/change-password` - 修改密码
- `GET /api/report/download` - 下载报告文件（签名验证）
- `GET /api/sandbox` - 获取沙箱状态
- `POST /api/sandbox/exec` - 沙箱内执行命令（受限）
- `GET /api/sandbox/file` - 读取沙箱内文件

## 错误处理

所有 API 端点统一错误格式：

```json
{
  "error": "错误描述",
  "code": 400
}
```

HTTP 状态码：

- `200` - 成功
- `400` - 请求参数错误
- `401` - 未认证
- `403` - 权限不足
- `404` - 资源不存在
- `500` - 服务器内部错误

## 单元测试

项目包含 290 个单元测试用例，覆盖 sysadmin 核心功能：

- 系统信息/服务管理/证书管理/系统更新/文件完整性
- 告警触发/网络配置/终端执行/进程管理/日志查看
- cron 任务/防火墙/SELinux/软件包/更新历史/磁盘 IO/性能历史/告警历史

运行测试：

```bash
python3 tests/run_tests.py
```
