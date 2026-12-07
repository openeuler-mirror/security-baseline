# security-baseline 常见问题（FAQ）

本文档回答 security-baseline 使用过程中的常见问题。

## 安装与部署

### Q1: 支持哪些操作系统？

A: 支持 CentOS 7+/RHEL 7+/Ubuntu 18.04+/Debian 9+。其他 Linux 发行版理论上兼容，但未经过充分测试。

### Q2: 需要 root 权限吗？

A: 是的，加固操作需要修改系统配置文件（/etc/passwd、/etc/shadow、/etc/ssh/sshd_config 等），必须 root 权限。

### Q3: 有外部依赖吗？

A: 没有外部依赖（零依赖设计），只需要 Python 3.6+。

### Q4: 如何升级到新版本？

A:
1. 备份配置：`cp /etc/security-baseline/security-baseline.cfg /tmp/`
2. 卸载旧版本：`yum remove security-baseline`
3. 安装新版本：`yum install security-baseline-*.rpm`
4. 恢复配置：`cp /tmp/security-baseline.cfg /etc/security-baseline/`

## 加固与还原

### Q5: 加固前需要做什么准备？

A:
1. **创建快照**：加固操作前自动创建快照，确保可还原
2. **备份配置**：备份重要配置文件（/etc/passwd、/etc/shadow 等）
3. **测试环境**：建议先在测试环境验证加固效果
4. **业务低峰**：建议在业务低峰期执行加固

### Q6: 加固失败怎么办？

A:
1. **查看日志**：`security-baseline --mode daemon-log`
2. **检查前置条件**：内存/SELinux/SSH 等前置检查是否通过
3. **回滚**：`security-baseline --mode restore --snapshot latest`
4. **分析原因**：查看审计日志和守护进程日志

### Q7: 加固后系统异常怎么办？

A:
1. **立即还原**：`security-baseline --mode restore --snapshot latest`
2. **验证还原效果**：`security-baseline`
3. **分析原因**：查看审计日志和守护进程日志
4. **重新加固**：排除异常原因后重新加固

### Q8: 如何只加固指定项？

A:
```bash
# 加固指定项(ID 1, 2, 3)
security-baseline --mode fix --items 1,2,3

# 加固指定组(身份鉴别)
security-baseline --mode fix --group identity
```

### Q9: 如何只还原指定项？

A:
```bash
# 还原指定项(ID 1, 2, 3)
security-baseline --mode restore --items 1,2,3

# 还原指定组(身份鉴别)
security-baseline --mode restore --group identity
```

## 快照管理

### Q10: 快照占用多少空间？

A: 快照使用 CAS（内容寻址存储）去重，相同内容只存一份，节省空间。具体占用取决于文件数量和大小，一般几十 MB 到几百 MB。

### Q11: 如何删除旧快照？

A:
```bash
# 删除指定快照
security-baseline --mode snapshot-delete --snapshot <snapshot_id>

# 删除全部快照(危险操作)
security-baseline --mode snapshot-delete --all
```

### Q12: 快照保留多久？

A: 快照默认保留 30 天，可在 `policy.json` 中配置 `snapshot_retention_days`。

### Q13: 如何对比两个快照？

A:
```bash
# 对比两个快照
security-baseline --mode snapshot-diff --snapshot-a <id1> --snapshot-b <id2>
```

## 报告导出

### Q14: 支持哪些报告格式？

A: 支持 HTML/JSON/XLSX/CSV 4 种格式。HTML 适合查看，JSON 适合程序处理，XLSX 适合 Excel 分析，CSV 适合导入数据库。

### Q15: 如何验证报告是否被篡改？

A:
1. **签名报告**：`security-baseline --mode report-sign --report report.html`
2. **验证报告**：`security-baseline --mode report-verify --report report.html`

### Q16: 报告包含哪些内容？

A: 报告包含检测时间/系统信息/加固项列表（ID/名称/状态/严重级别/建议）/统计信息（通过/未通过/已加固/已还原）。

## 策略配置

### Q17: 如何修改策略配置？

A:
1. **Web 面板**："策略" tab →"编辑"→ 修改值 →"保存"
2. **CLI**：`security-baseline --mode policy-set --key password_min_length --value 12`

### Q18: 策略配置修改后何时生效？

A: 策略配置修改即时生效于 check 判定（无需重启）。

### Q19: 如何恢复默认策略？

A:
1. **Web 面板**："策略" tab →"重置"→ 确认
2. **CLI**：`security-baseline --mode policy-reset`

## 系统管理

### Q20: 如何查看系统状态？

A: Web 面板"系统管理" tab →"系统状态"，查看主机名/OS/内核/运行时间/负载/CPU/内存/磁盘。

### Q21: 如何管理服务？

A: Web 面板"系统管理" tab →"服务管理"，查看服务列表/状态/详情，支持启动/停止/重启/重载/启用/禁用。

### Q22: 如何查看进程？

A: Web 面板"系统管理" tab →"进程管理"，查看进程列表/TOP 进程/进程树/进程详情，支持结束进程。

### Q23: 如何查看日志？

A: Web 面板"系统管理" tab →"日志查看"，查看系统日志（journal/syslog/messages），支持按 unit/优先级过滤。

### Q24: 如何管理 cron 任务？

A: Web 面板"系统管理" tab →"cron 任务"，查看/添加/删除 cron 任务。危险命令（rm/mkfs/dd）被禁止。

### Q25: 如何查看防火墙状态？

A: Web 面板"系统管理" tab →"防火墙"，查看 firewalld/iptables/nftables 状态和规则汇总。

### Q26: 如何查看 SELinux 状态？

A: Web 面板"系统管理" tab →"SELinux"，查看模式/启用/策略/布尔值，支持设置 enforcing/permissive 模式。

### Q27: 如何查看软件包？

A: Web 面板"系统管理" tab →"软件包"，查看软件包列表/详情，支持按名称过滤。

### Q28: 如何查看系统更新？

A: Web 面板"系统管理" tab →"系统更新"，查看更新列表/安全更新/更新历史。

### Q29: 如何查看证书？

A: Web 面板"系统管理" tab →"证书管理"，查看证书列表/详情/到期时间。

### Q30: 如何管理文件完整性？

A: Web 面板"系统管理" tab →"文件完整性"，查看基线/监控文件列表，支持建立/更新基线，添加/移除监控文件。

### Q31: 如何查看性能监控？

A: Web 面板"系统管理" tab →"性能监控"，查看性能历史/汇总，支持按时间范围过滤，支持清空历史。

### Q32: 如何查看 sysctl 参数？

A: Web 面板"系统管理" tab →"sysctl 参数"，查看参数列表/详情/安全参数（合规/不合规）。

### Q33: 如何执行终端命令？

A: Web 面板"系统管理" tab →"终端执行"，执行只读命令（ls/cat/df/free/ps/ss/ip/journalctl 等），危险命令被禁止。

### Q34: 如何查看磁盘 IO？

A: Web 面板"系统管理" tab →"磁盘 IO"，查看 IO 统计/速率。

### Q35: 如何查看网络连接？

A: Web 面板"系统管理" tab →"网络连接"，查看监听端口/已建立连接。

## 告警通知

### Q36: 支持哪些告警渠道？

A: 支持 3 个告警渠道：企业微信机器人（webhook key）、自定义 webhook（URL）、自定义脚本（脚本路径）。

### Q37: 支持哪些告警规则？

A: 支持 7 个告警规则：加固失败/检测失败高危/文件完整性变更/证书到期/安全更新/磁盘满/服务失败。

### Q38: 如何配置告警渠道？

A: Web 面板"告警通知" tab →"告警渠道"，启用/禁用渠道，配置渠道参数。

### Q39: 如何配置告警规则？

A: Web 面板"告警通知" tab →"告警规则"，启用/禁用规则，设置规则级别（低/中/高/严重）。

### Q40: 如何测试告警？

A: Web 面板"告警通知" tab →"发送测试告警"，测试告警会发送到所有启用的渠道。

### Q41: 如何执行一键巡检？

A: Web 面板"告警通知" tab →"一键巡检"，执行全部告警检查（文件完整性/证书/安全更新/关键服务）。

### Q42: 告警历史保留多久？

A: 告警历史保留 500 条轮转，可在 `security-baseline.cfg` 中配置 `alert_history_file`。

## 审计日志

### Q43: 如何查看审计日志？

A: Web 面板"审计日志" tab，查看操作审计日志（时间/操作/用户/详情），支持按操作/加固项 ID 过滤。

### Q44: 审计日志保留多久？

A: 审计日志默认保留 90 天，可在 `policy.json` 中配置 `audit_log_retention_days`。

## 性能优化

### Q45: 检测性能如何？

A: 103 项检测约 10.5 秒（并行化，8 workers），串行约 309 秒。

### Q46: 快照创建性能如何？

A: 快照创建使用 CAS 去重，速度取决于文件数量和大小，一般几秒到几十秒。

### Q47: 快照差异对比性能如何？

A: 快照差异对比使用文件大小预判，大小不同直接报"有差异"（不用读内容），大小相同才读内容比较，速度快。

## 故障排查

### Q48: Web 面板无法访问？

A:
1. 检查防火墙是否放行 8080 端口：`firewall-cmd --list-ports`
2. 检查 Web 面板是否启动：`security-baseline --mode daemon-status`
3. 查看日志：`security-baseline --mode daemon-log`

### Q49: 加固失败？

A:
1. 检查前置条件：内存/SELinux/SSH 等前置检查是否通过
2. 查看日志：`security-baseline --mode daemon-log`
3. 回滚：`security-baseline --mode restore --snapshot latest`

### Q50: 告警不发送？

A:
1. 检查告警渠道是否启用：Web 面板"告警通知" tab →"告警渠道"
2. 检查告警规则是否启用：Web 面板"告警通知" tab →"告警规则"
3. 测试告警：Web 面板"告警通知" tab →"发送测试告警"
4. 查看日志：`security-baseline --mode daemon-log`

### Q51: 快照恢复失败？

A:
1. 检查快照文件是否完整：`security-baseline --mode snapshot-list`
2. 检查是否有权限写入目标路径
3. 查看日志：`security-baseline --mode daemon-log`

## 其他问题

### Q52: 如何卸载？

A:
```bash
# RPM 包卸载
yum remove security-baseline

# 二进制卸载
make uninstall

# 清理配置文件(可选)
rm -rf /etc/security-baseline/
rm -rf /var/log/security-baseline/
rm -rf /var/lib/security-baseline/
```

### Q53: 如何查看版本？

A:
```bash
# CLI 查看版本
security-baseline --version

# Web API 查看版本
curl http://localhost:8080/api/version
```

### Q54: 如何贡献代码？

A: 参考 [开发者文档](developer-guide.md) 的贡献指南。

### Q55: 如何报告问题？

A: 在 GitLab 上创建 Issue，描述问题现象/复现步骤/系统环境/日志信息。
