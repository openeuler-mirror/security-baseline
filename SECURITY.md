# security-baseline 安全政策

本文档介绍 security-baseline 项目的安全政策，包括漏洞报告、安全更新、安全加固与合规性。

## 支持的版本

我们仅为以下版本提供安全更新：

| 版本 | 支持状态 |
|------|----------|
| 0.1.1-8 | ✅ 支持 |
| 0.1.1-7 | ✅ 支持 |
| 0.1.1-6 | ⚠️ 有限支持 |
| 0.1.1-5 | ⚠️ 有限支持 |
| < 0.1.1-5 | ❌ 不支持 |

## 漏洞报告

### 报告渠道

如果您发现 security-baseline 中的安全漏洞，请通过以下渠道报告：

- **GitLab Issues**：https://gitlab.ctyun.cn/security/security-baseline/issues（标记为 `security`）
- **邮件**：security-baseline@ctyun.cn（加密邮件，PGP 公钥见下文）
- **紧急联系人**：+86-xxx-xxxx-xxxx（仅限紧急安全漏洞）

### 报告内容

请在报告中包含以下信息：

1. **漏洞描述**：漏洞的类型、影响范围、严重程度
2. **复现步骤**：详细的复现步骤（包括环境、配置、操作）
3. **影响评估**：漏洞可能导致的后果（数据泄露/权限提升/拒绝服务等）
4. **修复建议**：如果有，提供修复建议或补丁
5. **联系方式**：您的联系方式（用于后续沟通）

### 响应时间

我们承诺在收到漏洞报告后：

- **24 小时内**：确认收到报告，初步评估严重程度
- **72 小时内**：提供详细评估结果，确定修复计划
- **7 天内**：发布安全更新（严重漏洞）
- **30 天内**：发布安全更新（一般漏洞）

### 漏洞披露

我们遵循**负责任的披露**原则：

- **私下修复**：在发布安全更新前，不会公开漏洞细节
- **协调披露**：与报告者协调披露时间，确保用户有足够时间更新
- **公开致谢**：在安全更新发布后，公开致谢报告者（如果报告者同意）

## 安全更新

### 更新渠道

安全更新通过以下渠道发布：

- **RPM 包**：`yum update security-baseline`
- **GitLab Releases**：https://gitlab.ctyun.cn/security/security-baseline/releases
- **邮件通知**：security-baseline-announce@ctyun.cn（订阅安全公告）

### 更新频率

- **严重漏洞**：立即发布安全更新
- **一般漏洞**：每月发布安全更新
- **常规更新**：每季度发布功能更新

### 更新验证

安全更新发布后，请验证更新：

```bash
# 检查版本
security-baseline --version

# 检查更新内容
cat /usr/share/doc/security-baseline/CHANGELOG.md

# 运行测试
python3 tests/run_tests.py
```

## 安全加固

### 已实现的安全加固

- **危险命令黑名单**：`add_cron_job()` 危险命令黑名单（rm/mkfs/dd/shutdown/poweroff/halt/reboot/init 0/init 6/> /dev/sda/> /dev/hda/chmod -R 777 //chown -R/passwd/userdel/usermod），防止误操作系统故障
- **命令注入防护**：`is_safe_command()` 命令注入防护（反引号/$()/管道符等），防止命令注入攻击
- **危险操作确认**：Web 面板危险操作（删除快照/删除组/移除监控文件/删除 cron 任务/结束进程/删除用户/重置策略/清空性能历史）二次确认
- **审计日志**：高危操作记录审计日志（add_cron_job/del_cron_job/add_watch_file 等）
- **报告签名**：HMAC-SHA256 报告签名防篡改，html/json 自动生成后嵌入签名
- **认证**：Bearer Token / Cookie 认证（8h 滑动过期）
- **权限控制**：危险操作需要管理员权限
- **输入验证**：API 参数校验（类型/范围/格式），防止注入攻击
- **输出编码**：HTML 输出编码（防 XSS 攻击）
- **SQL 注入防护**：参数化查询（防 SQL 注入攻击，项目无数据库）

### 安全加固建议

为了进一步提高安全性，建议：

1. **定期更新**：定期更新 security-baseline 到最新版本
2. **最小权限**：运行 security-baseline 时使用最小权限（root 仅在必要时使用）
3. **网络隔离**：将 security-baseline 部署在隔离网络中，限制外部访问
4. **日志监控**：定期查看审计日志和守护进程日志，及时发现异常
5. **备份配置**：定期备份策略配置和告警配置
6. **安全扫描**：定期使用安全扫描工具扫描 security-baseline（如 Nessus/OpenVAS）

## 合规性

### 等保 2.0

security-baseline 符合 GB/T 22239-2019《信息安全技术 网络安全等级保护基本要求》三级安全计算环境要求：

- **身份鉴别**：20 个加固项（密码策略/登录锁定/会话超时等）
- **访问控制**：5 个加固项（文件权限/目录权限/特殊权限等）
- **安全审计**：10 个加固项（审计策略/审计日志/审计保护等）
- **入侵防范**：15 个加固项（SSH 加固/网络加固/内核参数等）
- **恶意代码防范**：5 个加固项（病毒防护/恶意软件检测等）
- **可信验证**：8 个加固项（文件完整性/启动项完整性等）
- **数据完整性与保密性**：9 个加固项（数据加密/数据备份/数据恢复等）
- **数据备份恢复**：2 个加固项（备份策略/恢复策略等）

### CIS Benchmark

security-baseline 参考 CIS（Center for Internet Security）Benchmark 实现安全加固：

- **CIS CentOS 7 Benchmark**：覆盖 200+ 个检查项
- **CIS Ubuntu 18.04 Benchmark**：覆盖 200+ 个检查项

### PCI DSS

security-baseline 参考 PCI DSS（Payment Card Industry Data Security Standard）实现安全加固：

- **Requirement 2**：不使用供应商默认密码和安全参数
- **Requirement 7**：限制访问权限
- **Requirement 8**：标识和认证访问
- **Requirement 10**：跟踪和监控所有对网络资源和持卡人数据的访问

## 安全联系人

- **安全团队**：security-baseline@ctyun.cn
- **PGP 公钥**：

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
...
-----END PGP PUBLIC KEY BLOCK-----
```

## 安全更新历史

- **0.1.1-8**（2026-12-05）：危险命令黑名单/命令注入防护/危险操作确认/审计日志/报告签名/认证/权限控制
- **0.1.1-7**（2026-12-04）：RSYSLOG.check 只读检测严重 bug 修复
- **0.1.1-6**（2026-12-03）：check 固定串行执行，废弃并行方案
- **0.1.1-5**（2026-12-02）：22 个加固项 suggestion 真实建议填充/severity 真实评级填充
- **0.1.1-4**（2026-12-01）：有状态命令幂等执行助手/append_line 幂等化
- **0.1.1-3**（2026-11-30）：老 backup 融合快照 CAS 存储/daemon-status 查看守护状态
- **0.1.1-2**（2026-11-29）：两个快照间 diff 对比/配置文件支持 /etc/security-baseline.conf
- **0.1.1-1**（2026-11-28）：daemon 状态文件 last_run.json 供外部查询/daemon-log 支持 --clear 清空日志
- **0.1.1**（2026-11-27）：初始版本，包含 103 个加固项（22 个内置项 + 81 个扩展项）

## 安全最佳实践

1. **加固前创建快照**：加固操作前自动创建快照，确保可还原
2. **定期巡检**：建议每日执行一键巡检，及时发现安全风险
3. **及时处理告警**：收到告警后及时处理，避免安全事件
4. **定期更新**：定期检查安全更新，及时更新系统
5. **备份配置**：定期备份策略配置和告警配置
6. **审计日志**：定期查看审计日志，了解系统操作历史
7. **最小权限**：运行 security-baseline 时使用最小权限
8. **网络隔离**：将 security-baseline 部署在隔离网络中
9. **日志监控**：定期查看审计日志和守护进程日志
10. **安全扫描**：定期使用安全扫描工具扫描 security-baseline

## 参考

- **GB/T 22239-2019**：信息安全技术 网络安全等级保护基本要求
- **CIS Benchmark**：https://www.cisecurity.org/benchmark/
- **PCI DSS**：https://www.pcisecuritystandards.org/
- **OWASP Top 10**：https://owasp.org/www-project-top-ten/
- **NIST Cybersecurity Framework**：https://www.nist.gov/cyberframework
