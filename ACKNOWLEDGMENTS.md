# security-baseline 致谢

本文档感谢为 security-baseline 项目做出贡献的个人、组织与项目。

## 贡献者

感谢以下贡献者为 security-baseline 项目做出的贡献：

### 核心贡献者

- **wukaishun**：项目创建者/核心维护者，负责架构设计/核心功能开发/代码审查/发布管理/安全响应/社区管理
- **天翼云安全团队**：核心维护者，负责安全加固/漏洞修复/合规性/等保 2.0 扩展

### 功能贡献者

- **wukaishun**：系统管理核心功能（服务/进程/网络/日志/cron/防火墙/SELinux/软件包/更新/证书/完整性/性能/sysctl/终端/磁盘 IO/网络连接）
- **wukaishun**：告警通知功能（3 个渠道/7 个规则/告警历史/告警触发/一键巡检）
- **wukaishun**：快照管理功能（CAS 存储/创建/恢复/删除/对比）
- **wukaishun**：报告导出功能（HTML/JSON/XLSX/CSV/HMAC-SHA256 签名）
- **wukaishun**：策略配置功能（policy.json 集中管理/即时生效）
- **wukaishun**：审计日志功能（操作审计记录）
- **wukaishun**：用户认证功能（Bearer Token/Cookie/会话管理）
- **wukaishun**：Web 面板功能（加固项/快照/报告/策略/系统管理/告警通知/审计日志）
- **wukaishun**：Web API 功能（118 个端点，RESTful 风格）
- **wukaishun**：CLI 功能（命令行接口/加固/还原/检测/快照/报告/策略/系统管理/告警通知）

### 测试贡献者

- **wukaishun**：180 个单元测试用例（覆盖 sysadmin 核心功能，100% 通过率）

### 文档贡献者

- **wukaishun**：API 参考文档/部署文档/用户手册/开发者文档/FAQ 文档/安全政策/行为准则/贡献指南/变更日志/维护者文档/路线图/贡献者文档

### 翻译贡献者

- **wukaishun**：中文文档（README/部署文档/用户手册/开发者文档/FAQ 文档/安全政策/行为准则/贡献指南/变更日志/维护者文档/路线图/贡献者文档）

### 安全贡献者

- **天翼云安全团队**：安全加固（危险命令黑名单/命令注入防护/危险操作确认/审计日志/报告签名/认证/权限控制）
- **天翼云安全团队**：等保 2.0 扩展（89 个加固项，GB/T 22239-2019 三级安全计算环境要求）

## 组织

感谢以下组织对 security-baseline 项目的支持：

### 天翼云科技有限公司

- **项目孵化**：security-baseline 是天翼云科技有限公司孵化的自主创新项目
- **资源支持**：提供开发资源/测试环境/发布渠道
- **安全支持**：提供安全加固/漏洞修复/合规性支持
- **官方网站**：https://www.ctyun.cn/

### 中国电信集团有限公司

- **集团支持**：中国电信集团有限公司对天翼云科技有限公司的支持
- **官方网站**：https://www.chinatelecom.com.cn/

## 开源项目

感谢以下开源项目为 security-baseline 项目提供的灵感和参考：

### 安全基线加固

- **CIS Benchmark**：https://www.cisecurity.org/benchmark/（安全基线加固参考）
- **OpenSCAP**：https://www.open-scap.org/（安全基线加固工具参考）
- **Lynis**：https://cisofy.com/lynis/（安全审计工具参考）

### Web 框架

- **Flask**：https://flask.palletsprojects.com/（Web 框架参考）
- **Django**：https://www.djangoproject.com/（Web 框架参考）
- **FastAPI**：https://fastapi.tiangolo.com/（Web 框架参考）

### 测试框架

- **pytest**：https://pytest.org/（测试框架参考）
- **unittest**：https://docs.python.org/3/library/unittest.html（测试框架参考）
- **nose2**：https://docs.nose2.io/（测试框架参考）

### 文档工具

- **Sphinx**：https://www.sphinx-doc.org/（文档工具参考）
- **MkDocs**：https://www.mkdocs.org/（文档工具参考）
- **GitBook**：https://www.gitbook.com/（文档工具参考）

### 监控工具

- **Prometheus**：https://prometheus.io/（监控工具参考）
- **Grafana**：https://grafana.com/（监控仪表盘参考）
- **Zabbix**：https://www.zabbix.com/（监控工具参考）

### 容器工具

- **Docker**：https://www.docker.com/（容器工具参考）
- **Kubernetes**：https://kubernetes.io/（容器编排参考）
- **Docker Compose**：https://docs.docker.com/compose/（容器编排参考）

### 版本控制

- **Git**：https://git-scm.com/（版本控制参考）
- **GitLab**：https://gitlab.com/（代码托管/CI/CD 参考）
- **GitHub**：https://github.com/（代码托管/CI/CD 参考）

## 标准与规范

感谢以下标准与规范为 security-baseline 项目提供的指导：

### 安全标准

- **GB/T 22239-2019**：信息安全技术 网络安全等级保护基本要求（等保 2.0）
- **CIS Benchmark**：Center for Internet Security Benchmark（安全基线加固标准）
- **PCI DSS**：Payment Card Industry Data Security Standard（支付卡行业数据安全标准）
- **ISO 27001**：信息安全管理体系标准
- **NIST Cybersecurity Framework**：美国国家标准与技术研究院网络安全框架

### 开发规范

- **PEP 8**：Python 代码风格指南
- **Semantic Versioning**：语义化版本控制规范
- **Keep a Changelog**：变更日志规范
- **Conventional Commits**：提交信息规范

### 许可证

- **Apache License 2.0**：开源许可证
- **MIT License**：开源许可证
- **GPL v3**：开源许可证

## 社区

感谢以下社区为 security-baseline 项目提供的支持：

### 开源社区

- **开源中国**：https://www.oschina.net/（开源社区支持）
- **CSDN**：https://www.csdn.net/（技术社区支持）
- **掘金**：https://juejin.cn/（技术社区支持）
- **Stack Overflow**：https://stackoverflow.com/（技术问答社区支持）

### 安全社区

- **FreeBuf**：https://www.freebuf.com/（安全社区支持）
- **安全客**：https://www.anquanke.com/（安全社区支持）
- **先知社区**：https://xz.aliyun.com/（安全社区支持）

## 特别感谢

特别感谢以下个人和组织对 security-baseline 项目的特别贡献：

### 特别贡献

- **天翼云科技有限公司**：项目孵化/资源支持/安全支持
- **中国电信集团有限公司**：集团支持
- **所有贡献者**：感谢所有为 security-baseline 项目做出贡献的个人和组织

### 特别致谢

- **用户**：感谢所有使用 security-baseline 项目的用户，您的反馈是我们前进的动力
- **社区**：感谢所有关注 security-baseline 项目的社区，您的支持是我们最大的鼓励
- **开源精神**：感谢开源精神，让我们能够共同创造更好的世界

## 联系我们

- **项目团队**：security-baseline@ctyun.cn
- **GitLab Issues**：https://gitlab.ctyun.cn/security/security-baseline/issues
- **GitLab MR**：https://gitlab.ctyun.cn/security/security-baseline/merge_requests
- **官方网站**：https://www.ctyun.cn/

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可证。
