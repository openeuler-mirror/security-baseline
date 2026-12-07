# security-baseline 维护者

本文档介绍 security-baseline 项目的维护者团队、职责分工与联系方式。

## 维护者团队

### 核心维护者

| 姓名 | 角色 | 职责 | 联系方式 |
|------|------|------|----------|
| **wukaishun** | 项目创建者/核心维护者 | 架构设计/核心功能开发/代码审查/发布管理 | wuksh@chinatelecom.cn |
| **天翼云安全团队** | 核心维护者 | 安全加固/漏洞修复/合规性 | security-baseline@ctyun.cn |

### 模块维护者

| 模块 | 维护者 | 职责 |
|------|--------|------|
| **sysadmin.py** | wukaishun | 系统管理核心功能（服务/进程/网络/日志/cron/防火墙/SELinux/软件包/更新/证书/完整性/性能/sysctl/终端/磁盘 IO/网络连接） |
| **snapshot.py** | wukaishun | 快照管理（CAS 存储/创建/恢复/删除/对比） |
| **web_api.py** | wukaishun | Web API 端点（118 个端点，RESTful 风格） |
| **web_ui.py** | wukaishun | Web 面板（HTML/CSS/JS） |
| **report.py** | wukaishun | 报告导出（HTML/JSON/XLSX/CSV） |
| **policy_config.py** | wukaishun | 策略配置（policy.json 集中管理） |
| **audit_log.py** | wukaishun | 审计日志（操作审计记录） |
| **auth.py** | wukaishun | 用户认证（Bearer Token/Cookie） |
| **notify.py** | wukaishun | 告警通知（企业微信/webhook/脚本） |
| **web_server.py** | wukaishun | HTTP 服务器/路由/请求解析 |
| **main.py** | wukaishun | CLI 命令行接口 |
| **dengbao_*.py** | 天翼云安全团队 | 等保 2.0 扩展（89 个加固项） |
| **tests/** | wukaishun | 单元测试（180 个测试用例） |
| **doc/** | wukaishun | 文档（API 参考/部署/用户手册/开发者文档/FAQ/安全政策/行为准则/贡献指南/变更日志） |

## 职责分工

### 项目创建者/核心维护者

- **架构设计**：设计整体架构和模块划分
- **核心功能开发**：开发核心功能（系统管理/告警通知/快照管理/报告导出/策略配置）
- **代码审查**：审查所有 Pull Request，确保代码质量
- **发布管理**：管理版本发布（版本号/变更日志/RPM 包构建）
- **安全响应**：响应安全漏洞报告，发布安全更新
- **社区管理**：管理社区（Issue/PR/讨论），执行行为准则

### 模块维护者

- **功能开发**：开发模块功能
- **bug 修复**：修复模块 bug
- **代码审查**：审查模块相关 Pull Request
- **文档完善**：完善模块文档（docstring/API 文档/用户手册）

### 贡献者

- **功能建议**：提出新功能建议
- **bug 报告**：报告 bug
- **代码贡献**：贡献代码（遵循贡献指南）
- **文档贡献**：贡献文档（遵循文档规范）
- **测试贡献**：贡献测试（遵循测试规范）

## 联系方式

### 项目团队

- **邮件**：security-baseline@ctyun.cn
- **GitLab Issues**：https://gitlab.ctyun.cn/security/security-baseline/issues
- **GitLab MR**：https://gitlab.ctyun.cn/security/security-baseline/merge_requests

### 核心维护者

- **wukaishun**：wuksh@chinatelecom.cn
- **天翼云安全团队**：security-baseline@ctyun.cn

### 安全漏洞报告

- **邮件**：security-baseline@ctyun.cn（加密邮件，PGP 公钥见 SECURITY.md）
- **GitLab Private Issue**：创建私有 Issue（仅项目维护者可见）

## 决策流程

### 重大决策

重大决策（架构变更/新功能/发布计划）由核心维护者团队讨论决定：

1. **提案**：任何贡献者都可以提出提案（GitLab Issues）
2. **讨论**：核心维护者团队讨论提案（GitLab Issues/邮件）
3. **决策**：核心维护者团队投票决定（多数通过）
4. **执行**：核心维护者团队执行决策

### 日常决策

日常决策（bug 修复/文档完善/代码风格）由模块维护者决定：

1. **提案**：任何贡献者都可以提出提案（GitLab Issues/PR）
2. **审查**：模块维护者审查提案
3. **决策**：模块维护者决定（可以咨询核心维护者）
4. **执行**：模块维护者执行决策

## 成为维护者

### 成为模块维护者

要成为模块维护者，需要满足以下条件：

1. **贡献记录**：至少 10 个已合并的 Pull Request
2. **代码质量**：代码符合项目开发规范
3. **测试覆盖**：贡献的代码有足够的单元测试
4. **文档完善**：贡献的代码有足够的文档
5. **社区参与**：积极参与社区（Issue/PR/讨论）
6. **推荐**：由现有维护者推荐

### 成为核心维护者

要成为核心维护者，需要满足以下条件：

1. **模块维护者经验**：至少 6 个月模块维护者经验
2. **贡献记录**：至少 50 个已合并的 Pull Request
3. **架构理解**：深入理解项目架构和核心模块
4. **代码审查能力**：能够审查复杂 Pull Request
5. **社区影响力**：在社区中有影响力（帮助其他贡献者/回答问题）
6. **推荐**：由至少 2 名现有核心维护者推荐

## 行为准则

所有维护者和贡献者都必须遵守 [行为准则](CODE_OF_CONDUCT.md)。

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可证。
