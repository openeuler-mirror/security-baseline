# security-baseline 贡献指南

本文档介绍如何为 security-baseline 项目贡献代码。

## 开发环境搭建

### 系统要求

- **操作系统**：Linux（CentOS 7+/RHEL 7+/Ubuntu 18.04+/Debian 9+）
- **Python**：3.6+
- **Git**：2.0+

### 克隆项目

```bash
git clone https://gitlab.ctyun.cn/security/security-baseline.git
cd security-baseline
```

### 安装依赖

```bash
# 零依赖设计，无需安装外部依赖
# 只需要 Python 3.6+ 和 Git
```

### 运行测试

```bash
# 运行全部测试
python3 tests/run_tests.py

# 运行指定测试
python3 tests/run_tests.py -k alert

# 详细输出
python3 tests/run_tests.py -v
```

## 开发流程

### 1. Fork 项目

在 GitLab 上 fork 项目到自己的仓库。

### 2. 创建分支

```bash
# 创建功能分支
git checkout -b feature/your-feature

# 创建修复分支
git checkout -b fix/your-fix
```

### 3. 开发功能

按照开发规范编写代码：

- **代码风格**：PEP 8（4 空格缩进，无 Tab）
- **命名规范**：
  - 函数：`snake_case`（如 `get_system_info`）
  - 类：`PascalCase`（如 `WebServer`）
  - 常量：`UPPER_CASE`（如 `DEFAULT_WATCH_FILES`）
  - 私有函数：`_prefix`（如 `_load_baseline`）
- **函数设计**：
  - 单一职责：每个函数只做一件事
  - 参数校验：函数入口校验参数类型和范围
  - 错误处理：返回 `(success, message)` 或 `{'error': ...}` 统一格式
  - 文档字符串：每个函数都有 docstring（说明/参数/返回值）

### 4. 编写测试

为新功能编写单元测试：

```python
# tests/test_your_feature.py
def test_your_feature():
    """测试你的功能。"""
    result = your_feature()
    assert result['key'] == expected_value
```

### 5. 运行测试

```bash
# 运行全部测试，确保全部通过
python3 tests/run_tests.py
```

### 6. 提交代码

```bash
# 提交代码（英文标题，无编号，按功能点拆分，每个 commit >50 行）
git add -A
git commit -m "Add your feature with detailed description"
```

### 7. 推送分支

```bash
git push origin feature/your-feature
```

### 8. 创建 MR

在 GitLab 上创建 Merge Request，描述功能/修复内容。

## 代码审查

### 审查标准

- **功能完整性**：新功能是否完整实现
- **测试覆盖**：是否有足够的单元测试
- **代码质量**：是否符合开发规范
- **文档完善**：是否有足够的文档（docstring/API 文档/用户手册）

### 审查流程

1. **提交 MR**：创建 Merge Request
2. **自动测试**：CI 自动运行测试
3. **人工审查**：维护者审查代码
4. **修改反馈**：根据反馈修改代码
5. **合并**：审查通过后合并到 master

## 提交规范

### 提交信息格式

```
<类型>: <标题>

<详细描述>
```

### 类型

- **feat**：新功能
- **fix**：修复 bug
- **refactor**：重构
- **docs**：文档
- **test**：测试
- **chore**：构建/工具

### 示例

```
feat: Add alert trigger integration to system administration core module

- trigger_alert(rule_name, title, message, source): rule-based alert
  trigger checking rule enabled status and level
- check_and_alert_integrity: detect file integrity changes and trigger
  integrity_change rule alert
- check_and_alert_cert_expiry(warn_days): detect expiring/expired
  certificates and trigger cert_expiring rule alert
- check_and_alert_security_update: detect security updates and trigger
  security_update rule alert
- check_and_alert_service_failed(critical_services): detect failed
  critical services and trigger service_failed rule alert
- run_all_alert_checks: one-shot comprehensive alert check with
  per-check results and total_alerts/total_sent/ts summary
```

## 测试规范

### 测试文件

- **命名**：`tests/test_*.py`
- **风格**：函数风格（`def test_*()`），零依赖测试运行器
- **临时目录**：`tempfile.mkdtemp()` 创建，`shutil.rmtree()` 清理
- **断言**：明确断言返回值类型和内容

### 测试覆盖

- **新功能**：必须编写单元测试
- **bug 修复**：必须编写回归测试
- **测试通过率**：100%（全部测试通过）

## 文档规范

### docstring

每个函数都有 docstring：

```python
def your_function(param1, param2):
    """函数说明。

    参数:
      param1  参数1说明
      param2  参数2说明
    返回 (success, message): 返回值说明
    """
```

### API 文档

新 API 端点必须更新 `doc/api-reference.md`。

### 用户手册

新功能必须更新 `doc/user-manual.md`。

## 发布流程

### 版本号

- **主版本号**：重大功能变更
- **次版本号**：新功能
- **修订号**：bug 修复

### 发布步骤

1. **更新版本号**：`security-baseline.spec` 中的 `Version` 字段
2. **更新变更日志**：`CHANGELOG.md` 添加新版本记录
3. **构建 RPM**：`rpmbuild -ba security-baseline.spec`
4. **测试 RPM**：在测试环境安装验证
5. **发布**：推送到生产仓库

## 行为准则

### 尊重

- 尊重所有贡献者，无论经验水平
- 建设性反馈，避免人身攻击
- 接受不同观点，共同改进项目

### 透明

- 公开讨论项目决策
- 及时沟通问题和进展
- 诚实报告 bug 和安全问题

### 负责

- 对自己的代码负责
- 及时修复自己引入的 bug
- 帮助其他贡献者解决问题

## 联系方式

- **GitLab Issues**：https://gitlab.ctyun.cn/security/security-baseline/issues
- **GitLab MR**：https://gitlab.ctyun.cn/security/security-baseline/merge_requests
- **邮件**：security-baseline@ctyun.cn

## 许可证

本项目采用 Apache License 2.0 许可证，详见 [LICENSE](LICENSE) 文件。
