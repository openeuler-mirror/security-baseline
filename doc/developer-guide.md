# security-baseline 开发者文档

本文档介绍 security-baseline 的架构设计、代码结构、开发规范与贡献指南。

## 架构设计

### 整体架构

```
┌─────────────────────────────────────────────────────────────┐
│                        Web 面板                              │
│  (加固项/快照/报告/策略/系统管理/告警通知/审计日志)              │
├─────────────────────────────────────────────────────────────┤
│                        Web API                               │
│  (118 个端点, RESTful 风格, JSON 响应)                         │
├─────────────────────────────────────────────────────────────┤
│                        核心业务                               │
│  (sysadmin/alert/integrity/cert/update/service/perf/network)  │
├─────────────────────────────────────────────────────────────┤
│                        基础设施                               │
│  (snapshot/report/policy/audit/auth/notify/web_server)       │
├─────────────────────────────────────────────────────────────┤
│                        系统接口                               │
│  (subprocess/os/sys/re/json/hashlib/socket/ssl)              │
└─────────────────────────────────────────────────────────────┘
```

### 模块划分

| 模块 | 职责 | 文件 |
|------|------|------|
| **Web 面板** | 用户界面（HTML/CSS/JS） | `web_ui.py` |
| **Web API** | API 端点（路由/请求处理/响应） | `web_api.py` |
| **系统管理** | 系统管理功能（服务/进程/网络/日志/cron/防火墙/SELinux/软件包/更新/证书/完整性/性能/sysctl/终端/磁盘 IO/网络连接） | `sysadmin.py` |
| **告警通知** | 告警渠道/规则/历史/触发 | `sysadmin.py` (alert 相关函数) |
| **文件完整性** | 基线建立/检查/监控文件管理 | `sysadmin.py` (integrity 相关函数) |
| **快照管理** | 快照创建/恢复/删除/对比 | `snapshot.py` |
| **报告导出** | 报告生成/签名/验证 | `report.py`, `report_sign.py` |
| **策略配置** | 策略加载/保存/重置 | `policy_config.py` |
| **审计日志** | 操作审计记录 | `audit_log.py` |
| **认证** | 用户认证/会话管理 | `auth.py` |
| **通知** | 告警发送（企业微信/webhook/脚本） | `notify.py` |
| **Web 服务器** | HTTP 服务器/路由/请求解析 | `web_server.py` |
| **CLI** | 命令行接口 | `main.py` |

## 代码结构

```
security-baseline/
├── security-baseline/           # 主代码目录
│   ├── main.py                  # CLI 入口
│   ├── web_ui.py                # Web 面板（HTML/CSS/JS）
│   ├── web_api.py               # Web API 端点
│   ├── web_server.py            # HTTP 服务器
│   ├── web_lifecycle.py         # Web 生命周期管理
│   ├── sysadmin.py              # 系统管理核心
│   ├── snapshot.py              # 快照管理
│   ├── report.py                # 报告导出
│   ├── report_sign.py           # 报告签名
│   ├── policy_config.py         # 策略配置
│   ├── audit_log.py             # 审计日志
│   ├── auth.py                  # 用户认证
│   ├── notify.py                # 告警通知
│   ├── base_function.py         # 基础功能
│   ├── mapping.py               # 加固项映射
│   ├── declarative.py           # 声明式模板
│   ├── dengbao_*.py             # 等保 2.0 扩展
│   └── ...
├── tests/                       # 测试目录
│   ├── run_tests.py             # 测试运行器
│   ├── test_base_function.py    # 基础功能测试
│   ├── test_declarative.py      # 声明式模板测试
│   ├── test_schedule.py         # 调度测试
│   ├── test_snapshot.py         # 快照测试
│   ├── test_sysadmin_alerts.py  # 告警触发测试
│   ├── test_sysadmin_core.py    # 核心功能测试
│   ├── test_sysadmin_extended.py # 扩展功能测试
│   ├── test_sysadmin_management.py # 管理功能测试
│   ├── test_sysadmin_integration.py # 集成功能测试
│   └── test_sysadmin_network.py # 网络功能测试
├── doc/                         # 文档目录
│   ├── api-reference.md         # API 参考文档
│   ├── deployment.md            # 部署文档
│   ├── user-manual.md           # 用户手册
│   ├── developer-guide.md       # 开发者文档
│   └── ...
├── security-baseline.spec       # RPM 打包配置
├── Makefile                     # 编译配置
└── README.md                    # 项目说明
```

## 开发规范

### 代码风格

- **Python 版本**：3.6+（兼容 CentOS 7 默认 Python 3.6）
- **编码规范**：PEP 8（4 空格缩进，无 Tab）
- **命名规范**：
  - 函数：`snake_case`（如 `get_system_info`）
  - 类：`PascalCase`（如 `WebServer`）
  - 常量：`UPPER_CASE`（如 `DEFAULT_WATCH_FILES`）
  - 私有函数：`_prefix`（如 `_load_baseline`）

### 函数设计

- **单一职责**：每个函数只做一件事
- **参数校验**：函数入口校验参数类型和范围
- **错误处理**：返回 `(success, message)` 或 `{'error': ...}` 统一格式
- **文档字符串**：每个函数都有 docstring（说明/参数/返回值）

### 测试规范

- **测试文件**：`tests/test_*.py`（函数风格，零依赖测试运行器）
- **测试函数**：`def test_*()`（每个测试独立，无依赖）
- **临时目录**：`tempfile.mkdtemp()` 创建，`shutil.rmtree()` 清理
- **断言**：明确断言返回值类型和内容

### 提交规范

- **提交信息**：英文标题，无编号，按功能点拆分，每个 commit >50 行
- **提交粒度**：每个功能点一个 commit，不混合多个功能
- **提交频率**：完成一个功能点后立即提交

## 核心模块详解

### sysadmin.py（系统管理核心）

#### 功能划分

| 功能 | 函数 | 说明 |
|------|------|------|
| **系统信息** | `get_system_info()` | 获取系统信息（主机名/OS/内核/运行时间/负载/CPU/内存/磁盘） |
| **服务管理** | `list_services()` / `get_service_status()` / `service_action()` | 服务列表/状态/操作 |
| **进程管理** | `list_processes()` / `get_process_detail()` / `kill_process()` / `get_process_tree()` / `get_top_processes()` | 进程列表/详情/结束/树/TOP |
| **网络配置** | `get_network_info()` / `get_network_connections()` / `get_network_config()` / `set_hostname()` | 网络信息/连接/配置/主机名 |
| **日志查看** | `get_system_logs()` | 系统日志（journal/syslog/messages） |
| **cron 任务** | `list_cron_jobs()` / `add_cron_job()` / `delete_cron_job()` | cron 任务列表/添加/删除 |
| **防火墙** | `get_firewall_status()` / `get_firewall_rules_summary()` | 防火墙状态/规则汇总 |
| **SELinux** | `get_selinux_status()` / `set_selinux_mode()` | SELinux 状态/模式设置 |
| **软件包** | `list_packages()` / `query_package()` | 软件包列表/查询 |
| **系统更新** | `list_updates()` / `check_security_updates()` / `get_update_history()` | 更新列表/安全更新/更新历史 |
| **证书管理** | `list_certificates()` / `get_certificate_detail()` / `check_certificates_expiry()` | 证书列表/详情/到期检查 |
| **文件完整性** | `build_integrity_baseline()` / `check_integrity()` / `add_watch_file()` / `remove_watch_file()` / `list_watch_files()` | 基线建立/检查/监控文件管理 |
| **性能监控** | `collect_perf_sample()` / `get_perf_history()` / `get_perf_summary()` / `clear_perf_history()` | 性能采样/历史/汇总/清空 |
| **sysctl 参数** | `get_sysctl_params()` / `get_sysctl_param()` / `get_sysctl_security_params()` | sysctl 参数列表/详情/安全参数 |
| **终端执行** | `exec_terminal()` / `is_safe_command()` | 终端命令执行/安全检查 |
| **磁盘 IO** | `get_disk_io_stats()` / `get_disk_io_rates()` | 磁盘 IO 统计/速率 |
| **告警通知** | `get_alert_config()` / `update_alert_channel()` / `update_alert_rule()` / `get_alert_history()` / `trigger_alert()` / `check_and_alert_*()` / `run_all_alert_checks()` | 告警配置/渠道/规则/历史/触发/一键巡检 |

#### 设计模式

- **统一返回格式**：`(success, message)` 或 `{'error': ...}` 或 `{'key': value, ...}`
- **参数校验**：函数入口校验参数类型和范围（如 `isinstance(limit, int)`）
- **错误处理**：`try-except` 捕获异常，返回统一错误格式
- **审计日志**：高危操作记录审计日志（`audit_log.record()`）
- **临时文件**：使用 `tempfile` 创建临时文件，`shutil.rmtree()` 清理

### snapshot.py（快照管理）

#### 功能划分

| 功能 | 函数 | 说明 |
|------|------|------|
| **快照创建** | `create_snapshot()` | 创建快照（CAS 存储，去重） |
| **快照恢复** | `restore_snapshot()` | 恢复快照（文件级恢复） |
| **快照删除** | `delete_snapshot()` | 删除快照（CAS 引用计数） |
| **快照列表** | `list_snapshots()` | 列出全部快照 |
| **快照详情** | `get_snapshot()` | 获取快照详情 |
| **快照对比** | `diff_snapshots()` | 对比两个快照差异 |

#### 设计模式

- **CAS 存储**：内容寻址存储（按 MD5 去重，节省空间）
- **引用计数**：文件引用计数（删除快照时递减，0 时删除文件）
- **流式读取**：大文件流式读取（8KB 块，避免内存爆掉）
- **文件大小预判**：快照差异对比先用文件大小预判（大小不同直接报"有差异"）

### web_api.py（Web API 端点）

#### 功能划分

| 功能 | 端点 | 说明 |
|------|------|------|
| **认证** | `POST /api/login` / `POST /api/logout` | 登录/注销 |
| **加固项** | `GET /api/items` / `POST /api/check` / `POST /api/fix` / `POST /api/restore` | 加固项管理 |
| **快照** | `GET /api/snapshots` / `POST /api/snapshots` / `GET /api/snapshots/<id>` / `POST /api/snapshots/<id>/restore` / `POST /api/snapshots/<id>/delete` / `GET /api/snapshots/diff` | 快照管理 |
| **报告** | `GET /api/report/export` / `GET /api/report/sign` / `GET /api/report/verify` | 报告导出/签名/验证 |
| **策略** | `GET /api/policy` / `POST /api/policy` / `POST /api/policy/reset` | 策略配置 |
| **系统管理** | `GET /api/system/*` (118 个端点) | 系统管理功能 |
| **告警通知** | `GET /api/system/alerts/*` / `POST /api/system/alerts/*` | 告警配置/历史/测试/触发检查 |
| **审计日志** | `GET /api/audit` | 审计日志查看 |
| **其他** | `GET /api/health` / `GET /api/version` / `GET /api/capabilities` / `GET /api/status` / `GET /api/system/status-summary` | 健康检查/版本/能力清单/状态汇总 |

#### 设计模式

- **RESTful 风格**：GET 查询/POST 修改/DELETE 删除
- **统一响应格式**：`{'key': value, ...}` 或 `{'error': ...}`
- **参数校验**：`request.query_get()` / `request.body` 参数校验
- **错误处理**：`try-except` 捕获异常，返回统一错误格式
- **认证**：`auth.validate_session()` 验证 token

## 贡献指南

### 开发流程

1. **Fork 项目**：fork 到自己的仓库
2. **创建分支**：`git checkout -b feature/your-feature`
3. **开发功能**：按照开发规范编写代码
4. **编写测试**：为新功能编写单元测试
5. **运行测试**：`python3 tests/run_tests.py` 确保全部通过
6. **提交代码**：`git commit -m "Add your feature"`
7. **推送分支**：`git push origin feature/your-feature`
8. **创建 MR**：在 GitLab 上创建 Merge Request

### 代码审查

- **功能完整性**：新功能是否完整实现
- **测试覆盖**：是否有足够的单元测试
- **代码质量**：是否符合开发规范
- **文档完善**：是否有足够的文档（docstring/API 文档/用户手册）

### 发布流程

1. **版本号**：更新 `security-baseline.spec` 中的版本号
2. **更新日志**：更新 `CHANGELOG.md`（如果有）
3. **构建 RPM**：`rpmbuild -ba security-baseline.spec`
4. **测试 RPM**：在测试环境安装验证
5. **发布**：推送到生产仓库

## 性能优化

### 已实现的优化

- **模板热重载节流**：`_templates_changed()` 1 秒节流，减少目录扫描
- **快照读取保护**：`_read_text()` 5 万行上限保护，避免内存爆掉
- **快照差异对比优化**：`diff_snapshots()` 文件大小预判，避免截断误报
- **并行检测**：`_safe_check_batch()` 8 workers 并行检测，103 项 10.5s vs 串行 309s
- **CAS 存储**：快照去重，节省存储空间

### 性能测试

```bash
# 检测性能测试
time security-baseline

# 快照创建性能测试
time security-baseline --mode snapshot-create

# 快照差异对比性能测试
time security-baseline --mode snapshot-diff --snapshot-a <id1> --snapshot-b <id2>
```

## 安全加固

### 已实现的安全加固

- **危险命令黑名单**：`add_cron_job()` 危险命令黑名单（rm/mkfs/dd/shutdown 等）
- **命令注入防护**：`is_safe_command()` 命令注入防护（反引号/$()/管道符）
- **危险操作确认**：Web 面板危险操作二次确认
- **审计日志**：高危操作记录审计日志
- **报告签名**：HMAC-SHA256 报告签名防篡改
- **认证**：Bearer Token / Cookie 认证
- **权限控制**：危险操作需要管理员权限

### 安全测试

```bash
# 命令注入测试
security-baseline --mode terminal --cmd 'ls | rm -rf /'

# 危险命令测试
security-baseline --mode cron-add --schedule '* * * * *' --cmd 'rm -rf /'

# 报告签名验证测试
security-baseline --mode report-verify --report report.html
```

## 测试

### 测试覆盖

- **180 个测试用例**：覆盖 sysadmin 核心功能
- **100% 通过率**：全部测试通过
- **零依赖测试运行器**：无需 pytest 等外部依赖

### 测试运行

```bash
# 运行全部测试
python3 tests/run_tests.py

# 运行指定测试
python3 tests/run_tests.py -k alert

# 详细输出
python3 tests/run_tests.py -v
```

## 版本历史

- **0.1.1-8**：当前版本，包含 192 个加固项（89 个等保 2.0 项）、118 个 API 端点、180 个单元测试。
