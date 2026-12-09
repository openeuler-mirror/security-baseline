# security-baseline

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.6%2B-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-0.1.1--11-green.svg)](CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-294%20passed-brightgreen.svg)](tests/)

#### 介绍
security-baseline是天翼云科技有限公司孵化的自主创新项目，旨在通过修改系统配置文件，优化系统设置，从而提升系统的整体安全性。这些配置修改包括但不限于用户权限管理、网络设置优化、服务配置调整等，确保系统在各个层面都具备更高的安全防护能力。

#### 快速开始

```bash
# 构建 RPM(产出 4 个子包: base/extra/improve/site)
rpmbuild -ba security-baseline.spec

# 按需安装(0.1.1-10 起拆分为 4 个子包, 详见 doc/PACKAGING.md):
#   最小化(只要基础加固):     yum install security-baseline-0*.rpm
#   全功能(含 Web 面板, 推荐): yum install security-baseline-site-0*.rpm
#     (site 依赖 base+extra+improve, 自动带齐)
yum install security-baseline-*.rpm   # 或一次装全部 4 个

# 启动 Web 面板(需已装 security-baseline-site)
security-baseline --mode web

# 访问 Web 面板
# 浏览器打开 http://localhost:8080
# 默认用户名 admin, 首次登录自动生成随机密码(查看控制台输出)
```

#### 文档索引

- **[部署文档](doc/deployment.md)**：系统要求/安装方式/配置说明/运维指南/监控告警/性能优化/安全加固/故障排查
- **[用户手册](doc/user-manual.md)**：快速入门/Web 面板操作/CLI 命令/常见场景/最佳实践/注意事项
- **[API 参考文档](doc/api-reference.md)**：114 个 API 端点完整参考（按分类组织）
- **[开发者文档](doc/developer-guide.md)**：架构设计/代码结构/开发规范/核心模块详解/贡献指南/性能优化/安全加固/测试
- **[FAQ 文档](doc/faq.md)**：55 个常见问题（安装部署/加固还原/快照管理/报告导出/策略配置/系统管理/告警通知/审计日志/性能优化/故障排查/其他问题）
- **[贡献指南](CONTRIBUTING.md)**：开发环境搭建/开发流程/代码审查/提交规范/测试规范/文档规范/发布流程/行为准则/联系方式
- **[变更日志](CHANGELOG.md)**：版本变更历史（0.1.1 ~ 0.1.1-10）

#### 软件架构

![软件架构](doc/images/security-baseline-Structure.png)

```
┌─────────────────────────────────────────────────────────────┐
│                        Web 面板                              │
│  (加固项/快照/报告/策略/系统管理/告警通知/审计日志)              │
├─────────────────────────────────────────────────────────────┤
│                        Web API                               │
│  (114 个端点, RESTful 风格, JSON 响应)                         │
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

**源码分包（0.1.1-10 起）**：代码按功能拆为 4 个子包目录，对应 4 个可独立安装的 RPM 子包：

```
security-baseline/
├── sb_base/     # 基础包: 核心 CLI + 内置 22 加固项(其他包都依赖它)
│   ├── core/       # 基础函数/配置加载/shell 执行/策略/模块映射
│   ├── cli/        # CLI 入口与交互(main.py 在此)
│   ├── items/      # 内置 22 加固项实现
│   ├── framework/  # 声明式模板/扩展项加载/检测评估/执行框架
│   └── extra/      # 报告/预检/并行/风险库/沙箱等辅助能力
├── sb_extra/    # 扩展包: 等保 2.0/ID 200+ 共 170 扩展加固项(依赖 base)
├── sb_improve/  # 增强包: 快照/定时/告警/审计/系统管理(依赖 base)
└── sb_site/     # Web 包: HTTP 服务/114 API/面板/认证/沙箱(依赖 base+extra+improve)
```

> 按需安装，缺包优雅降级；详见 [doc/PACKAGING.md](doc/PACKAGING.md)。
> sb_base 内部按功能再分 5 组，平铺 import 不变——launcher 与测试运行器
> 递归把所有源码目录加入 sys.path。

**仓库根目录结构**：

```
├── security-baseline/     # Python 源码(上述 4 子包 + launcher 入口)
├── tests/                 # 单元测试(294 个, 零依赖运行器: python3 tests/run_tests.py)
├── doc/                   # 文档(部署/手册/API/开发/FAQ + 声明式模板示例)
├── systemd/               # systemd unit(5 个: 守护巡检/定时检测/定时调度)
├── config/                # 配置示例(cfg/alert_config/policy 的 .example 模板)
├── data/  logs/           # 运行时目录占位(.gitkeep, 实际运行用 /var 下路径)
├── grafana/  prometheus/  nginx/  # 监控与反向代理配置
├── security-baseline.spec # RPM 打包定义(4 子包)
├── gen.sh                 # 源码 tarball 生成脚本(供 rpmbuild)
├── setup.py  Makefile     # Python/手动构建入口
├── Dockerfile  docker-compose.yml  # 容器部署
└── requirements*.txt      # 依赖清单(核心零依赖, optional/dev 分离)
```

> 本地运行时配置 `security-baseline.cfg`(含 webhook 等敏感值)不纳入版本控制，
> 请参考 `config/security-baseline.cfg.example` 创建。

#### 功能特性

- **192 个加固项**：22 个内置项 + 170 个扩展项（89 个等保 2.0 项 ID 340~428）
- **114 个 API 端点**：RESTful 风格，JSON 响应，Bearer Token / Cookie 认证
- **294 个单元测试**：覆盖核心功能与安全回归，100% 通过率，零依赖测试运行器
- **Web 面板**：加固项/快照/报告/策略/系统管理/告警通知/审计日志
- **系统管理**：服务/进程/网络/日志/cron/防火墙/SELinux/软件包/更新/证书/完整性/性能/sysctl/终端/磁盘 IO/网络连接
- **告警通知**：3 个渠道（企业微信/webhook/脚本）+ 10 个规则（加固失败/检测失败高危/完整性变更/证书到期/安全更新/磁盘满/inode 满/服务失败/CPU 高/内存高）
- **告警触发**：文件完整性/证书到期/安全更新/关键服务失败自动触发告警，一键巡检
- **快照管理**：CAS 存储去重，快照创建/恢复/删除/对比
- **报告导出**：HTML/JSON/XLSX/CSV，HMAC-SHA256 签名防篡改
- **策略配置**：policy.json 集中管理，即时生效
- **性能优化**：模板热重载节流（1s）/快照读取保护（5 万行）/快照差异对比优化（文件大小预判）/并行检测（8 workers，103 项 10.5s vs 串行 309s）
- **安全加固**：危险命令黑名单/命令注入防护/危险操作确认/审计日志/报告签名/认证/权限控制
- **Docker 支持**：Dockerfile + docker-compose.yml 一键部署
- **监控支持**：Prometheus + Grafana 监控仪表盘

#### 软件功能

- 系统配置加固： Security-Baseline 通过修改系统配置文件，优化系统设置，从而提升系统的整体安全性。这些配置修改包括但不限于用户权限管理、网络设置优化、服务配置调整等，确保系统在各个层面都具备更高的安全防护能力。
- 加固检测： 该工具能够检测系统设置项目是否符合加固相关的要求，并生成详细的加固报告。通过加固检测，用户可以清晰了解系统当前的基线安全状态，并根据报告中的建议进行相应的调整和优化。
- 设置备份： 在进行加固操作之前，Security-Baseline 会自动备份涉及的设置文件。这一功能确保用户在加固过程中可以随时回退到之前的状态，避免因加固操作导致的系统异常或功能失效。
- 加固还原： 当加固操作导致系统出现异常时，Security-Baseline 支持将加固项还原到加固之前的状态。如果没有可还原的备份设置文件，工具还能够将加固项还原到系统的初始状态，确保系统的稳定性和可用性。
- 持续监测：Security-Baseline能够实时检测系统设置项是否符合安全基线规范要求，如不符合，可通过用户设定的渠道（如邮箱、企业微信、钉钉）告知用户，或根据用户设定自动修改。
- 等保2.0 基线：按 GB/T 22239-2019 三级安全计算环境要求内置 89 个等保加固项(ID 340~428)，覆盖身份鉴别/访问控制/安全审计/入侵防范/恶意代码防范/可信验证/数据完整性与保密性/数据备份恢复各控制点，全部支持可回退。
- 精简模式：--lean 只加载最初 22 个内置加固项(原始基线)，跳过扩展项与声明式模板，用于最小化加固(快速达标/低影响场景)，Web 面板显示精简模式徽章。
- 监测细化配置：各加固项监测阈值(短口令长度/登录锁定次数/会话超时等)集中在 policy.json 配置，CLI 与 Web 面板可视化调整，即时生效于 check 判定，无需改代码。
- 登录界面提醒：支持 /etc/issue|motd|issue.net 登录前/后法律警示横幅加固(等保合规要求)。
- 能力清单：Web API /api/capabilities 返回全部 CLI mode(36+)与 Web 端点(48+)，供前端动态生成操作界面；/api/health 轻量探活，/api/version 版本信息。
- 系统管理：Web 面板集成系统管理功能(服务管理/进程管理/网络配置/日志查看/cron 任务/防火墙/SELinux/软件包/系统更新/证书管理/文件完整性/性能监控/sysctl 参数/终端执行/磁盘 IO/网络连接)，支持系统状态一键巡检与可视化展示。
- 告警通知：支持 3 个通知渠道(企业微信机器人/webhook 自定义脚本/自定义脚本)与 10 个告警规则(加固失败/检测失败高危/文件完整性变更/证书到期/安全更新/磁盘满/inode满/服务失败/CPU高/内存高)，支持告警历史记录(500 条轮转)与告警测试发送。
- 告警触发：文件完整性/证书到期/安全更新/关键服务失败时自动触发告警(按规则发送到启用渠道)，支持一键巡检(全部告警检查)与告警历史审计。
- 单元测试：180 个测试用例覆盖 sysadmin 核心功能(系统信息/服务管理/证书管理/系统更新/文件完整性/告警触发/网络配置/终端执行/进程管理/日志查看/cron 任务/防火墙/SELinux/软件包/更新历史/磁盘 IO/性能历史/告警历史)，100% 通过率，零依赖测试运行器。

- 系统配置加固： Security-Baseline 通过修改系统配置文件，优化系统设置，从而提升系统的整体安全性。这些配置修改包括但不限于用户权限管理、网络设置优化、服务配置调整等，确保系统在各个层面都具备更高的安全防护能力。
- 加固检测： 该工具能够检测系统设置项目是否符合加固相关的要求，并生成详细的加固报告。通过加固检测，用户可以清晰了解系统当前的基线安全状态，并根据报告中的建议进行相应的调整和优化。
- 设置备份： 在进行加固操作之前，Security-Baseline 会自动备份涉及的设置文件。这一功能确保用户在加固过程中可以随时回退到之前的状态，避免因加固操作导致的系统异常或功能失效。
- 加固还原： 当加固操作导致系统出现异常时，Security-Baseline 支持将加固项还原到加固之前的状态。如果没有可还原的备份设置文件，工具还能够将加固项还原到系统的初始状态，确保系统的稳定性和可用性。
- 持续监测：Security-Baseline能够实时检测系统设置项是否符合安全基线规范要求，如不符合，可通过用户设定的渠道（如邮箱、企业微信、钉钉）告知用户，或根据用户设定自动修改。
- 等保2.0 基线：按 GB/T 22239-2019 三级安全计算环境要求内置 89 个等保加固项(ID 340~428)，覆盖身份鉴别/访问控制/安全审计/入侵防范/恶意代码防范/可信验证/数据完整性与保密性/数据备份恢复各控制点，全部支持可回退。
- 精简模式：--lean 只加载最初 22 个内置加固项(原始基线)，跳过扩展项与声明式模板，用于最小化加固(快速达标/低影响场景)，Web 面板显示精简模式徽章。
- 监测细化配置：各加固项监测阈值(短口令长度/登录锁定次数/会话超时等)集中在 policy.json 配置，CLI 与 Web 面板可视化调整，即时生效于 check 判定，无需改代码。
- 登录界面提醒：支持 /etc/issue|motd|issue.net 登录前/后法律警示横幅加固(等保合规要求)。
- 能力清单：Web API /api/capabilities 返回全部 CLI mode(36+)与 Web 端点(48+)，供前端动态生成操作界面；/api/health 轻量探活，/api/version 版本信息。
- 系统管理：Web 面板集成系统管理功能(服务管理/进程管理/网络配置/日志查看/cron 任务/防火墙/SELinux/软件包/系统更新/证书管理/文件完整性/性能监控/sysctl 参数/终端执行/磁盘 IO/网络连接)，支持系统状态一键巡检与可视化展示。
- 告警通知：支持 3 个通知渠道(企业微信机器人/webhook 自定义脚本/自定义脚本)与 10 个告警规则(加固失败/检测失败高危/文件完整性变更/证书到期/安全更新/磁盘满/inode满/服务失败/CPU高/内存高)，支持告警历史记录(500 条轮转)与告警测试发送。
- 告警触发：文件完整性/证书到期/安全更新/关键服务失败时自动触发告警(按规则发送到启用渠道)，支持一键巡检(全部告警检查)与告警历史审计。
- 单元测试：180 个测试用例覆盖 sysadmin 核心功能(系统信息/服务管理/证书管理/系统更新/文件完整性/告警触发/网络配置/终端执行/进程管理/日志查看/cron 任务/防火墙/SELinux/软件包/更新历史/磁盘 IO/性能历史/告警历史)，100% 通过率，零依赖测试运行器。


#### 安装教程
##### rpm包安装(拆分为 4 个子包, 按需安装)

1.  rpmbuild -ba *.spec   # 产出 base/extra/improve/site 4 个 RPM
2.  按需安装:

| 需求 | 安装命令 | 包含内容 |
|------|----------|----------|
| 最小化(基础加固) | `yum install security-baseline-0*.rpm` | 核心 CLI + 内置 ~22 项 |
| 等保/扩展项 | `yum install security-baseline-extra-0*.rpm` | +等保 2.0/ID 200+ 共 170 项 |
| 快照/告警/定时 | `yum install security-baseline-improve-0*.rpm` | +快照/告警/定时/审计 |
| Web 面板(全功能) | `yum install security-baseline-site-0*.rpm` | 全部(自动带齐其他三包) |

> 子包依赖: extra/improve 依赖 base; site 依赖 base+extra+improve。
> 缺包优雅降级(如未装 extra 自动只用内置 22 项)。详见 [doc/PACKAGING.md](doc/PACKAGING.md)。

#### 从源码运行(开发/调试)
```bash
cd security-baseline/
python3 security-baseline-launcher --mode list   # launcher 自动回退源码路径
python3 ../tests/run_tests.py                    # 跑测试
```

#### 使用说明

##### 基本操作

1.  加固项检测(不附加任何参数时默认执行加固检测; 有未通过项时退出码为 1)
```
security-baseline
```
2.  加固项加固(fix 前自动创建快照, 可用 restore 还原)
```
security-baseline --mode fix
```
3.  加固项还原(统一入口, 支持快照/滚动备份两种来源)
```
security-baseline --mode restore --snapshot latest
security-baseline --mode restore --source backup
```
4.  加固项备份
```
security-baseline --mode backup
```
5.  加固项修复
```
security-baseline --mode recovery
```
6.  指定加固项目(默认操作全部)
```
security-baseline --mode fix --opt 1 4 7
```

##### 安全护栏

- 高危项(22 禁root SSH / 23 改SSH端口)默认被护栏拦截,
  防止误操作导致管理通道中断; 显式 `--allow-dangerous` 才放行
- **风险确认机制**: 所有有风险加固项(改 SSH/重启服务/SELinux/密码锁定/
  关键内核/挂载/设备禁用/PAM 认证/GRUB 引导等)执行前统一提醒风险原因,
  并要求**确认一次**(而非逐项确认); 非 TTY(脚本/pipe)默认拒绝,
  `--yes` 或 `--allow-dangerous` 显式确认跳过:
  ```bash
  security-baseline --mode fix --opt 348        # 非TTY执行SSH风险项会被拒绝并提示
  security-baseline --mode fix --opt 348 --yes  # --yes 跳过确认
  ```
  风险等级: critical(管理通道级: SSH断开/SELinux失效/锁死会话) /
  high(服务中断级: 重启关键服务/防火墙清空/GRUB) / medium(配置生效级: PAM/内核/挂载/设备)。
  Web 端同样支持(与 CLI 一致): `GET /api/risk-preview` 执行前预检风险项,
  `POST /api/fix` 含风险项且未确认时返回 HTTP 409 + need_confirm + 风险项列表,
  前端展示确认框后带 `confirmed=true` 重新提交执行(确认一次覆盖全部)。
- `--dry-run`: fix/recovery/reset/restore 演练模式, 只打印不执行
- `--atomic`: fix 事务模式, 任一项失败自动用本轮快照回滚
- `--sandbox DIR`: 模拟加固, 改动只发生在副本上, 执行后打印 diff

##### 前置系统检查(preflight)

fix 前自动执行环境检查, 避免因环境问题导致加固失败或系统故障:

- **error 级(拒绝执行)**: root 权限 / 磁盘空间(≥100MB) / /etc 与 /var/log 可写 /
  文件系统非只读 / 备份快照系统可用 / 必需命令存在(systemctl/grep/sed)
- **warning 级(提示不拒绝)**: 可用内存偏低(<128MB, 大批量/并行可能触发 OOM) /
  SELinux enforcing 模式(部分加固项可能被拦截) /
  **当前正通过 SSH 远程操作**(改 SSH 配置/重启 sshd 可能断开当前会话,
  建议准备带外管理 IPMI/控制台备用通道) / 可选命令缺失(semanage/iptables)

##### 快照与备份

```bash
security-baseline --mode snapshot                      # 快照列表
security-baseline --mode snapshot --snapshot <id>      # 快照详情
security-baseline --mode snapshot --delete <id>        # 删除快照
security-baseline --mode snapshot --diff <idA> <idB>   # 两快照对比
security-baseline --mode restore --snapshot <id|latest>  # 还原快照
```
快照采用内容寻址存储(CAS)自动去重, 默认保留最近 10 个自动轮转。

##### 报告导出

```bash
security-baseline --mode check --report html --output report.html
security-baseline --mode check --report xlsx --output report.xlsx
security-baseline --mode check --report json --output report.json
security-baseline --mode check --report csv  --output report.csv
security-baseline --mode diff                # 未通过项差异视图
```
报告含: 是否满足/危害等级/当前配置/加固建议/命令建议。

##### 加固模板

```bash
security-baseline --mode templates                     # 内置模板列表(minimal/standard/strict)
security-baseline --mode fix --template standard       # 按模板加固
security-baseline --mode template-save --save-name my  # 保存当前组合为模板
```
自定义模板: `/etc/security-baseline/templates.json` 或 `~/.security-baseline/templates.json`

##### 声明式加固项(零编码定义新加固项)

在 `/etc/security-baseline/items.d/*.json` 放置模板文件即可定义新加固项,
无需编写 Python 代码。详见 [声明式模板语法参考](doc/declarative-template.md)。

```bash
security-baseline --mode item-templates   # 查看声明式模板状态
security-baseline --mode check --opt 100  # 检测声明式项(id>=100)
security-baseline --mode fix --opt 100    # 加固声明式项
```

##### 扩展加固项(Shell 脚本 / Python 类)

除声明式 JSON 外, 还支持用 Shell 脚本或 Python 类编写加固项,
加载前统一校验语法规范, 不符合一律拒绝。详见 [Shell 脚本加固项语法参考](doc/shell-item.md)。

```bash
security-baseline --mode item-install --file <路径>        # 安装扩展(先校验)
security-baseline --mode item-uninstall --name <名>        # 卸载扩展
security-baseline --mode item-modify --name <名> --file <新文件>  # 修改扩展
security-baseline --mode item-list                         # 列出已安装扩展
security-baseline --mode item-validate --validate <路径>   # 离线校验(CI 集成)
security-baseline --mode item-run --validate <路径>        # 单项试运行
```

##### 加固分组

加固项按用途/场景分组管理, 执行默认指令时只执行默认分组内容。
内置分组: default(全部 103 项)/account/network/service/logging/filesystem/kernel/ssh/sysctl/audit/access,
支持自定义分组(/etc/security-baseline/groups.json)。

```bash
security-baseline --mode groups              # 查看分组列表
security-baseline --mode fix --group ssh     # 按分组执行(只执行 ssh 组项)
security-baseline --mode fix --group account # 按分组执行(只执行 account 组项)
```

##### 按服务加固

针对特定服务的加固项集合, 支持按服务分组执行:
nginx(1 项)/httpd(3 项)/mysql(2 项)/redis(3 项)/postgresql(1 项)/ssh(17 项)。

```bash
security-baseline --mode fix --group mysql      # 按服务加固 MySQL
security-baseline --mode fix --group redis      # 按服务加固 Redis
security-baseline --mode fix --group nginx      # 按服务加固 Nginx
# 网页面板 → 分组管理 → 按服务加固下拉选择
```

##### 网页编辑加固分组

网页面板 → 分组管理: 创建/编辑/删除自定义分组, 勾选调整分组内加固项,
内置分组只读。自定义分组保存到 /etc/security-baseline/groups.json。

##### 扩展加固项(ID 200~339, 81 项)

参考 Linux 安全加固标准(CIS/STIG/等保)新增的 81 个加固项,
全部支持可回退(run/recovery 配对):

- **账户与认证扩展(200~205)**: su 到 root 仅 wheel 组/密码历史(5 次)/
  密码失败延迟(4s)/root 仅安全终端登录/账户锁定(10 分钟)/禁用 guest
- **网络与协议扩展(220~227)**: 禁用 IP 转发/禁用 IPv6 路由通告/SYN Cookies/
  禁用 ICMP 重定向/反向路径过滤/禁用源路由/记录火星包/禁用 BOOTP 中继
- **服务与进程扩展(240~251)**: SSH 协议 v2/最大认证尝试(3)/最大会话数(4)/
  空闲超时(300s)/禁用空密码/禁用用户环境变量/强制加密算法/强制 MAC 算法/
  登录宽限(30s)/禁用 rpcbind/禁用 avahi/禁用 cups
- **文件系统与权限扩展(260~269)**: shadow/gshadow/passwd/group 权限/
  sudoers 权限/sshd_config 权限/禁用 core dump/tmp noexec/禁用 USB 存储/
  GRUB 配置权限
- **内核与系统扩展(280~292)**: 禁用 kexec/SysRq 魔术键/ASLR/Yama ptrace/
  非特权命名空间/perf 事件/内核指针暴露/dmesg 限制/模块加载/
  内存安全/auditd 启用/日志轮转/审计规则不可变
- **访问控制扩展(300~308)**: root 控制台登录限制/sudo 命令范围/sudo 密码验证/
  sudo root shell 禁用/su 仅 wheel 组/禁用访客账户/TTY 审计/匿名 root 禁用/
  系统 umask 027
- **服务安全扩展(320~339)**: SSH X11/Agent/TCP 转发禁用/监听地址/MaxStartups/
  HostbasedAuthentication/Nginx 隐藏版本号/Apache 隐藏版本号/WebDAV 禁用/
  服务信息页面禁用/MySQL 绑定本地/禁用 LOCAL INFILE/Redis 绑定本地/
  Redis 密码认证/Redis 禁用危险命令/PostgreSQL 绑定本地

```bash
security-baseline --mode check --opt 200 220 240   # 检测扩展项
security-baseline --mode fix --opt 200 220 240     # 加固扩展项
security-baseline --mode fix --group ssh           # 按分组执行(含扩展项)
```

##### 双语与交互

```bash
security-baseline --lang en_US        # 切换英文界面(默认中文, 系统不支持中文自动英文)
security-baseline --interactive       # 交互式勾选加固项与模式(TTY 终端)
```

##### Web 监控面板

```bash
security-baseline --mode web                          # 启动 Web 面板(一直开, 默认端口 8080)
security-baseline --mode web --web-duration 30min     # 30 分钟后自动关闭
security-baseline --mode web --web-duration 60min     # 60 分钟后自动关闭
security-baseline --mode web --web-port 8080          # 指定端口
security-baseline --mode web --web-status             # 查看运行状态(跨进程)
security-baseline --mode web --web-stop               # 停止面板(跨进程)
```

Web 面板功能: 状态统计卡片(总数/满足/未通过/高危未过)、加固项表格
(搜索防抖/危害过滤/只看未通过/分页)、检测/加固/恢复操作、快照管理、
定时任务管理、加固日志查询、隔离环境、分组管理、策略配置(阈值可视化编辑,
短口令长度/锁定次数/超时等即时生效)、30 秒自动刷新。
daemon 模式启动时自动开启 Web 面板(一直开, 随 daemon 生命周期)。

**登录认证(必须使用系统管理员账户登录)**: Web 面板默认启用登录认证,
未登录无法访问任何数据 API(401 拦截); 首次启动自动创建默认管理员 admin
(随机密码打印到控制台, 强制首登改密); 登录失败限流(同 IP 连续 5 次失败
锁定 5 分钟防暴力破解); 会话 token 8 小时滑动过期, HttpOnly Cookie 防 XSS,
SameSite=Strict 防 CSRF; `--no-auth` 或 `SECURITY_BASELINE_NO_AUTH=1` 可禁用
(仅测试环境, 生产必须启用)。

**系统管理(tab-sysadmin)**: 系统状态卡片(内存/CPU/负载/磁盘使用率进度条)、
服务健康(systemd 服务列表/状态过滤/搜索/启动重启/详情日志)、网络状况
(接口/IP/路由/DNS/监听端口/活动连接)、软件包(rpm/dpkg 列表/搜索/详情)、
系统日志(journal/file/dmesg 查看/服务过滤)、模拟终端(受限只读命令,
危险命令黑名单)、网络配置(主机名/DNS/hosts 查看与设置)、TOP 进程(CPU/内存
降序/详情/结束进程)、计划任务(crontab 列表/添加/删除/执行时间预览)、
防火墙(firewalld/iptables/nftables 状态与规则摘要)、SELinux(状态/布尔值/
模式切换)、系统更新(可更新包/安全更新标记/更新历史)、证书管理(SSL 证书
列表/到期提醒/详情)、文件完整性(基线建立/变更检测/监控文件管理)、
磁盘 IO(实时速率自动刷新/累计统计)、内核参数(查看/搜索/安全合规检查)、
性能趋势(CPU/内存/负载趋势卡片/SVG 趋势图/采集/清空)。

**报告防篡改下载**: 基线扫描报告下载时自动嵌入 HMAC-SHA256 防篡改签名
(HTML 注释/JSON 字段), 验证签名确保报告未被篡改; Web 面板提供下载按钮
(HTML/JSON)与验证弹窗(粘贴报告内容验证签名完整性); 签名密钥存
`/etc/security-baseline/report_sign_key`(权限 600), 支持轮换与审计。

**用户管理(tab-users)**: 管理员账户列表(用户名/角色/创建时间/状态)、
创建用户(用户名/密码/角色)、删除用户(保护最后一个管理员)、
修改当前用户密码(验证旧密码, 修改后强制重新登录)。

Web API 端点(100+, 与 CLI 对应, `GET /api/capabilities` 查看全部):
- 状态/信息: `/api/status` `/api/health` `/api/version` `/api/capabilities` `/api/env`
- 加固项: `/api/items` `/api/items/{id}` `/api/check` `/api/fix` `/api/dry-run`
  `/api/preview` `/api/verify-rollback` `/api/baseline-report` `/api/deps`
- 风险确认: `/api/risk-preview`(预检风险项) + `/api/fix`(含风险项409需确认)
- 回滚/备份: `/api/recovery`(单项回滚) `/api/backup`(单项备份)
  `/api/restore`(快照还原) `/api/restore-fix`(恢复加固)
- 快照: `/api/snapshots` `/api/snapshots/{id}` `/api/snapshots-diff` `/api/mark-baseline`
- 日志: `/api/logs` `/api/audit` `/api/daemon-log` `/api/fix-history-diff` `/api/fix-state` `/api/check-state`
- 分组/模板: `/api/groups` `/api/templates` `/api/export-items` `/api/import-items`
- 策略/调度: `/api/policy` `/api/schedule` `/api/fix-progress`
- 隔离环境: `/api/sandbox` `/api/sandbox/exec` `/api/sandbox/file`
- 认证/用户: `/api/login` `/api/logout` `/api/current-user` `/api/users`
  `/api/users/change-password` `/api/users/{username}`(DELETE)
- 系统管理: `/api/system/info` `/api/system/services` `/api/system/services/{name}`
  `/api/system/services/action` `/api/system/network` `/api/system/network/connections`
  `/api/system/packages` `/api/system/packages/{name}` `/api/system/logs`
  `/api/system/terminal` `/api/system/network/config` `/api/system/network/hostname`
  `/api/system/status-summary`
- 进程管理: `/api/system/processes` `/api/system/processes/{pid}`
  `/api/system/processes/tree` `/api/system/processes/top` `/api/system/processes/kill`
- 计划任务: `/api/system/cron` `/api/system/cron/delete` `/api/system/cron/next-runs`
- 防火墙/SELinux: `/api/system/firewall` `/api/system/firewall/summary`
  `/api/system/selinux` `/api/system/selinux/mode`
- 系统更新: `/api/system/updates` `/api/system/updates/security` `/api/system/updates/history`
- 证书管理: `/api/system/certificates` `/api/system/certificates/expiry`
  `/api/system/certificates/detail`
- 文件完整性: `/api/system/integrity` `/api/system/integrity/baseline`
  `/api/system/integrity/watch-files`(GET/POST/DELETE)
- 磁盘 IO/内核: `/api/system/disk-io` `/api/system/disk-io/rates`
  `/api/system/sysctl` `/api/system/sysctl/param` `/api/system/sysctl/security`
- 性能监控: `/api/system/perf/history` `/api/system/perf/summary`
  `/api/system/perf/collect` `/api/system/perf/clear`
- 报告下载: `/api/report/download`(带防篡改签名) `/api/report/verify`(验证签名)

##### Web 隔离环境

临时生成隔离环境(默认 30 分钟自动销毁), 在网页中执行命令/读写文件,
不影响真实系统。适用于: 验证加固项效果/测试配置变更/安全演练。

- 创建: Web 面板 → 隔离环境 → 创建(浅层复制 /etc 前两层到临时目录)
- 操作: 执行命令(cwd=隔离根, PATH 限制)/读取文件/写入文件(路径校验防逃逸)
- 销毁: 手动销毁或超时自动销毁

##### 定时任务(定时取消/恢复加固)

```bash
security-baseline --mode schedule                                      # 任务列表
security-baseline --mode schedule --schedule-add cancel --at +1h       # 1小时后取消加固
security-baseline --mode schedule --schedule-add restore --at "2026-12-04 02:00:00"
security-baseline --mode schedule --schedule-cancel --job-id <id>      # 取消任务
security-baseline --mode schedule --schedule-run                       # 立即执行到期任务
```
daemon 守护模式下, 每轮巡检自动执行到期的定时任务。

##### 守护进程

```bash
security-baseline --daemon                     # 守护模式(默认每 3600s 巡检)
security-baseline --daemon --once              # 单轮巡检即退出
security-baseline --daemon --opt 1 4 7         # 只维护指定项
security-baseline --mode daemon-status         # 最近一轮巡检状态
security-baseline --mode daemon-log            # 自动加固日志
security-baseline --mode fix-state             # 加固状态追踪
security-baseline --mode restore-fix           # 恢复被还原的加固项
```

##### 等保2.0 加固项(ID 340~428, 89 项)

按 GB/T 22239-2019(等保2.0)三级安全计算环境要求扩充的 89 个加固项,
全部支持 check/run/recovery 三态可回退:

- **身份鉴别 8.1.4.1(340~359, 420~422)**: 口令策略(长度/复杂度/周期/历史)/
  登录失败锁定(root 不豁免)/SSH 加密(协议v2/强算法/强MAC/禁空口令)/
  会话超时/默认 umask/sudo 审计/系统账户禁登录/su 提权限制/
  登录界面警示横幅(/etc/issue|motd|issue.net)
- **访问控制 8.1.4.2(360/362/363/386/387)**: hosts.deny 默认拒绝/
  cron/at 白名单/敏感文件权限/全局可写目录粘滞位
- **安全审计 8.1.4.3(369~378)**: auditd 启用/日志轮转/时间账户网络登录权限
  审计/未授权访问审计/日志远程转发/日志权限
- **入侵防范 8.1.4.4(361/364~368/379~385/388/389/400~419)**: CtrlAltDel/
  GRUB 口令/单用户认证/禁用文件系统/USB 存储/tmp 安全挂载/coredump/ASLR/
  ptrace/dmesg/kptr/硬软链接/rsh 移除/IPv6 禁用/内核参数加固/外设禁用
- **恶意代码防范 8.1.4.5(390~392)**: 危险命令管控/进程记账/罕见协议禁用
- **可信验证 8.1.4.6(393~397)**: AIDE 部署与基线/关键文件属主/sudoers 权限
- **数据完整性与保密性 8.1.4.7(423~428)**: SSH 密钥交换/主机密钥算法/
  FTP SSL 加密/rsyslog 日志权限/口令哈希 SHA512/明文口令排查
- **数据备份恢复 8.1.4.8(398~399)**: 配置备份脚本/定时任务

```bash
security-baseline --mode check --group dengbao          # 全部等保项体检(89 项)
security-baseline --mode fix --group dengbao-audit      # 按控制点加固(安全审计)
security-baseline --mode fix --group dengbao-data       # 数据完整性与保密性
security-baseline --mode check --group dengbao-identity # 身份鉴别子组
security-baseline --mode fix --group minimal            # 仅高危项快速达标(16 项)
security-baseline --mode fix --group cloud              # 云主机适用(排除物理管控)
```

等保分组体系: `dengbao`(89 项总组) + 8 个控制点子组(identity/audit/access/
hardening/integrity/backup/network/data) + 4 个 identity 细分组(password/lock/
ssh/session) + 场景分组(minimal 高危/server-basic 基础/cloud 云主机/physical 物理机)。

##### 精简模式(--lean, 最初 22 个内置加固项)

精简模式只加载最初的 22 个内置加固项(account_fixed 14 + service_fixed 8,
ID 1~28), 跳过 164 个扩展项与声明式模板, 用于最小化加固(快速达标/
低影响场景/兼容性验证):

```bash
security-baseline --mode check --lean        # 精简模式体检(仅 22 项)
security-baseline --mode fix --lean          # 精简模式加固(仅 22 项)
security-baseline --mode list --lean         # 精简模式列表
security-baseline --mode fix --group lean    # 按 lean 分组批量执行(等效)
SECURITY_BASELINE_LEAN=1 security-baseline --mode check   # 环境变量开启
```

精简模式与场景分组的关系:
- `lean` 分组(22 项): 纯内置原始基线, 与 CLI `--lean` 等效
- `minimal` 分组(16 项): 含等保高危项的快速达标(跨内置+等保)

Web 面板在精简模式下 header 显示紫色"精简模式"徽章
(/api/status 与 /api/capabilities 返回 lean_mode 字段)。
注意: Web 服务的精简状态由**启动时**环境决定, 需以精简模式启动:
`SECURITY_BASELINE_LEAN=1 security-baseline --mode web`(或加 --lean 的 daemon)。

##### 精简模式自定义范围(lean.items)

精简模式默认包含最初 22 个内置加固项, 可通过 policy.json 的 `lean.items`
策略自定义为任意加固项 ID 集合(含扩展项):

```bash
# 自定义精简范围(只留 1/4/340 三项)
security-baseline --mode policy --policy-action set --ext-name lean.items --file '[1,4,340]'
security-baseline --mode list --lean          # 现在只显示这 3 项
# 回退默认(22 内置项)
security-baseline --mode policy --policy-action set --ext-name lean.items --file '[]'
# 或重置全部策略
security-baseline --mode policy --policy-action reset
```

`lean.items` 值用 JSON 数组格式(如 `[1,4,340]`); 含扩展项(ID>=200)时自动
补收集扩展模块再过滤; 空数组 `[]` 或未设置回退默认 22 内置项。

##### 加固中断恢复(Ctrl+C)

加固过程被中断(Ctrl+C/SIGINT)时的处理:

- **中断时**: 记录已完成/未完成项到 state_tracker(interrupted 状态)与
  audit_log; --atomic 模式自动回滚已执行项到加固前状态; 非 atomic 模式
  提示恢复选项(回滚快照/继续剩余加固); 以标准 SIGINT 退出码 130 退出。
- **下次运行时**: fix 启动时自动检测上次中断状态, 提示中断项/快照/时间
  与恢复选项(回滚快照/继续本次覆盖), 确认后标记为已处理(acknowledged)
  避免重复提示。
- **并行模式**: 中断时取消未完成的 future 并立即返回(不卡等正在跑的项),
  已完成项结果已收集。

```bash
security-baseline --mode fix-state            # 查看中断/加固状态详情
security-baseline --mode restore --snapshot <id>  # 回滚到加固前状态
```

##### 错误处理与友好提示

- **全局异常兜底**: 操作失败时给用户友好提示(错误类型 + 简要原因 +
  常见错误建议), 完整堆栈写日志文件(/var/log/security-baseline/),
  不再直接抛裸 traceback; 常见错误(权限不足/文件不存在/JSON 语法错/
  网络失败/超时/磁盘满)给出针对性建议。
- **退出码语义**: 0 成功 / 1 一般错误 / 2 参数或配置错误 / 3 atomic 回滚 /
  130 用户中断(SIGINT) / check 未通过项时 1(--strict-exit on)。
- **单项失败不中断**: 批量加固时单项失败记录到 state_tracker/audit_log
  并继续后续项(非 atomic 模式), 末尾汇总成功/失败数。

##### 监测细化配置(短口令等加固项阈值可调)

各加固项的监测阈值(短口令长度/登录锁定次数/会话超时等)集中在
`/etc/security-baseline/policy.json` 配置, 改 JSON 无需改代码即可调整
监测口径, 即时生效于 check 判定:

```bash
security-baseline --mode policy --policy-action list                          # 查看全部策略(表格+已修改标记)
security-baseline --mode policy --policy-action set --ext-name password.min_length --file 12  # 设置短口令最小长度为 12
security-baseline --mode policy --policy-action set --ext-name login_lock.deny --file 3      # 连续失败 3 次锁定
security-baseline --mode policy --policy-action reset                         # 重置为默认策略
```

可调策略(默认值为等保2.0三级基线口径):
- `password.*`: min_length(8)/max_days(90)/min_days(1)/warn_age(7)/history(5)/min_class(3)
- `login_lock.*`: deny(5)/unlock_time(600)/even_deny_root(true)
- `session.*`: tmout(300)/login_grace_time(60)/max_auth_tries(4)/umask(027)
- `audit.*`: log_keep_months(6)/max_log_file(100)/num_logs(180)
- `backup.*`: keep_days(30)/schedule_hour(2)
- `grub.password`: GRUB 引导口令(缺省 None 时 run 生成随机口令并警告, 生产必须设置)

Web 面板 → 策略配置 tab 可视化编辑(与 CLI 数据同源), 支持内联编辑/
已修改高亮/重置为默认。

##### 报告样式

`--mode baseline-report --report html` 生成基线检查报告:
顶部统计卡片(总数/满足/未通过/高危未过) + 通过率进度条 +
按危害等级分组折叠(组内未通过排前) + 搜索框实时过滤(编号/描述/当前配置) +
只看未通过开关 + 当前配置超长展开 + 表头吸顶 + 返回顶部。

##### 配置文件

`/etc/security-baseline.conf` 与 `~/.security-baseline.conf` 提供默认值,
命令行显式参数始终优先。格式 `key = value`, 支持 mode/interval/
backup_path/snapshot_max/template/severity/report/output/sandbox。

策略阈值配置见上文"监测细化配置"(`/etc/security-baseline/policy.json`)。

#### 参与贡献

1.  Fork 本仓库
2.  新建 Feat_xxx 分支
3.  提交代码
4.  新建 Pull Request


#### 开发计划
项目目前处于集中开发期，先期上线的版本为0.1.1版本，主要实现基础加固相关功能。

加固项守护、多系统版本支持已经完成开发，待内部测试通过后近期会上线。同时优化后的设置项、设置项表示，也会在测试稳定后逐步上线。

在上述基本功能上线稳定后，本项目将继续实现以下研发规划：

1.功能增强：前期主要以安全加固为目标，下一阶段准备往系统优化的方向演进。同时，考虑继续设计更多的安全加固项（如精细化访问控制等），优化加固检测结果展示，以应对更高的系统安全需求。

2.操作简化：虽然目前操作已经足够简化，但设置存在进一步简化的空间（可视化选择框支持），根据国标不同安全要求等级不同要求，设计具体的加固模版来进行加固操作。

3.框架优化：目前加固功能实现以Python为主，后续考虑梳理加固项关系，提升框架灵活性（支持接入其它语言编写的加固项并动态加载），进一步简化加固项表示，降低开发难度。

4.复杂加固需求支持：后续考虑支持复杂的系统加固项，如防火墙策略、SELINUX策略实施。

5.加固快照：支持以快照为单位生成加固项快照，提升加固还原的可行性。


