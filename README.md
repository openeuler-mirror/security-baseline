# security-baseline

#### 介绍
security-baseline是天翼云科技有限公司孵化的自主创新项目，旨在通过修改系统配置文件，优化系统设置，从而提升系统的整体安全性。这些配置修改包括但不限于用户权限管理、网络设置优化、服务配置调整等，确保系统在各个层面都具备更高的安全防护能力。

#### 软件架构

![软件架构](doc/images/security-baseline-Structure.png)

#### 软件功能

- 系统配置加固： Security-Baseline 通过修改系统配置文件，优化系统设置，从而提升系统的整体安全性。这些配置修改包括但不限于用户权限管理、网络设置优化、服务配置调整等，确保系统在各个层面都具备更高的安全防护能力。
- 加固检测： 该工具能够检测系统设置项目是否符合加固相关的要求，并生成详细的加固报告。通过加固检测，用户可以清晰了解系统当前的基线安全状态，并根据报告中的建议进行相应的调整和优化。
- 设置备份： 在进行加固操作之前，Security-Baseline 会自动备份涉及的设置文件。这一功能确保用户在加固过程中可以随时回退到之前的状态，避免因加固操作导致的系统异常或功能失效。
- 加固还原： 当加固操作导致系统出现异常时，Security-Baseline 支持将加固项还原到加固之前的状态。如果没有可还原的备份设置文件，工具还能够将加固项还原到系统的初始状态，确保系统的稳定性和可用性。
- 持续监测：Security-Baseline能够实时检测系统设置项是否符合安全基线规范要求，如不符合，可通过用户设定的渠道（如邮箱、企业微信、钉钉）告知用户，或根据用户设定自动修改。


#### 安装教程
##### rpm包安装
1.  rpmbuild -ba *.spec
2.  yum install security-baseline*.rpm

#### 二进制安装
make install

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
- `--dry-run`: fix/recovery/reset/restore 演练模式, 只打印不执行
- `--atomic`: fix 事务模式, 任一项失败自动用本轮快照回滚
- `--sandbox DIR`: 模拟加固, 改动只发生在副本上, 执行后打印 diff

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

##### 扩展加固项(ID 200~251)

参考 Linux 安全加固标准(CIS/STIG/等保)新增的 26 个加固项,
全部支持可回退(run/recovery 配对):

- **账户与认证扩展(200~205)**: su 到 root 仅 wheel 组/密码历史(5 次)/
  密码失败延迟(4s)/root 仅安全终端登录/账户锁定(10 分钟)/禁用 guest
- **网络与协议扩展(220~227)**: 禁用 IP 转发/禁用 IPv6 路由通告/SYN Cookies/
  禁用 ICMP 重定向/反向路径过滤/禁用源路由/记录火星包/禁用 BOOTP 中继
- **服务与进程扩展(240~251)**: SSH 协议 v2/最大认证尝试(3)/最大会话数(4)/
  空闲超时(300s)/禁用空密码/禁用用户环境变量/强制加密算法/强制 MAC 算法/
  登录宽限(30s)/禁用 rpcbind/禁用 avahi/禁用 cups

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

Web 面板功能: 状态统计卡片(总数/满足/未通过/高危未过)、加固项表格、
检测/加固/恢复操作、快照管理、定时任务管理、加固日志查询、隔离环境、
30 秒自动刷新。
daemon 模式启动时自动开启 Web 面板(一直开, 随 daemon 生命周期)。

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

##### 配置文件

`/etc/security-baseline.conf` 与 `~/.security-baseline.conf` 提供默认值,
命令行显式参数始终优先。格式 `key = value`, 支持 mode/interval/
backup_path/snapshot_max/template/severity/report/output/sandbox。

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


