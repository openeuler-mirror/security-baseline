# security-baseline 变更日志

本文档记录 security-baseline 的版本变更历史。

## [Unreleased] - 2026-12-07

### 修复

- **面板级 JS 语法故障（严重）**：`web_ui.py` 的 `_HTML` 非 raw 三引号导致 Python 吞掉一层 JS 转义（`escJs` 正则 `/\\/g` 渲染为 `/\/g` 未闭合），node 实测整个 `<script>` 块解析失败、面板 JS 全灭。修复：`_HTML` 改 `r"""` raw 前缀（153 处 JS 转义审计后确认安全）+ 8 处 onclick 裸引号拼接规范化 + 多行字符串 `\n` 转义 + 嵌套引号修复。渲染后 4618 行 JS 通过 `node --check`。
- **新增回归测试** `tests/test_web_ui_js_syntax.py`（4 个）：渲染后 JS 语法校验（raw 前缀断言/裸拼接检测/字符串字面换行检测/node --check 软依赖兜底），防止此类 bug 再次逃过测试。

### 安全

- **根 `security-baseline.cfg` 移出版本控制**：该文件含真实企业微信 webhook token 且被 git 追踪并打入源码 tarball。已取消追踪（本地保留）、加入 .gitignore、gen.sh 排除打包。注：token 仍在 git 历史中，建议另行轮换 webhook key。

### 项目结构整理

- **`docs/` 并入 `doc/`**：消除双文档目录（docs/ 仅 2 个文件），更新 4 处引用。
- **systemd unit 文件归入 `systemd/`**：5 个 unit 文件从仓库根移入，同步 spec %install 路径与 gen.sh 校验。
- **修 setup.py/MANIFEST.in 失效引用**：移除不存在的 man page（`doc/security-baseline.8`）安装项；MANIFEST.in 的 examples 路径从不存在的根 `examples/` 更正为 `doc/examples/`。

## [0.1.1-10] - 2026-12-06

### 架构调整

- **单体包拆分为 4 个 RPM 子包**：base（核心 CLI + 内置 22 加固项）、extra（等保 2.0/扩展项）、improve（快照/定时/告警/审计）、site（Web 控制台）；base 为公共依赖，site 依赖全部。
- **pyinstaller 单文件改为 Python 目录安装**（noarch）：去掉 pyinstaller/pip 构建依赖，运行时零第三方依赖。
- **新增 security-baseline-launcher 入口**：sys.path 引导 4 个子包目录；mapping.py try-import 在 sb_extra 缺失时优雅降级为内置项。
- **模块化安装**：按需安装，site 自动带齐全栈。

## [0.1.1-9] - 2026-12-04

### 新增功能

- 新增 80 个等保 2.0（GB/T 22239-2019）加固项（ID 340-422）。
- 全部 186 项支持备份/还原式回退。
- policy.json 可调阈值 + policy CLI/Web API。
- HTML 基线报告改版（分组/可搜索/进度条）。

### 修复

- 修 sed_replace/grep_find/append_line/remove_line shell 转义 bug。
- 修快照轮转基线标签、list_groups 计数污染、verify-rollback 通过判定、备份覆盖 bug。

## [0.1.1-8] - 2026-12-05

### 新增功能

- **等保 2.0 基线扩展**：新增 89 个等保 2.0 加固项（ID 340~428），覆盖身份鉴别/访问控制/安全审计/入侵防范/恶意代码防范/可信验证/数据完整性与保密性/数据备份恢复各控制点，全部支持可回退。
- **精简模式**：`--lean` 只加载最初 22 个内置加固项（原始基线），跳过扩展项与声明式模板，用于最小化加固（快速达标/低影响场景），Web 面板显示精简模式徽章。
- **监测细化配置**：各加固项监测阈值（短口令长度/登录锁定次数/会话超时等）集中在 policy.json 配置，CLI 与 Web 面板可视化调整，即时生效于 check 判定，无需改代码。
- **登录界面提醒**：支持 /etc/issue|motd|issue.net 登录前/后法律警示横幅加固（等保合规要求）。
- **能力清单**：Web API /api/capabilities 返回全部 CLI mode（36+）与 Web 端点（48+），供前端动态生成操作界面；/api/health 轻量探活，/api/version 版本信息。
- **系统管理**：Web 面板集成系统管理功能（服务管理/进程管理/网络配置/日志查看/cron 任务/防火墙/SELinux/软件包/系统更新/证书管理/文件完整性/性能监控/sysctl 参数/终端执行/磁盘 IO/网络连接），支持系统状态一键巡检与可视化展示。
- **告警通知**：支持 3 个通知渠道（企业微信机器人/webhook 自定义脚本/自定义脚本）与 7 个告警规则（加固失败/检测失败高危/文件完整性变更/证书到期/安全更新/磁盘满/服务失败），支持告警历史记录（500 条轮转）与告警测试发送。
- **告警触发**：文件完整性/证书到期/安全更新/关键服务失败时自动触发告警（按规则发送到启用渠道），支持一键巡检（全部告警检查）与告警历史审计。
- **报告签名**：HMAC-SHA256 报告签名防篡改，html/json 自动生成后嵌入签名，签名失败不阻断（向后兼容）。
- **危险命令黑名单**：`add_cron_job()` 危险命令黑名单（rm/mkfs/dd/shutdown/poweroff/halt/reboot/init 0/init 6/> /dev/sda/> /dev/hda/chmod -R 777 //chown -R/passwd/userdel/usermod），防止误操作系统故障。
- **命令注入防护**：`is_safe_command()` 命令注入防护（反引号/$()/管道符等），防止命令注入攻击。
- **危险操作确认**：Web 面板危险操作（删除快照/删除组/移除监控文件/删除 cron 任务/结束进程/删除用户/重置策略/清空性能历史）二次确认。
- **风险确认机制**：risk_registry.py 风险规则库，`collect_risky_items` 识别 SSH/内核/PAM 等风险项（如 348 SSH 协议 critical、4/340 密码 medium、404 SYN cookies medium）；非 TTY 执行风险项默认拒绝并提示加 `--yes`/`--allow-dangerous`；preflight 新增 check_memory/check_selinux_status/check_sshd_running（SSH 远程操作时精准警告建议带外管理通道）。

### 性能优化

- **模板热重载节流**：`_templates_changed()` 1 秒节流，1 秒内重复调用直接复用上次检测结果（缓存命中不扫目录），超 1 秒重新扫；模板变更最多延迟 1 秒生效。
- **快照读取保护**：`_read_text()` 5 万行上限保护，超出截断并标注，避免内存爆掉。
- **快照差异对比优化**：`diff_snapshots()` 文件大小预判，大小不同直接报"有差异"（不用读内容，正确且更快），大小相同才读内容比较。
- **并行检测**：`_safe_check_batch()` 8 workers 并行检测，103 项 10.5s vs 串行 309s，提速 ~30x。

### 测试

- **单元测试**：180 个测试用例覆盖 sysadmin 核心功能（系统信息/服务管理/证书管理/系统更新/文件完整性/告警触发/网络配置/终端执行/进程管理/日志查看/cron 任务/防火墙/SELinux/软件包/更新历史/磁盘 IO/性能历史/告警历史），100% 通过率，零依赖测试运行器。

### 文档

- **API 参考文档**：`doc/api-reference.md` 完整 API 参考（118 个端点，按分类组织）。
- **部署文档**：`doc/deployment.md` 完整部署指南（系统要求/安装方式/配置说明/运维指南/监控告警/性能优化/安全加固/故障排查）。
- **用户手册**：`doc/user-manual.md` 完整用户手册（快速入门/Web 面板操作/CLI 命令/常见场景/最佳实践/注意事项）。
- **开发者文档**：`doc/developer-guide.md` 完整开发者文档（架构设计/代码结构/开发规范/核心模块详解/贡献指南/性能优化/安全加固/测试）。
- **FAQ 文档**：`doc/faq.md` 55 个常见问题（安装部署/加固还原/快照管理/报告导出/策略配置/系统管理/告警通知/审计日志/性能优化/故障排查/其他问题）。

### 修复

- **Fix-1 import-items 参数语义**：`--src-dir` 新参数，兼容 `--file`/`--output`（commit `7aac1aa`）。
- **Fix-2 Web API status/check 并行化**：`_safe_check_batch` 8 workers，每项 3s 超时，103 项 10.5s vs 串行最坏 309s（commit `02ab152`）。
- **export-items 路径问题**：测试脚本笔误非代码 bug。
- **fix-history-diff**：需 2 快照为正常提示。
- **sandbox 问题**：后续排查。
- **回滚（recovery）缺陷**：24 号 DEL_DANGER_FILE 备份/恢复用 safe_name（`/`→`__`）编码还原，并给 service_fixed.py 补 `import shlex`；362 RESTRICT_CRON/363 RESTRICT_AT 修复 recovery 无条件 `rm -f` 的 bug——改为 run 时记录初始状态（是否存在+内容）到 `cron_restrict_state.json`（Initial_dir 下），recovery 精确还原。
- **render_table 边界修复**：row 比 headers 少列时 IndexError，修复为规整 rows（少列补空、多列截断）、空 headers 返回空串；26 项测试全绿。
- **daemon SIGTERM 优雅停止**：守护进程 SIGTERM 与 KeyboardInterrupt 统一处理，当前工作单元完成后退出。

## [0.1.1-7] - 2026-12-04

### 新增功能

- **等保 2.0 基线**：按 GB/T 22239-2019 三级安全计算环境要求内置 89 个等保加固项（ID 340~428）。
- **精简模式**：`--lean` 只加载最初 22 个内置加固项。
- **监测细化配置**：各加固项监测阈值集中在 policy.json 配置。

### 修复

- **RSYSLOG.check 只读检测严重 bug**：修复只读检测逻辑错误。

## [0.1.1-6] - 2026-12-03

### 新增功能

- **声明式模板**：支持声明式模板定义加固项。
- **快照管理**：支持快照创建/恢复/删除/对比。

### 修复

- **check 固定串行执行**：废弃并行方案，改为固定串行执行。

## [0.1.1-5] - 2026-12-02

### 新增功能

- **6 个关键项 current_config()**：落地 current_config() 方法。
- **22 个加固项 suggestion 真实建议填充**：填充真实建议。

### 修复

- **22 个加固项 severity 真实评级填充**：填充真实评级。

## [0.1.1-4] - 2026-12-01

### 新增功能

- **有状态命令幂等执行助手**：支持有状态命令幂等执行。
- **append_line 幂等化**：重复执行不产生重复配置。

### 修复

- **reset/restore 统一还原入口**：统一还原入口。

## [0.1.1-3] - 2026-11-30

### 新增功能

- **老 backup 融合快照 CAS 存储**：老 backup 融合快照 CAS 存储。
- **--mode daemon-status 查看守护状态**：查看守护状态。

### 修复

- **--mode diff 基线差异视图**：基线差异视图。

## [0.1.1-2] - 2026-11-29

### 新增功能

- **两个快照间 diff 对比**：支持两个快照间 diff 对比。
- **配置文件支持 /etc/security-baseline.conf**：支持配置文件。

### 修复

- **cprint 支持 NO_COLOR 环境变量**：支持 NO_COLOR 环境变量。

## [0.1.1-1] - 2026-11-28

### 新增功能

- **daemon 状态文件 last_run.json**：供外部查询。
- **daemon-log 支持 --clear 清空日志**：清空日志。

### 修复

- **daemon 支持 --once 单轮巡检模式**：单轮巡检模式。

## [0.1.1] - 2026-11-27

### 新增功能

- **初始版本**：包含 103 个加固项（22 个内置项 + 81 个扩展项）。
- **Web 面板**：Web 面板管理界面。
- **CLI 命令**：CLI 命令行接口。
- **快照管理**：快照创建/恢复/删除/对比。
- **报告导出**：报告导出（HTML/JSON/XLSX/CSV）。
- **策略配置**：策略配置管理。
- **审计日志**：操作审计日志。
