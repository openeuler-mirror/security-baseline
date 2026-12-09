Summary:        CtyunOS security-baseline (core hardening tools)
Name:           security-baseline
# 发布新版时 Version/Release 必须与两处保持同步:
#   1. security-baseline/sb_base/cli/main.py 的 VERSION 常量("Version-Release" 拼接形式)
#   2. 本文件 %changelog 最新条目的版本号
# 三方一致才能打出语义正确的 RPM 包。
Version:        0.1.1
Release:        11
License:        MulanPSL v2
URL:            https://gitlab.ctyun.cn/org-ctyunos/security-baseline

# 子包结构(0.1.1-10 起, 从 pyinstaller 单文件改为 Python 目录安装):
#   security-baseline         基础功能包(核心 CLI + 内置 ~22 加固项), 其他包都依赖它
#   security-baseline-extra   等保 2.0 与扩展加固项(ID 200+/340+), 依赖 base
#   security-baseline-improve 增强功能(快照/定时/告警/审计/系统管理), 依赖 base
#   security-baseline-site    Web 面板组件(API/UI/认证), 依赖 base+extra+improve
# 按需安装: 仅装 base 即可跑基础加固; 需要扩展项装 extra; 需要快照/告警装
# improve; 需要 Web 面板装 site(自动带上其他三包)。
#
# 零第三方依赖设计: 仅用 Python 标准库, 无需 pip/pyinstaller。
BuildRequires:  python3
# systemd 脚本宏依赖说明(注意: 注释里的宏名用 %% 转义, rpm 在注释行也会展开宏,
# 裸写 %%systemd_post 会被当成宏调用且因无参数报错——本行 0.1.1-11 曾踩此坑):
# openEuler/CTyunOS 上宏文件 /usr/lib/rpm/macros.d/macros.systemd 由 systemd 主包
# 自带(无独立 systemd-rpm-macros 包, BuildRequires 会依赖不满足编包失败);
# Fedora/RHEL 上是独立的 systemd-rpm-macros 包。
# 兼容处理: 仅在 fedora 宏非空时才声明独立宏包, 否则依赖 systemd 主包。
%if 0%{?fedora}
BuildRequires:  systemd-rpm-macros
%else
BuildRequires:  systemd
%endif
BuildArch:      noarch
Source1:        %{name}-%{version}.tar.gz

# ============================================================
# 子包 1: security-baseline (base, 基础功能包)
# ============================================================
%description
security-baseline 基础功能包(CTyunOS 安全基线加固工具核心)。

包含核心 CLI(检测/加固/还原/备份)与内置 ~22 个加固项(account_fixed +
service_fixed), 以及声明式模板/扩展项加载/报告导出等基础框架。
是其他所有子包的依赖; 单独安装即可完成基础安全加固。

# base 基础运行依赖(零第三方 Python 包, 仅标准库 + 系统工具)
Requires:       coreutils util-linux bash python3
# daemon 模式由 systemd 托管, 运行时需要 systemd
Requires:       systemd

%files
# 基础功能包: launcher + sb_base 子包 + 内置示例模板 + 核心 unit
/usr/bin/security-baseline
%dir /usr/share/security-baseline
/usr/share/security-baseline/sb_base/
%dir /etc/security-baseline/items.d
/usr/share/security-baseline/examples/
/usr/share/doc/security-baseline/
%{_unitdir}/security-baseline.service
%{_unitdir}/security-baseline-check.service
%{_unitdir}/security-baseline-check.timer

%post
# 安装/升级后让 systemd 识别 unit 文件
%systemd_post security-baseline.service
%systemd_post security-baseline-check.timer

%preun
# 卸载前停止并禁用服务
%systemd_preun security-baseline.service
%systemd_preun security-baseline-check.timer

%postun
if [ $1 == 0 ]; then
        rm -f /usr/bin/security-baseline
        rm -rf /usr/share/security-baseline/sb_base
fi
%systemd_postun_with_restart security-baseline.service
%systemd_postun security-baseline-check.timer

# ============================================================
# 子包 2: security-baseline-extra (等保 2.0 与扩展加固项)
# ============================================================
%package extra
Summary:        security-baseline extension hardening items (DJB2.0 / ID 200+)
Requires:       %{name} = %{version}-%{release}

%description extra
等保 2.0(GB/T 22239-2019)与扩展加固项包。

包含 8 个 _fixed_ext 扩展模块(ID 200+, 网络/内核/文件系统/审计/访问控制等)
与 4 个 dengbao_*_ext 等保模块(ID 340+, 身份鉴别/安全审计/数据完整性等)。
安装后 catch_items 自动加载全部扩展项; 未安装时 mapping.py 优雅降级为内置项。
依赖 security-baseline 基础包。

%files extra
/usr/share/security-baseline/sb_extra/

# ============================================================
# 子包 3: security-baseline-improve (增强功能)
# ============================================================
%package improve
Summary:        security-baseline enhancements (snapshot/schedule/alert/audit)
Requires:       %{name} = %{version}-%{release}
# 软依赖增强(0.1.1-10 起): 装了提升效果/可用性, 不装降级标准库实现
# (compat_layer.py try-import, 零硬依赖底线不破, 离线最小安装不受影响):
#   psutil   系统信息采集(CPU/内存/磁盘/进程), 替代脆弱的 /proc 手工解析
#   requests 告警 webhook 发送(连接池/超时/SSL 处理更健壮)
#   PyYAML   告警/策略配置支持 YAML(人读友好, 向后兼容 JSON)
#   rich     终端美化(表格/进度/彩色, 预留; 现有 cprint/cli_style 已稳定)
Recommends:     python3-psutil
Recommends:     python3-requests
Recommends:     python3-PyYAML
Recommends:     python3-rich

%description improve
增强功能包(运维强化)。

包含快照(备份/还原/CAS 去重)、定时任务(cancel/restore)、告警通知
(企业微信/Webhook/脚本 + 规则/历史/巡检)、审计日志、系统管理
(服务/进程/网络/sysctl)、分组管理、报告防篡改签名等。
依赖 security-baseline 基础包。

%files improve
/usr/share/security-baseline/sb_improve/
%{_unitdir}/security-baseline-schedule.service
%{_unitdir}/security-baseline-schedule.timer

%post improve
%systemd_post security-baseline-schedule.timer

%preun improve
%systemd_preun security-baseline-schedule.timer

%postun improve
if [ $1 == 0 ]; then
        rm -rf /usr/share/security-baseline/sb_improve
fi
%systemd_postun security-baseline-schedule.timer

# ============================================================
# 子包 4: security-baseline-site (Web 面板组件)
# ============================================================
%package site
Summary:        security-baseline web console (REST API + dashboard)
# site 依赖其他所有包(用户要求: site 依赖其它所有包, 装 site 即得完整功能)
Requires:       %{name} = %{version}-%{release}
Requires:       %{name}-extra = %{version}-%{release}
Requires:       %{name}-improve = %{version}-%{release}

%description site
Web 面板组件包。

包含内嵌 HTTP 服务器(ThreadingHTTPServer)、118 个 REST API 端点、
单页监控面板(加固项/快照/定时/日志/系统管理/用户管理)、登录认证
(token + CSRF 防护)、隔离沙箱等。
依赖 base + extra + improve, 安装本包即得完整功能。

%files site
/usr/share/security-baseline/sb_site/

%postun site
if [ $1 == 0 ]; then
        rm -rf /usr/share/security-baseline/sb_site
fi

# ============================================================
# 构建与安装(Python 目录安装, 不再用 pyinstaller 单文件)
# ============================================================
%prep
tar -xvf %{_sourcedir}/%{name}-%{version}.tar.gz

%build
# 纯 Python 项目零编译: 仅做语法编译校验(提前暴露语法错误, 而非运行时才发现)
cd %{name}
python3 -m compileall -q security-baseline/sb_base \
  security-baseline/sb_extra security-baseline/sb_improve \
  security-baseline/sb_site

%install
cd %{_builddir}/%{name}
install -d -m 755 $RPM_BUILD_ROOT/usr/bin/
install -d -m 755 $RPM_BUILD_ROOT%{_unitdir}
install -d -m 755 $RPM_BUILD_ROOT/usr/share/security-baseline

# launcher 入口脚本(/usr/bin/security-baseline, 设 sys.path 后运行 main.py)
install -m 755 %{_builddir}/%{name}/security-baseline/security-baseline-launcher \
  $RPM_BUILD_ROOT/usr/bin/security-baseline

# 4 个子包目录整体安装(含 __init__.py, 保持平铺 import 可用)
cp -a %{_builddir}/%{name}/security-baseline/sb_base \
  $RPM_BUILD_ROOT/usr/share/security-baseline/
cp -a %{_builddir}/%{name}/security-baseline/sb_extra \
  $RPM_BUILD_ROOT/usr/share/security-baseline/
cp -a %{_builddir}/%{name}/security-baseline/sb_improve \
  $RPM_BUILD_ROOT/usr/share/security-baseline/
cp -a %{_builddir}/%{name}/security-baseline/sb_site \
  $RPM_BUILD_ROOT/usr/share/security-baseline/
# 清理编译缓存(不打进 RPM)
find $RPM_BUILD_ROOT/usr/share/security-baseline -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
find $RPM_BUILD_ROOT/usr/share/security-baseline -name '*.pyc' -delete 2>/dev/null || true

# systemd unit 文件(base 装核心 3 个, improve 装调度 2 个)
install -m 644 %{_builddir}/%{name}/systemd/security-baseline.service \
  $RPM_BUILD_ROOT%{_unitdir}/security-baseline.service
install -m 644 %{_builddir}/%{name}/systemd/security-baseline-check.service \
  $RPM_BUILD_ROOT%{_unitdir}/security-baseline-check.service
install -m 644 %{_builddir}/%{name}/systemd/security-baseline-check.timer \
  $RPM_BUILD_ROOT%{_unitdir}/security-baseline-check.timer
install -m 644 %{_builddir}/%{name}/systemd/security-baseline-schedule.service \
  $RPM_BUILD_ROOT%{_unitdir}/security-baseline-schedule.service
install -m 644 %{_builddir}/%{name}/systemd/security-baseline-schedule.timer \
  $RPM_BUILD_ROOT%{_unitdir}/security-baseline-schedule.timer

# 声明式模板目录(用户放置自定义加固项)与示例模板
install -d -m 755 $RPM_BUILD_ROOT/etc/security-baseline/items.d
install -d -m 755 $RPM_BUILD_ROOT/usr/share/security-baseline/examples
install -m 644 %{_builddir}/%{name}/doc/examples/items.d/*.json \
  $RPM_BUILD_ROOT/usr/share/security-baseline/examples/
# 文档
install -d -m 755 $RPM_BUILD_ROOT/usr/share/doc/security-baseline
install -m 644 %{_builddir}/%{name}/doc/declarative-template.md \
  $RPM_BUILD_ROOT/usr/share/doc/security-baseline/
install -m 644 %{_builddir}/%{name}/README.md \
  $RPM_BUILD_ROOT/usr/share/doc/security-baseline/

%changelog
* Tue Dec 08 2026 wuksh <wuksh@chinatelecom.com> - 0.1.1-11
- alert system overhaul: per-rule silence (snooze with auto-expiry),
  per-channel min_level routing, escalation for persistent alerts
  (medium->high->critical after N consecutive fires), bounded network
  retry for webhook/wecom sends, one-click resend of lost alerts,
  single/batch rule dry-run, stats dashboard with time-range switcher
  and top-source bars, pushable digest report, source filter for history
  and CSV export, field-level config change history with CSV export,
  persisted one-click check results, and high-risk operation alerts
  (snapshot delete/restore, user deletion, terminal dangerous-command
  block, rule toggle)
- security: stop tracking repo-root security-baseline.cfg (contained live
  WeCom webhook tokens) and exclude it from the source tarball
- fixes: panel-wide JS syntax failure from Python-swallowed escapes in
  _HTML (entire <script> block failed to parse; added rendered-JS
  regression tests), wecom send TypeError from masked URL placeholder
  (channel never worked), critical-severity items vanishing from HTML
  reports, web_host setting ignored (now wired with strict IPv4
  validation), dead setup.py/MANIFEST.in references
- structure: docs/ merged into doc/, systemd units moved to systemd/,
  README/README.en.md/CHANGELOG synced to reality
- tests: 290 -> 351 (rendered-JS syntax, alert advanced features, infra
  modules conf_loader/notify/fix_history/report_sign, sysadmin
  collection, report module)

* Sun Dec 06 2026 wuksh <wuksh@chinatelecom.com> - 0.1.1-10
- split monolithic package into 4 sub-packages: base(core CLI + ~22 builtin
  items), extra(DJB2.0/extension items), improve(snapshot/schedule/alert/
  audit), site(web console); base is the common dependency, site requires all
- switch from pyinstaller single-file to Python directory install (noarch);
  drop pyinstaller/pip build-time deps, zero third-party runtime deps
- add security-baseline-launcher entrypoint (sys.path bootstrap for subpackage
  dirs); mapping.py try-import degrades to builtin items when sb_extra absent
- modular install: install only what you need, site pulls in the full stack

* Fri Dec 04 2026 wuksh <wuksh@chinatelecom.com> - 0.1.1-9
- add 80 DJB2.0(GB/T 22239-2019) hardening items (ID 340-422)
- full recovery coverage for all 186 items (backup/restore based rollback)
- policy.json tunable thresholds + policy CLI/Web API
- HTML baseline report overhaul (grouped/searchable/progress bar)
- fix sed_replace/grep_find/append_line/remove_line shell escaping bugs
- fix snapshot rotation baseline tag, list_groups count pollution,
  verify-rollback pass-detection and backup-overwrite bugs

* Mon Mar 20 2023 wuksh <wuksh@chinatelecom.com> - 0.1.1-8
- update 0.1 version
