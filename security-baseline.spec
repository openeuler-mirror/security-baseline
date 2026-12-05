Summary:        CtyunOS security-baseline
Name:           security-baseline
# 发布新版时 Version/Release 必须与两处保持同步:
#   1. security-baseline/main.py 的 VERSION 常量("Version-Release" 拼接形式)
#   2. 本文件 %changelog 最新条目的版本号
# 三方一致才能打出语义正确的 RPM 包。
Version:        0.1.1
Release:        9
License:        MulanPSL v2
URL:            https://gitlab.ctyun.cn/org-ctyunos/security-baseline

Provides:       security-baseline
BuildRequires:	 python3
# %systemd_post/%systemd_preun/%systemd_postun_with_restart 宏由该包提供
BuildRequires:  systemd-rpm-macros
Requires:       wget git util-linux bash
Requires:       coreutils python3 python3-pip
# daemon 模式由 systemd 托管, 运行时需要 systemd
Requires:       systemd
Source1:        %{name}-%{version}.tar.gz

%description
This package provides security-baseline (CTyunOS 安全基线加固工具).

Provides:       %{name} = %{version}-%{release}

%prep
tar -xvf %{_sourcedir}/%{name}-%{version}.tar.gz


%build
cd %{name}

%install
cd %{_builddir}/%{name}

#install -d -m 755 $RPM_BUILD_ROOT/usr/share/security-baseline/scripts
install -d -m 755 $RPM_BUILD_ROOT/usr/share/security-baseline/bin
install -d -m 755 $RPM_BUILD_ROOT/usr/bin/
install -d -m 755 $RPM_BUILD_ROOT%{_unitdir}
ls  %{_sourcedir}
# pyinstaller 优先用系统已装的(离线构建环境装不上会中断);
# 仅在未安装时才尝试 pip 安装, 且给出清晰错误指引。
if ! command -v pyinstaller >/dev/null 2>&1; then
    pip3 install pyinstaller || \
    pip3 install --no-index pyinstaller || \
    { echo "ERROR: pyinstaller 不可用且离线环境无法安装, 请预装 python3-pyinstaller 或配置本地源"; exit 1; }
fi
# prettytable 已摘除(自实现中文对齐表格), 不再安装
# --hidden-import: mapping.py 用 try import 动态加载扩展模块,
# pyinstaller 静态分析能捕获 module-level import, 但显式声明双保险,
# 防止打包后 _EXT_MODULES=() 静默丢 80+ 等保/扩展加固项。
pyinstaller  -F \
  --hidden-import=account_fixed_ext \
  --hidden-import=network_fixed_ext \
  --hidden-import=service_fixed_ext \
  --hidden-import=filesystem_fixed_ext \
  --hidden-import=kernel_fixed_ext \
  --hidden-import=audit_fixed_ext \
  --hidden-import=access_fixed_ext \
  --hidden-import=service_security_ext \
  --hidden-import=dengbao_identity_ext \
  --hidden-import=dengbao_audit_ext \
  --hidden-import=dengbao_integrity_ext \
  --hidden-import=policy_config \
  %{_builddir}/%{name}/main.py
mv dist/main security-baseline
rm  -rf dist
rm -rf build
ls
#install -m 755 %{_builddir}/%{name}/* $RPM_BUILD_ROOT/usr/share/security-baseline/scripts/
install -m 755 %{_builddir}/%{name}/security-baseline $RPM_BUILD_ROOT/usr/bin/security-baseline
install -m 644 %{_builddir}/%{name}/security-baseline.service $RPM_BUILD_ROOT%{_unitdir}/security-baseline.service
install -m 644 %{_builddir}/%{name}/security-baseline-check.service $RPM_BUILD_ROOT%{_unitdir}/security-baseline-check.service
install -m 644 %{_builddir}/%{name}/security-baseline-check.timer $RPM_BUILD_ROOT%{_unitdir}/security-baseline-check.timer
install -m 644 %{_builddir}/%{name}/security-baseline-schedule.service $RPM_BUILD_ROOT%{_unitdir}/security-baseline-schedule.service
install -m 644 %{_builddir}/%{name}/security-baseline-schedule.timer $RPM_BUILD_ROOT%{_unitdir}/security-baseline-schedule.timer
# 声明式模板目录(用户放置自定义加固项)与示例模板
install -d -m 755 $RPM_BUILD_ROOT/etc/security-baseline/items.d
install -d -m 755 $RPM_BUILD_ROOT/usr/share/security-baseline/examples
install -m 644 %{_builddir}/%{name}/doc/examples/items.d/*.json $RPM_BUILD_ROOT/usr/share/security-baseline/examples/
# 文档
install -d -m 755 $RPM_BUILD_ROOT/usr/share/doc/security-baseline
install -m 644 %{_builddir}/%{name}/doc/declarative-template.md $RPM_BUILD_ROOT/usr/share/doc/security-baseline/
install -m 644 %{_builddir}/%{name}/README.md $RPM_BUILD_ROOT/usr/share/doc/security-baseline/

%files
#/usr/share/security-baseline/*
/usr/bin/security-baseline
%{_unitdir}/security-baseline.service
%{_unitdir}/security-baseline-check.service
%{_unitdir}/security-baseline-check.timer
%{_unitdir}/security-baseline-schedule.service
%{_unitdir}/security-baseline-schedule.timer
%dir /etc/security-baseline/items.d
/usr/share/security-baseline/examples/
/usr/share/doc/security-baseline/


%post
# 安装/升级后让 systemd 识别 unit 文件
%systemd_post security-baseline.service
%systemd_post security-baseline-check.timer
%systemd_post security-baseline-schedule.timer

%preun
# 卸载前停止并禁用服务
%systemd_preun security-baseline.service
%systemd_preun security-baseline-check.timer
%systemd_preun security-baseline-schedule.timer

%postun
if [ $1 == 0 ]; then             
        rm -f /usr/bin/security-baseline
        rm -rf /usr/share/security-baseline/
fi
%systemd_postun_with_restart security-baseline.service
%systemd_postun security-baseline-check.timer
%systemd_postun security-baseline-schedule.timer

%changelog
* Thu Dec 04 2025 wuksh <wuksh@chinatelecom.com> - 0.1.1-9
- add 80 DJB2.0(GB/T 22239-2019) hardening items (ID 340-422)
- full recovery coverage for all 186 items (backup/restore based rollback)
- policy.json tunable thresholds + policy CLI/Web API
- HTML baseline report overhaul (grouped/searchable/progress bar)
- fix sed_replace/grep_find/append_line/remove_line shell escaping bugs
- fix snapshot rotation baseline tag, list_groups count pollution,
  verify-rollback pass-detection and backup-overwrite bugs

* Mon Mar 20 2023 wuksh <wuksh@chinatelecom.com> - 0.1.1-8
- update 0.1 version


