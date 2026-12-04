Summary:        CtyunOS security-baseline
Name:           security-baseline
# 发布新版时 Version/Release 必须与 security-baseline/main.py 中的
# VERSION 常量保持同步 (main.py 中是 "Version-Release" 拼接形式)。
Version:        0.1.1
Release:        8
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
This package provides ecurity-baseline.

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
pip3 install pyinstaller
# prettytable 已摘除(自实现中文对齐表格), 不再安装
pyinstaller  -F   %{_builddir}/%{name}/main.py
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
* Thu Mar 06 2025 wuksh <wuksh@chinatelecom.com> - 0.1.1-9
- origin the code and add the daemon mode.

* Mon Mar 20 2023 wuksh <wuksh@chinatelecom.com> - 0.1.1-8
- update 0.1 version


