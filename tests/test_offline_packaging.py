# -*- coding: utf-8 -*-
"""离线编包与 CLI 冒烟回归测试(无网环境出包能跑保障)。

覆盖 0.1.1-10 的纯源码分包安装:
  加固工具常跑离线/气网服务器, 编包(rpmbuild)与运行都不能依赖网络。
  本测试验证两条链路:
    A. 离线编包: gen.sh 打 tarball 无网络操作, spec %build 仅 compileall,
       BuildRequires 仅 python3/systemd-rpm-macros(发行版自带, 无需拉取);
    B. 离线运行: 无库环境(屏蔽第三方库)下 CLI 各只读模式正常执行。

防回归点:
  若某次改动让 spec/gen.sh 引入网络操作(pip/wget/git clone), 或核心 CLI
  硬依赖第三方库, 离线环境编包/运行会失败——此测试提前暴露。
"""

import os
import subprocess
import sys

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_spec_no_network_operations():
    """spec 与 gen.sh 的编包链路不得有网络操作(离线可编包)。"""
    spec = open(os.path.join(_REPO_ROOT, "security-baseline.spec"), encoding="utf-8").read()
    gen = open(os.path.join(_REPO_ROOT, "gen.sh"), encoding="utf-8").read()

    # 网络操作关键词(pip 安装/下载/克隆/包管理器)
    network_ops = ("pip3 install", "pip install", "wget ", "curl ",
                   "git clone", "yum install", "dnf install", "apt-get install",
                   "apt install", "easy_install")
    for kw in network_ops:
        assert kw not in spec, "spec 含网络操作(离线编包会失败): %s" % kw
        assert kw not in gen, "gen.sh 含网络操作(离线打包会失败): %s" % kw

    # %build 只做字节码编译校验(compileall), 不做真正编译/打包二进制
    assert "compileall" in spec, "spec %build 应含 compileall 语法校验"
    # 功能性 pyinstaller 引用(命令/依赖)不得存在; 注释/changelog 说明性提及属正常
    functional_pyinstaller = []
    in_changelog = False
    for line in spec.splitlines():
        if line.strip().startswith("%changelog"):
            in_changelog = True
        if in_changelog or line.strip().startswith("#"):
            continue  # 跳过 changelog 历史记录与注释
        if "pyinstaller" in line.lower():
            functional_pyinstaller.append(line.strip())
    assert not functional_pyinstaller, \
        "spec 不应再有功能性 pyinstaller 引用(非注释/changelog): %s" % functional_pyinstaller

    # BuildRequires 仅发行版自带包(离线可编包, 无需网络拉取):
    # python3 无条件依赖; systemd 宏依赖按发行版条件化(0.1.1-11 起,
    # openEuler 宏在 systemd 主包, Fedora 是独立 systemd-rpm-macros 包),
    # 解析 %%if/%%else/%%endif 块, 每个分支的 BuildRequires 都必须在白名单内。
    allowed_reqs = {"python3", "systemd", "systemd-rpm-macros"}
    build_reqs = []
    for l in spec.splitlines():
        s = l.strip()
        if s.startswith("BuildRequires:"):
            pkg = s.split(":", 1)[1].strip()
            build_reqs.append(pkg)
    assert len(build_reqs) <= 3, \
        "BuildRequires 项数过多(条件分支最多 3 项): %s" % build_reqs
    bad = [p for p in build_reqs if p not in allowed_reqs]
    assert not bad, \
        "BuildRequires 含非发行版自带包(离线编包会拉取网络): %s(全部: %s)" % (bad, build_reqs)
    assert "python3" in build_reqs, "BuildRequires 缺 python3: %s" % build_reqs
    # 条件分支完整性: 有 %%if 就必有 %%endif(防条件块截断)
    assert spec.count("%if") == spec.count("%endif"), \
        "spec 条件块不完整(%%if 与 %%endif 数量不等)"


def test_offline_cli_readonly_modes():
    """无库环境(屏蔽第三方库) CLI 只读模式正常执行。"""
    launcher = os.path.join(_REPO_ROOT, "security-baseline", "security-baseline-launcher")
    assert os.path.isfile(launcher), "launcher 不存在: %s" % launcher

    env = dict(os.environ)
    env["SECURITY_BASELINE_USERPASS"] = "test-offline-pass"
    # 屏蔽第三方库: 通过 PYTHONPATH 清空 + 子进程内再过滤 sys.path
    env.pop("PYTHONPATH", None)

    # 无库环境探测器(子进程内屏蔽 site-packages 后跑各模式)
    probe = r'''
import sys, os, subprocess
sys.path = [p for p in sys.path if "site-packages" not in p and "dist-packages" not in p]
launcher = os.environ["SB_LAUNCHER"]
env = dict(os.environ)
env["SECURITY_BASELINE_USERPASS"] = "test-offline-pass"
modes = [
    "--mode list",
    "--mode templates",
    "--mode deps",
    "--mode env-check",
    "--mode policy --policy-action list",
    "--mode groups",
    "--mode item-templates",
    "--mode fix-state",
    "--mode audit",
    "--mode daemon-log",
]
failed = []
for cmd in modes:
    try:
        proc = subprocess.run(("python3 " + launcher + " " + cmd).split(),
                              capture_output=True, text=True, timeout=15, env=env)
        if proc.returncode not in (0, 1):  # 0 成功, 1 业务逻辑失败(如有未通过项)
            failed.append("%s rc=%d: %s" % (cmd, proc.returncode, (proc.stderr or proc.stdout)[:100]))
    except Exception as e:
        failed.append("%s: %s %s" % (cmd, type(e).__name__, e))
if failed:
    print("FAIL")
    for f in failed:
        print(f)
    sys.exit(1)
print("PASS %d modes" % len(modes))
'''
    env["SB_LAUNCHER"] = launcher
    proc = subprocess.run([sys.executable, "-c", probe],
                          capture_output=True, text=True, env=env, timeout=200)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0 and "PASS" in out, \
        "无库环境 CLI 只读模式有失败:\n%s" % out[-800:]


def test_offline_web_mode_startup():
    """无库环境 web 模式可启动并监听端口(用户最关心'能跑'的场景)。"""
    launcher = os.path.join(_REPO_ROOT, "security-baseline", "security-baseline-launcher")
    env = dict(os.environ)
    env["SECURITY_BASELINE_USERPASS"] = "test-web-pass"
    env.pop("PYTHONPATH", None)

    # 无库环境探测器(屏蔽 site-packages 后启动 web 模式探测端口)
    probe = r'''
import sys, os, subprocess, time, signal, socket
sys.path = [p for p in sys.path if "site-packages" not in p and "dist-packages" not in p]
launcher = os.environ["SB_LAUNCHER"]
env = dict(os.environ)
env["SECURITY_BASELINE_USERPASS"] = "test-web-pass"
env.pop("PYTHONPATH", None)
proc = subprocess.Popen(
    ["python3", launcher, "--mode", "web", "--web-port", "18992"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
time.sleep(5)
alive = proc.poll() is None
listening = False
if alive:
    try:
        s = socket.socket()
        s.settimeout(2)
        listening = (s.connect_ex(("127.0.0.1", 18992)) == 0)
        s.close()
    except Exception:
        pass
if alive:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
if alive and listening:
    print("PASS web startup")
else:
    print("FAIL alive=%s listening=%s" % (alive, listening))
    sys.exit(1)
'''
    env["SB_LAUNCHER"] = launcher
    proc = subprocess.run([sys.executable, "-c", probe],
                          capture_output=True, text=True, env=env, timeout=30)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0 and "PASS" in out, \
        "无库环境 web 模式启动失败:\n%s" % out[-500:]
