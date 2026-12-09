# -*- coding: utf-8 -*-
"""离线无库环境回归测试(软依赖降级路径保障)。

覆盖 0.1.1-10 引入的软依赖模式(psutil/requests/PyYAML/rich):
  加固工具常跑离线/气网服务器, 第三方库是 Recommends 弱依赖(非硬依赖),
  无库环境必须能正常运行(降级到标准库实现, 功能完整但体验略简)。

防回归点:
  若某次改动让核心功能硬依赖第三方库(如忘了 try-import 直接 import psutil),
  离线装 base-only RPM 的用户会 ImportError 崩溃——此测试用子进程屏蔽
  site-packages 模拟无库环境, 验证全部降级路径可用。

注意: 本测试通过 subprocess 启动干净的 Python 解释器并移除 site-packages
路径来模拟无库环境, 与主测试进程隔离(主进程可能已加载这些库)。
"""

import os
import subprocess
import sys

# 仓库根目录(tests/ 的上一级)
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 子进程内运行的探测脚本(屏蔽第三方库后逐项验证降级路径)
_PROBE = r'''
import sys
import os

# 屏蔽第三方库: 移除 site-packages/dist-packages, 只留标准库
sys.path = [p for p in sys.path
            if "site-packages" not in p and "dist-packages" not in p]

# 确认屏蔽生效
for lib in ("psutil", "requests", "yaml", "rich"):
    try:
        __import__(lib)
        print("FAIL: %s still importable" % lib)
        sys.exit(1)
    except ImportError:
        pass

# 插入 security-baseline 全部源码目录(sb_base 已再分组, 递归加入保持平铺 import 可用)
_src = os.environ["SB_SRC"]
for _dirpath, _dirnames, _files in os.walk(_src):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

results = []

# 1. compat_layer 应检测为全部不可用
import compat_layer
libs = compat_layer.available_libs()
ok = libs == {"psutil": False, "requests": False, "yaml": False, "rich": False}
results.append(("compat_layer 检测全不可用", ok))

# 2. catch_items 全量加载(无库)
import mapping
n = len(mapping.catch_items())
results.append(("无库 catch_items 加载 %d 项" % n, n == 192))

# 3. 内存采集降级 /proc(无 psutil)
import sysadmin
mem = sysadmin._get_memory_info()
results.append(("无 psutil 内存采集降级 /proc", mem["total_mb"] > 0))

# 4. _http_post_json 降级容错(无 requests, 空 URL 不崩)
ok4 = False
try:
    ok_, status, text, err = sysadmin._http_post_json("", b"{}")
    ok4 = (ok_ is False)
except Exception:
    ok4 = False
results.append(("无 requests _http_post_json 空 URL 优雅失败", ok4))

# 5. 告警配置降级 JSON(无 yaml)
import tempfile, json as _json
tmp = tempfile.mkdtemp()
cfg_path = os.path.join(tmp, "alert_config.json")
with open(cfg_path, "w") as f:
    _json.dump({"channels": {"wecom": {"enabled": True}}}, f)
orig = sysadmin._ALERT_CONFIG_FILE
sysadmin._ALERT_CONFIG_FILE = cfg_path
cfg = sysadmin._load_alert_config()
sysadmin._ALERT_CONFIG_FILE = orig
results.append(("无 yaml 告警配置降级 JSON", cfg["channels"]["wecom"]["enabled"] is True))

# 6. web_api/web_ui 模块级导入(无库)
ok6 = True
try:
    import web_api, web_ui  # noqa: F401
except Exception:
    ok6 = False
results.append(("无库 web_api/web_ui 模块级导入", ok6))

# 7. improve 全模块导入(无库)
ok7 = True
try:
    import snapshot, audit_log, notify, daemon_log, schedule_store, groups, report_sign  # noqa: F401
except Exception:
    ok7 = False
results.append(("无库 improve 全模块导入", ok7))

# 8. main.py CLI 入口导入(无库)
ok8 = True
try:
    import main  # noqa: F401
except Exception:
    ok8 = False
results.append(("无库 main.py 导入", ok8))

# 汇总(机器可读: 每行 "PASS|FAIL name")
failed = 0
for name, ok in results:
    print("%s %s" % ("PASS" if ok else "FAIL", name))
    if not ok:
        failed += 1
sys.exit(1 if failed else 0)
'''


def test_offline_no_libs_degradation():
    """无库环境(屏蔽第三方库)全部核心功能降级可用。"""
    env = dict(os.environ)
    env["SB_SRC"] = os.path.join(_REPO_ROOT, "security-baseline")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", _PROBE],
        capture_output=True, text=True, env=env, timeout=120,
    )
    out = proc.stdout + proc.stderr
    # 随机密码提示属正常输出, 不影响判定
    lines = [l for l in out.splitlines() if l.startswith(("PASS", "FAIL"))]
    failed = [l for l in lines if l.startswith("FAIL")]
    assert proc.returncode == 0 and not failed, \
        "离线无库降级路径有失败项:\n%s" % "\n".join(failed or [out[-500:]])
    # 至少应覆盖 8 项检查
    assert len(lines) >= 8, "检查项不足(期望>=8, 实际 %d):\n%s" % (len(lines), out)
