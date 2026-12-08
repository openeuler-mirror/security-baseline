"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 系统环境检查: 采集并对比系统环境关键信息,
# 检测加固前后的环境变化(内核/发行版/关键服务/网络配置),
# 避免在环境已变化的情况下盲目套用旧的加固预期。
import os
import platform
import subprocess

# 采集的环境信息项(命令 -> 描述)
_ENV_PROBES = [
    ("uname -r", "内核版本"),
    ("cat /etc/os-release | head -3", "发行版"),
    ("systemctl is-active sshd", "SSH服务状态"),
    ("getenforce", "SELINUX状态"),
    ("cat /proc/sys/net/ipv4/ip_forward", "IP转发"),
    ("df -h / | tail -1", "根分区空间"),
    ("free -m | grep Mem", "内存"),
    ("uptime", "负载"),
]


def _run(cmd):
    """执行命令返回输出(失败返回错误描述)。"""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=5)
        out = result.stdout.strip() or result.stderr.strip()
        return out if out else "(无输出)"
    except (subprocess.TimeoutExpired, OSError) as e:
        return "(执行失败: %s)" % e


def collect_env():
    """采集系统环境信息, 返回 {描述: 值} 字典。"""
    env = {}
    for cmd, desc in _ENV_PROBES:
        env[desc] = _run(cmd)
    # 补充 Python 可获取的信息
    env["主机名"] = platform.node()
    env["Python版本"] = platform.python_version()
    return env


def compare_env(before, after):
    """对比两次环境采集的差异。

    返回 list[tuple(描述, before值, after值)]: 有差异的项。
    """
    diffs = []
    for key in sorted(set(before) | set(after)):
        b = before.get(key, "(缺失)")
        a = after.get(key, "(缺失)")
        if b != a:
            diffs.append((key, b, a))
    return diffs


def env_fingerprint(env):
    """生成环境指纹(关键项的 hash), 用于快速判断环境是否变化。"""
    import hashlib
    import json
    key_items = {k: env.get(k, "") for k in ("内核版本", "发行版", "主机名", "SELINUX状态")}
    content = json.dumps(key_items, sort_keys=True, ensure_ascii=False)
    return hashlib.md5(content.encode()).hexdigest()[:12]
