"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 系统管理核心模块: 系统信息(内存/CPU/负载/磁盘/uptime) + 服务管理
# (list/start/stop/restart/status) + 网络信息(接口/IP/路由/连接) +
# 软件包(list/query) + 日志查看(journalctl/文件) + 网络配置读写 +
# 模拟终端(受限命令执行)。
#
# 设计要点:
#   - 所有系统命令通过 run_shell/subprocess 执行, 输出结构化返回;
#   - 服务操作(start/stop/restart)与网络配置修改是高危操作, 记录审计日志;
#   - 模拟终端限制危险命令(rm -rf / mkfs / dd / shutdown / reboot 等),
#     仅允许只读与受控的系统管理命令, 防误操作系统故障;
#   - 所有函数容错返回(命令失败不抛异常, 返回错误信息字段)。
import json
import os
import re
import shutil
import subprocess
import time

from do_shell import run_shell
from config import CONFIG_DIR, LOG_DIR


def _run(cmd, timeout=15):
    """执行系统命令返回 (returncode, stdout_lines)。

    容错: 命令不存在/超时/执行失败都返回 (-1, [错误信息]), 不抛异常。
    timeout 秒防命令卡死(如 journalctl 大日志)。
    """
    try:
        proc = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        out = proc.stdout.splitlines() if proc.stdout else []
        if proc.returncode != 0 and proc.stderr:
            out.extend(proc.stderr.splitlines())
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        return -1, ["命令执行超时(%ds): %s" % (timeout, cmd)]
    except (OSError, ValueError) as e:
        return -1, ["命令执行失败: %s" % e]


# ---------------- 系统信息 ----------------

def get_system_info():
    """获取系统综合信息(内存/CPU/负载/磁盘/uptime/主机名/内核/发行版)。

    返回 dict: 各字段结构化信息, 便于前端系统状态卡片展示。
    """
    info = {
        "hostname": "",
        "kernel": "",
        "os": "",
        "uptime": "",
        "cpu": {},
        "memory": {},
        "disk": [],
        "load": "",
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    # 主机名
    try:
        import socket
        info["hostname"] = socket.gethostname()
    except Exception:
        pass
    # 内核
    rc, out = _run("uname -r")
    if out:
        info["kernel"] = out[0].strip()
    # 发行版
    rc, out = _run("cat /etc/os-release 2>/dev/null | grep '^PRETTY_NAME=' | cut -d'\"' -f2")
    if out:
        info["os"] = out[0].strip()
    # uptime(运行时长)
    rc, out = _run("uptime -p 2>/dev/null || uptime")
    if out:
        info["uptime"] = out[0].strip()
    # 负载
    rc, out = _run("cat /proc/loadavg 2>/dev/null")
    if out and len(out) > 0:
        # load 格式: '0.00 0.01 0.05 1/123 4567'(1min 5min 15min processes lastpid)
        # 仅取前 3 个负载值(防异常格式导致解析错误)
        load_parts = out[0].strip().split()
        if len(load_parts) >= 3:
            info["load"] = " ".join(load_parts[:3])
        else:
            info["load"] = out[0].strip()
    else:
        info["load"] = ""
    # CPU 信息(型号/核数/使用率)
    info["cpu"] = _get_cpu_info()
    # 内存信息(总/已用/可用/使用率)
    info["memory"] = _get_memory_info()
    # 磁盘信息(挂载点/总/已用/可用/使用率)
    info["disk"] = _get_disk_info()
    return info


def _get_cpu_info():
    """获取 CPU 信息(型号/核数/使用率)。"""
    cpu = {"model": "", "cores": 0, "usage_percent": 0.0}
    # 型号与核数
    rc, out = _run("grep 'model name' /proc/cpuinfo 2>/dev/null | head -1 | cut -d: -f2")
    if out:
        cpu["model"] = out[0].strip()
    rc, out = _run("nproc 2>/dev/null || grep -c processor /proc/cpuinfo")
    if out and out[0].strip().isdigit():
        cpu["cores"] = int(out[0].strip())
    # 使用率(读 /proc/stat 两次采样差值计算, 50ms 间隔, 减少阻塞时间)
    try:
        stat1 = _read_proc_stat()
        time.sleep(0.05)
        stat2 = _read_proc_stat()
        if stat1 and stat2:
            total_delta = sum(stat2) - sum(stat1)
            idle_delta = stat2[3] - stat1[3]  # idle 字段(第4个)
            if total_delta > 0:
                cpu["usage_percent"] = round(100.0 * (1 - idle_delta / total_delta), 1)
    except Exception:
        pass
    return cpu


def _read_proc_stat():
    """读取 /proc/stat 第一行 CPU 各状态时间片(user/nice/system/idle/...)。"""
    try:
        with open("/proc/stat", encoding="utf-8") as f:
            line = f.readline()
        parts = line.split()
        if parts and parts[0] == "cpu":
            return [int(x) for x in parts[1:]]
    except (IOError, OSError, ValueError):
        pass
    return None


def _get_memory_info():
    """获取内存信息(总/已用/可用/使用率, MB)。

    软依赖增强(psutil): 装了 psutil 优先用 virtual_memory() 采集
    (跨发行版口径一致, 不依赖 /proc 文本格式); 未装降级 /proc/meminfo 解析。
    """
    # 优先 psutil(增强路径): 字段口径统一, 异常处理更健壮
    try:
        from compat_layer import get_psutil
        psutil = get_psutil()
        if psutil is not None:
            vm = psutil.virtual_memory()
            return {
                "total_mb": vm.total // (1024 * 1024),
                "used_mb": vm.used // (1024 * 1024),
                "available_mb": vm.available // (1024 * 1024),
                "usage_percent": round(float(vm.percent), 1),
            }
    except Exception:
        pass  # psutil 异常降级到 /proc 解析(不影响采集)
    # 降级路径(stdlib): /proc/meminfo 手工解析
    mem = {"total_mb": 0, "used_mb": 0, "available_mb": 0, "usage_percent": 0.0}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            info = {}
            for line in f:
                if ":" in line:
                    key, val = line.split(":", 1)
                    info[key.strip()] = int(val.strip().split()[0])  # kB
        total = info.get("MemTotal", 0) // 1024
        available = info.get("MemAvailable", info.get("MemFree", 0)) // 1024
        used = total - available
        mem["total_mb"] = total
        mem["available_mb"] = available
        mem["used_mb"] = used
        if total > 0:
            mem["usage_percent"] = round(100.0 * used / total, 1)
    except (IOError, OSError, ValueError):
        pass
    return mem


def _get_disk_info():
    """获取磁盘信息(挂载点/总/已用/可用/使用率)。"""
    disks = []
    try:
        import shutil as _shutil
        # 读 /proc/mounts 取真实挂载点(排除虚拟文件系统)
        skip_fs = ("proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup",
                   "cgroup2", "overlay", "squashfs", "ramfs", "securityfs",
                   "debugfs", "tracefs", "pstore", "bpf", "configfs", "fusectl",
                   "hugetlbfs", "mqueue", "selinuxfs", "autofs", "binfmt_misc")
        seen = set()
        with open("/proc/mounts", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mount_point, fs_type = parts[1], parts[2]
                if fs_type in skip_fs or mount_point in seen:
                    continue
                seen.add(mount_point)
                try:
                    usage = _shutil.disk_usage(mount_point)
                    total_mb = usage.total // (1024 * 1024)
                    used_mb = usage.used // (1024 * 1024)
                    free_mb = usage.free // (1024 * 1024)
                    entry = {
                        "mount": mount_point,
                        "fs_type": fs_type,
                        "total_mb": total_mb,
                        "used_mb": used_mb,
                        "free_mb": free_mb,
                        "usage_percent": round(100.0 * used_mb / total_mb, 1) if total_mb > 0 else 0.0,
                    }
                    # inode 使用率(0.1.1-12 功能拓展): df -i 等价, 海量小文件场景 inode
                    # 先尽而磁盘空间有余, 单独监控。os.statvfs 标准库跨发行版可用, 失败仅缺省。
                    try:
                        st = os.statvfs(mount_point)
                        if st.f_files > 0:
                            inode_used = st.f_files - st.f_ffree
                            entry["inode_total"] = st.f_files
                            entry["inode_used"] = inode_used
                            entry["inode_percent"] = round(100.0 * inode_used / st.f_files, 1)
                    except (OSError, ZeroDivisionError):
                        pass
                    disks.append(entry)
                except (OSError, PermissionError):
                    continue
    except (IOError, OSError):
        pass
    # 根分区排最前
    disks.sort(key=lambda d: (d["mount"] != "/", d["mount"]))
    return disks


# ---------------- 服务管理 ----------------

def list_services(unit_type="service", limit=200):
    """列出系统服务(systemd unit 及状态)。

    返回 [{name, status, enabled, description}], status 为
    active/inactive/failed/activating/deactivating; enabled 为 enabled/disabled/static。
    """
    limit = max(1, min(int(limit or 200), 500))
    services = []
    rc, out = _run(
        "systemctl list-units --type=%s --all --no-pager --no-legend 2>/dev/null | head -%d"
        % (unit_type, limit), timeout=12)
    for line in out:
        parts = line.split(None, 4)
        if len(parts) >= 4:
            name = parts[0]
            if not name.endswith(".service"):
                continue
            services.append({
                "name": name,
                "load": parts[1] if len(parts) > 1 else "",
                "status": parts[2] if len(parts) > 2 else "",
                "sub": parts[3] if len(parts) > 3 else "",
                "description": parts[4] if len(parts) > 4 else "",
            })
    # 补充 enabled 状态(批量查询优化: 单次 systemctl is-enabled 多个服务名,
    # 替代前 50 个服务逐个查询(50 次 systemctl 调用), 性能提升 ~50x)
    if services:
        # 只查前 50 个(防响应过大与超时)
        query_services = services[:50]
        names = [svc["name"] for svc in query_services]
        # 批量查询: systemctl is-enabled svc1 svc2 svc3...(单次调用, 输出逐行对应)
        rc, out = _run("systemctl is-enabled %s 2>/dev/null" % " ".join(names), timeout=12)
        enabled_map = {}
        if rc == 0 and out:
            # 输出逐行对应输入顺序(成功行=enabled/disabled/static, 失败行=错误信息)
            lines = [l.strip() for l in out]
            for i, name in enumerate(names):
                if i < len(lines) and lines[i] in ("enabled", "disabled", "static", "indirect", "generated", "transient"):
                    enabled_map[name] = lines[i]
                else:
                    enabled_map[name] = "unknown"
        # 填充 enabled 状态(未查到默认 unknown)
        for svc in query_services:
            svc["enabled"] = enabled_map.get(svc["name"], "unknown")
    return services


def get_service_status(name):
    """获取单个服务详细状态(systemctl status)。

    返回 {name, status, enabled, pid, memory, uptime, description, logs}。
    """
    if not _valid_service_name(name):
        return {"error": "非法服务名"}
    if not name.endswith(".service"):
        name = name + ".service"
    result = {"name": name}
    # is-active(超时 8s 减少阻塞)
    rc, out = _run("systemctl is-active %s 2>/dev/null" % name, timeout=8)
    result["status"] = out[0].strip() if out else "unknown"
    # is-enabled(超时 8s 减少阻塞)
    rc, out = _run("systemctl is-enabled %s 2>/dev/null" % name, timeout=8)
    result["enabled"] = out[0].strip() if out and rc == 0 else "unknown"
    # 详细信息(PID/内存/启动时间, 超时 8s 减少阻塞)
    rc, out = _run(
        "systemctl show %s --property=MainPID,MemoryCurrent,ActiveEnterTimestamp,Description 2>/dev/null"
        % name, timeout=8)
    for line in out:
        if "=" in line:
            key, val = line.split("=", 1)
            if key == "MainPID":
                result["pid"] = val.strip()
            elif key == "MemoryCurrent":
                try:
                    mem_bytes = int(val.strip())
                    result["memory_mb"] = round(mem_bytes / (1024 * 1024), 1) if mem_bytes > 0 else 0
                except ValueError:
                    result["memory_mb"] = 0
            elif key == "ActiveEnterTimestamp":
                result["started_at"] = val.strip()
            elif key == "Description":
                result["description"] = val.strip()
    # 最近日志(最近 10 行, 超时 8s 减少阻塞)
    rc, out = _run("journalctl -u %s -n 10 --no-pager 2>/dev/null" % name, timeout=8)
    # logs 输出截断(防超大日志撑爆响应, 取前 2000 字符)
    if out:
        log_text = "\n".join(out)
        if len(log_text) > 2000:
            log_text = log_text[:2000] + "\n... (日志超过 2000 字符, 已截断)"
        result["logs"] = log_text.split("\n")
    else:
        result["logs"] = []
    return result


# 服务名严格校验(ASCII 字母数字+._-): isalnum() 允许 Unicode 字母(中文/全角),
# 虽不构成 shell 注入(systemctl 自然拒绝), 但校验语义不严谨; 统一为显式正则。
_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")


def _valid_service_name(name):
    """校验服务名是否合法(纯 ASCII, 字母开头, 可含 . _ -)。

    替代原 isalnum() 链式替换: 语义更明确、拒绝 Unicode 字母、长度有上限。
    """
    return bool(name) and bool(_SERVICE_NAME_RE.match(name))


def service_action(name, action):
    """服务操作(start/stop/restart/reload/enable/disable)。

    高危操作: 记录审计日志(谁/何时/对哪个服务/什么操作/结果)。
    返回 (success, message)。
    """
    valid_actions = ("start", "stop", "restart", "reload", "enable", "disable")
    if action not in valid_actions:
        return False, "非法操作: %s(可选 %s)" % (action, "/".join(valid_actions))
    if not _valid_service_name(name):
        return False, "非法服务名"
    if not name.endswith(".service"):
        name = name + ".service"
    # 危险服务保护: sshd/dbus/systemd-logind 不允许 stop/restart(防锁死管理通道)
    protected = ("sshd.service", "dbus.service", "systemd-logind.service",
                 "systemd-journald.service", "systemd-udevd.service")
    if action in ("stop", "restart") and name in protected:
        return False, "禁止 %s 关键服务 %s(可能导致管理通道断开或系统异常)" % (action, name)
    # 记录审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("service_%s" % action, 0, "pending", detail="服务: %s" % name)
    except Exception:
        pass
    rc, out = _run("systemctl %s %s 2>&1" % (action, name), timeout=25)
    success = rc == 0
    msg = "%s %s: %s" % (action, name, "成功" if success else "失败")
    if out:
        msg += " (%s)" % "; ".join(out[:2])
    # 审计结果
    try:
        import audit_log
        audit_log.record("service_%s" % action, 0,
                         "success" if success else "failed",
                         detail="服务: %s, 结果: %s" % (name, msg))
    except Exception:
        pass
    return success, msg


def batch_service_action(names, action):
    """批量服务操作(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    场景: 变更后需批量重启多服务(如改完 PAM 配置重启 sshd/rsyslog), 逐个
    点太慢; 批量操作一次下发, 逐个返回结果。

    安全约束(批量是高危批量动作, 复用单服务的全部保护):
      - 每个服务名走 _valid_service_name 正则校验(防注入);
      - 批量上限 20 个(防误操作大批量); action 白名单与单服务一致;
      - 危险服务保护由 service_action 继承(sshd/dbus 等停不了);
      - 每个服务独立容错(一个失败不阻断其余, 返回逐个结果);
      - 记录审计日志(批量操作整体留痕)。

    参数 names: 服务名列表(不带 .service 自动补); action: start/stop/restart/reload。
    返回 {success, done, failed, results: [{name, success, message}], message}:
      success=True 表示全部成功; done/failed 为成功/失败计数。
    """
    valid_actions = ("start", "stop", "restart", "reload")
    if action not in valid_actions:
        return {"success": False, "done": 0, "failed": 0, "results": [],
                "error": "非法操作: %s(可选 %s)" % (action, "/".join(valid_actions))}
    if not isinstance(names, list):
        return {"success": False, "done": 0, "failed": 0, "results": [],
                "error": "names 必须是服务名列表"}
    # 批量上限(防误操作大批量; 0 也拒绝)
    if not names or len(names) > 20:
        return {"success": False, "done": 0, "failed": 0, "results": [],
                "error": "批量服务数非法: %d(需 1~20 个)" % len(names)}
    # 服务名预校验(任何一个非法整批拒绝——批量操作要宁缺毋滥, 不部分放行)
    clean_names = []
    for n in names:
        if not isinstance(n, str) or not n.strip():
            return {"success": False, "done": 0, "failed": 0, "results": [],
                    "error": "服务名含空值或非字符串"}
        n = n.strip()
        if not _valid_service_name(n):
            return {"success": False, "done": 0, "failed": 0, "results": [],
                    "error": "非法服务名: %s(整批拒绝, 请修正后重试)" % n}
        if not n.endswith(".service"):
            n = n + ".service"
        clean_names.append(n)
    # 审计日志(批量高危操作整体留痕)
    try:
        import audit_log
        audit_log.record("batch_service_%s" % action, 0, "pending",
                         detail="批量服务操作: %d 个服务 [%s]" % (
                             len(clean_names), ", ".join(clean_names[:10])))
    except Exception:
        pass
    # 逐个执行(独立容错: 一个失败不阻断其余)
    results = []
    done = 0
    failed = 0
    for name in clean_names:
        try:
            ok, msg = service_action(name, action)
        except Exception as e:
            ok, msg = False, "%s %s 异常: %s" % (action, name, e)
        results.append({"name": name, "success": ok, "message": msg})
        if ok:
            done += 1
        else:
            failed += 1
    success = failed == 0
    # 审计结果
    try:
        import audit_log
        audit_log.record("batch_service_%s" % action, 0,
                         "success" if success else "failed",
                         detail="批量服务操作完成: %d 成功 %d 失败" % (done, failed))
    except Exception:
        pass
    return {"success": success, "done": done, "failed": failed,
            "results": results,
            "message": "批量%s完成: %d 成功 %d 失败" % (action, done, failed)}


# ---------------- 网络信息 ----------------

def get_network_info():
    """获取网络信息(接口/IP 地址/路由/统计)。

    返回 {interfaces: [{name, state, mac, ips}], routes: [...], dns: [...]}。
    """
    result = {"interfaces": [], "routes": [], "dns": []}
    # 接口信息(ip -j addr 或 ip addr 解析, 超时 8s 减少阻塞)
    rc, out = _run("ip -o addr show 2>/dev/null", timeout=8)
    ifaces = {}
    for line in out:
        parts = line.split()
        if len(parts) >= 4:
            idx, name = parts[0].rstrip(":"), parts[1]
            if name not in ifaces:
                ifaces[name] = {"name": name, "state": "", "mac": "", "ips": []}
            if parts[2] == "inet" or parts[2] == "inet6":
                ifaces[name]["ips"].append(parts[3])
    # 接口状态与 MAC(ip -o link, 超时 8s 减少阻塞)
    rc, out = _run("ip -o link show 2>/dev/null", timeout=8)
    for line in out:
        parts = line.split()
        if len(parts) >= 2:
            name = parts[1].rstrip(":")
            if name in ifaces:
                ifaces[name]["state"] = "UP" if "UP" in line or "LOWER_UP" in line else "DOWN"
                if "link/ether" in line:
                    try:
                        mac_idx = parts.index("link/ether") + 1
                        ifaces[name]["mac"] = parts[mac_idx]
                    except (ValueError, IndexError):
                        pass
    result["interfaces"] = sorted(ifaces.values(), key=lambda x: x["name"])
    # 路由表(截断前 50 条, 防超长路由表撑爆响应, 超时 8s 减少阻塞)
    rc, out = _run("ip route show 2>/dev/null | head -50", timeout=8)
    result["routes"] = out
    # DNS(截断前 10 个, 防超长 DNS 列表撑爆响应)
    rc, out = _run("cat /etc/resolv.conf 2>/dev/null | grep '^nameserver' | awk '{print $2}' | head -10")
    result["dns"] = [l.strip() for l in out if l.strip()]
    return result


def get_network_connections(limit=100):
    """获取网络连接统计(监听端口/ESTABLISHED 连接)。

    返回 {listening: [{proto, local, state}], established_count, established: [...]}。
    """
    limit = max(1, min(int(limit or 100), 500))
    result = {"listening": [], "established": [], "established_count": 0}
    # 监听端口(ss -tlnp 或 netstat, 超时 12s 减少阻塞)
    rc, out = _run("ss -tlnp 2>/dev/null | head -%d" % limit, timeout=12)
    if not out:
        rc, out = _run("netstat -tlnp 2>/dev/null | head -%d" % limit, timeout=12)
    for line in out:
        if line.startswith(("tcp", "udp", "LISTEN")):
            parts = line.split()
            if len(parts) >= 4:
                result["listening"].append({
                    "proto": parts[0],
                    "local": parts[3] if len(parts) > 3 else parts[1],
                    "state": parts[1] if parts[0] in ("tcp", "udp") else "LISTEN",
                    "process": parts[-1] if "/" in parts[-1] else "",
                })
    # ESTABLISHED 连接数与明细(超时 12s 减少阻塞)
    rc, out = _run("ss -tn state established 2>/dev/null | head -%d" % limit, timeout=12)
    established = [l for l in out if l.strip() and not l.startswith(("State", "Netid"))]
    result["established"] = established[:50]  # 明细限 50 条
    result["established_count"] = len(established)
    return result


# ---------------- 软件包 ----------------

def list_packages(name_filter=None, limit=200):
    """列出已安装软件包(rpm -qa 或 dpkg -l)。

    返回 [{name, version, arch}], name_filter 过滤(子串匹配)。
    """
    packages = []
    # 优先 rpm(CTyunOS/CentOS/RHEL), 其次 dpkg(Debian/Ubuntu)
    if shutil.which("rpm"):
        # 修复字符串格式化缺陷: rpm --queryformat 的 %{NAME} 与 Python % 格式化
        # 冲突(% 后面的 { 被当成 format 占位符报 ValueError),
        # 必须用 %% 转义 rpm 的 % 符号(%%{NAME} 格式化后输出 %{NAME})
        rc, out = _run("rpm -qa --queryformat '%%{NAME}|%%{VERSION}-%%{RELEASE}|%%{ARCH}\n' 2>/dev/null | sort | head -%d" % limit, timeout=15)
        for line in out:
            parts = line.split("|")
            if len(parts) >= 2:
                packages.append({
                    "name": parts[0],
                    "version": parts[1],
                    "arch": parts[2] if len(parts) > 2 else "",
                })
    elif shutil.which("dpkg"):
        rc, out = _run("dpkg -l 2>/dev/null | grep '^ii' | awk '{print $2\"|\"$3\"|\"$4}' | head -%d" % limit, timeout=15)
        for line in out:
            parts = line.split("|")
            if len(parts) >= 2:
                packages.append({
                    "name": parts[0],
                    "version": parts[1],
                    "arch": parts[2] if len(parts) > 2 else "",
                })
    else:
        return [{"error": "不支持的包管理器(仅支持 rpm/dpkg)"}]
    # 名称过滤
    if name_filter:
        nf = name_filter.lower()
        packages = [p for p in packages if nf in p["name"].lower()]
    return packages


def query_package(name):
    """查询软件包详情(rpm -qi 或 dpkg -s)。

    返回 {name, version, description, install_date, size, files_count}。
    """
    # 包名校验: ASCII 字母开头, 可含 . _ - +(如 libstdc++/gcc-c++), 长度上限
    if not name or not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$", name):
        return {"error": "非法包名"}
    result = {"name": name}
    if shutil.which("rpm"):
        rc, out = _run("rpm -qi %s 2>/dev/null" % name, timeout=12)
        for line in out:
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip()
                if key == "Version":
                    result["version"] = val.strip()
                elif key == "Release":
                    result["release"] = val.strip()
                elif key == "Install Date":
                    result["install_date"] = val.strip()
                elif key == "Size":
                    try:
                        result["size_mb"] = round(int(val.strip()) / (1024 * 1024), 1)
                    except ValueError:
                        pass
                elif key == "Summary":
                    result["description"] = val.strip()
        # 文件数
        rc, out = _run("rpm -ql %s 2>/dev/null | wc -l" % name, timeout=12)
        if out and out[0].strip().isdigit():
            result["files_count"] = int(out[0].strip())
    elif shutil.which("dpkg"):
        rc, out = _run("dpkg -s %s 2>/dev/null" % name, timeout=12)
        for line in out:
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip()
                if key == "Version":
                    result["version"] = val.strip()
                elif key == "Installed-Size":
                    try:
                        result["size_mb"] = round(int(val.strip()) / 1024, 1)
                    except ValueError:
                        pass
                elif key == "Description":
                    result["description"] = val.strip()
    else:
        return {"error": "不支持的包管理器"}
    return result


# ---------------- 日志查看 ----------------

def get_system_logs(source="journal", lines=100, unit=None, priority=None):
    """获取系统日志(journalctl 或日志文件)。

    参数:
      source    journal(systemd journal) / file(/var/log/messages) / dmesg
      lines     返回行数(默认 100, 上限 1000 防响应过大)
      unit      按服务过滤(journalctl -u)
      priority  按优先级过滤(err/warning/notice/info/debug, journalctl -p)
    返回 {source, lines, logs: [...]}。
    """
    lines = max(1, min(int(lines or 100), 1000))
    logs = []
    if source == "journal":
        cmd = "journalctl --no-pager -n %d" % lines
        if unit:
            # 服务名白名单校验(防命令注入)
            safe_unit = re.sub(r"[^a-zA-Z0-9_.@-]", "", unit)
            if safe_unit:
                cmd += " -u %s" % safe_unit
        if priority in ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"):
            cmd += " -p %s" % priority
        cmd += " 2>/dev/null"
        rc, logs = _run(cmd, timeout=12)
    elif source == "dmesg":
        rc, logs = _run("dmesg 2>/dev/null | tail -%d" % lines, timeout=12)
    elif source == "file":
        for path in ("/var/log/messages", "/var/log/syslog"):
            if os.path.exists(path):
                rc, logs = _run("tail -%d %s 2>/dev/null" % (lines, path), timeout=12)
                break
        else:
            logs = ["(无 /var/log/messages 或 /var/log/syslog 文件)"]
    else:
        return {"error": "非法日志源: %s(可选 journal/file/dmesg)" % source}
    # 日志输出截断(防超大日志撑爆响应, 取前 5000 字符)
    log_text = "\n".join(logs)
    if len(log_text) > 5000:
        log_text = log_text[:5000] + "\n... (日志超过 5000 字符, 已截断)"
        logs = log_text.split("\n")
    return {"source": source, "lines": len(logs), "logs": logs}


# ---------------- 模拟终端(受限命令执行) ----------------

# 危险命令黑名单(防误操作系统故障/数据丢失)
_DANGEROUS_CMD_PATTERNS = (
    r"\brm\s+-[rf]", r"\bmkfs\b", r"\bdd\s+.*of=/dev/", r"\bshutdown\b",
    r"\breboot\b", r"\bhalt\b", r"\bpoweroff\b", r"\binit\s+[06]\b",
    r"\bkill\s+-9\s+-1\b", r"\bkillall\s+-9\b", r"\bformat\b",
    r">\s*/dev/sd[a-z]", r"\bmount\s+/dev/", r"\bumount\s+/\s*$",
    r"\bchmod\s+-R\s+777\s+/\s*$", r"\bchown\s+-R\s+.*\s+/\s*$",
)

# 只读命令白名单(安全的系统信息查看命令前缀)
# 注意: "w" 必须是 "w "(带空格), 裸 "w" 会误匹配 wget/wall/wipefs;
# "awk"/"find"/"env"/"ip"/"route"/"ifconfig" 不在此前缀列表——它们有
# 执行外部命令或改系统状态的能力(awk system()/find -exec/env bash/
# ip addr add/route add/ifconfig down), 由下方 _is_safe_prefix_command
# 单独严格校验
_SAFE_READONLY_PREFIXES = (
    "cat ", "less ", "more ", "head ", "tail ", "grep ",
    "ls", "ll", "pwd", "cd ", "echo ", "df", "du ", "free", "top -b",
    "ps ", "netstat", "ss ", "ping ",
    "uptime", "uname", "hostname", "date", "whoami", "id", "who",
    "systemctl status", "systemctl list-units", "systemctl is-active",
    "systemctl is-enabled", "journalctl", "dmesg", "rpm -q", "dpkg -l",
    "printenv", "history", "alias", "type ", "which ", "whereis ",
    "stat ", "file ", "wc ", "sort", "uniq", "sed -n", "cut",
    "tr ", "xargs echo", "basename", "dirname", "realpath", "readlink",
    "lsblk", "lscpu", "lsmem", "lspci", "lsusb", "lsmod",
    "fdisk -l", "blkid", "parted -l", "vgdisplay", "lvdisplay", "pvdisplay",
)

# 需要参数级严格校验的前缀(工具本身可读, 但特定参数能执行命令/改状态):
# 命中前缀后, 命令中不得出现危险片段
_STRICT_PREFIX_DENY = (
    ("awk", ("system(", "getline", "|&", "/inet/", "printf >", "print >")),
    ("find", ("-exec", "-delete", "-ok", "-fprint")),
    ("env", (" bash", " sh", " python", " perl", " ruby", " php", " awk", " sed")),
    # 片段带尾随空格防子串误伤: "add" 会误匹配 "addr"(ip addr show 误拒)
    ("ip", (" add ", " del ", " set ", " change ", " replace ", " flush ", " save ", " restore ")),
    ("route", (" add ", " del ", " delete ", " change ")),
    ("ifconfig", (" add ", " del ", " down", " up ", " mtu ", " netmask ", " hw ")),
)


def is_safe_command(cmd):
    """判断命令是否安全(模拟终端白名单/黑名单校验)。

    返回 (safe, reason): safe=True 允许执行, False 拒绝并说明原因。
    规则: 先黑名单(危险命令直接拒绝), 再白名单(只读命令允许), 默认拒绝。
    """
    cmd = cmd.strip()
    if not cmd:
        return False, "空命令"
    # 黑名单: 危险命令直接拒绝(防系统故障/数据丢失)
    for pattern in _DANGEROUS_CMD_PATTERNS:
        if re.search(pattern, cmd):
            return False, "危险命令被禁止(防误操作系统故障): %s" % cmd[:50]
    # 元字符检查(命令拼接防护, 修复前缀匹配绕过漏洞):
    # 管道/分号/重定向/后台符可在前缀合法命令后拼接任意命令
    # (如 'cat /etc/passwd; rm -rf /x' 以 'cat ' 开头命中白名单直接放行,
    # 分号后的命令以 root 权限执行); 命中任何拼接元字符直接拒绝
    if any(c in cmd for c in ("|", ";", ">", "<", "&")):
        return False, "危险命令被禁止(命令拼接管道/分号/重定向): %s" % cmd[:50]
    # 白名单: 只读/受控命令允许
    cmd_lower = cmd.lower()
    for prefix in _SAFE_READONLY_PREFIXES:
        if cmd_lower.startswith(prefix.lower()):
            return True, ""
    # 严格前缀: awk/find/env/ip/route/ifconfig 参数级危险片段检查
    # 前缀匹配按 first_word 精确(防 "env" 误匹配 "environ"), 再查参数片段
    first_word = cmd_lower.split()[0] if cmd_lower.split() else ""
    for prefix, deny_fragments in _STRICT_PREFIX_DENY:
        if first_word == prefix.strip():
            for fragment in deny_fragments:
                if fragment in cmd_lower:
                    return False, "危险命令被禁止(%s 含危险参数 %s): %s" % (
                        prefix.strip(), fragment.strip(), cmd[:50])
            return True, ""
    # 单命令(无管道/重定向/分号)且是安全二进制
    # w/id 也放这里: 裸命令无空格时精确匹配 first_word, 避免 "w " 带空格
    # 前缀匹配不上裸 "w" 的误拒(修复前缀表误伤)
    if not any(c in cmd for c in ("`", "$(")):
        first_word = cmd.split()[0] if cmd.split() else ""
        safe_bins = ("ls", "pwd", "date", "whoami", "hostname", "uptime", "df", "free", "w", "id")
        if first_word in safe_bins:
            return True, ""
    return False, "命令不在白名单(仅允许只读系统管理命令): %s" % cmd[:50]


def exec_terminal(cmd, cwd="/root", timeout=15):
    """模拟终端执行受限命令(安全校验后执行)。

    返回 {cmd, cwd, returncode, output, success, error}:
      危险命令直接拒绝(不执行); 超时/异常容错返回错误信息。
    """
    safe, reason = is_safe_command(cmd)
    if not safe:
        # 危险命令拦截告警(0.1.1-12 功能拓展): 黑名单命中的执行尝试是异常行为
        # (可能误操作或恶意尝试), 立即通知运维; 告警失败不阻断拦截本身;
        # 注意: 只告警"被拦截的危险命令", 正常命令执行不告警(避免刷屏)
        try:
            trigger_alert("terminal_danger",
                          "终端危险命令被拦截",
                          "Web 面板模拟终端有用户尝试执行危险命令, 已被安全策略拦截。\n\n命令: %s\n原因: %s\n\n若非本人操作请立即排查面板访问日志。" % (
                              cmd[:100], reason),
                          source="terminal")
        except Exception:
            pass
        return {
            "cmd": cmd, "cwd": cwd, "returncode": -1,
            "output": reason, "success": False, "error": reason,
        }
    # cwd 白名单校验(防路径逃逸, 仅允许 /root /etc /var/log /tmp /home)
    safe_cwds = ("/root", "/etc", "/var/log", "/tmp", "/home")
    if not any(cwd.startswith(p) for p in safe_cwds):
        cwd = "/root"
    # cwd 可访问性兜底: 非 root 用户无权访问 /root 时回退到 /tmp,
    # 否则 subprocess cwd=/root 直接 Permission denied(测试环境非 root 踩此坑)
    if not os.access(cwd, os.R_OK | os.X_OK):
        cwd = "/tmp"
    # timeout 范围防护(1~300 秒, 防负数抛 ValueError/0 值立即超时/超大值长时间阻塞)
    timeout = max(1, min(int(timeout or 15), 300))
    try:
        proc = subprocess.run(
            cmd, shell=True, cwd=cwd, capture_output=True, text=True,
            timeout=timeout, env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                  "HOME": "/root", "LANG": "en_US.UTF-8"})
        output = proc.stdout
        if proc.stderr:
            output += ("\n" if output else "") + proc.stderr
        # 输出上限保护(防大输出撑爆响应, 取前 5000 字符)
        if len(output) > 5000:
            output = output[:5000] + "\n... (输出超过 5000 字符, 已截断)"
        return {
            "cmd": cmd, "cwd": cwd, "returncode": proc.returncode,
            "output": output, "success": proc.returncode == 0,
            "error": proc.stderr if proc.returncode != 0 else "",
        }
    except subprocess.TimeoutExpired:
        return {
            "cmd": cmd, "cwd": cwd, "returncode": -1,
            "output": "命令执行超时(%ds)" % timeout, "success": False,
            "error": "命令执行超时",
        }
    except (OSError, ValueError) as e:
        return {
            "cmd": cmd, "cwd": cwd, "returncode": -1,
            "output": "命令执行失败: %s" % e, "success": False, "error": str(e),
        }


# ---------------- 网络配置读写 ----------------

def get_network_config():
    """获取当前网络配置(主机名/DNS/hosts 摘要)。

    返回 {hostname, dns: [...], hosts: [...], resolv_conf: [...]}。
    """
    result = {"hostname": "", "dns": [], "hosts": [], "resolv_conf": []}
    try:
        import socket
        result["hostname"] = socket.gethostname()
    except Exception:
        pass
    # resolv.conf 完整内容(只读展示)
    if os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
                result["resolv_conf"] = f.read().splitlines()
            result["dns"] = [l.split()[1] for l in result["resolv_conf"]
                             if l.strip().startswith("nameserver") and len(l.split()) >= 2]
        except (IOError, OSError):
            pass
    # /etc/hosts 摘要(前 50 行)
    if os.path.exists("/etc/hosts"):
        try:
            with open("/etc/hosts", encoding="utf-8", errors="replace") as f:
                result["hosts"] = f.read().splitlines()[:50]
        except (IOError, OSError):
            pass
    return result


def set_hostname(new_hostname):
    """设置主机名(hostnamectl set-hostname, 高危操作记录审计日志)。

    返回 (success, message)。主机名校验(合法主机名字符)。
    """
    if not new_hostname or not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$", new_hostname):
        return False, "非法主机名(仅允许字母数字连字符, 首尾字母数字, ≤63 字符)"
    # 记录审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("set_hostname", 0, "pending", detail="新主机名: %s" % new_hostname)
    except Exception:
        pass
    rc, out = _run("hostnamectl set-hostname %s 2>&1" % new_hostname, timeout=12)
    success = rc == 0
    msg = "主机名已设置为 %s" % new_hostname if success else "设置失败: %s" % "; ".join(out[:2])
    try:
        import audit_log
        audit_log.record("set_hostname", 0, "success" if success else "failed",
                         detail="新主机名: %s, 结果: %s" % (new_hostname, msg))
    except Exception:
        pass
    return success, msg


# ---------------- 进程管理 ----------------

def list_processes(sort_by="cpu", limit=100):
    """列出系统进程(ps aux 解析, 按 CPU/内存排序)。

    参数:
      sort_by  排序字段: cpu(CPU 使用率降序) / mem(内存使用率降序) / pid(PID 升序)
      limit    返回条数(默认 100, 上限 500 防响应过大)
    返回 [{pid, user, cpu_percent, mem_percent, vsz_mb, rss_mb, tty, stat, start, command}]。
    """
    limit = max(1, min(int(limit or 100), 500))
    processes = []
    # ps aux 输出: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND(超时 12s 减少阻塞)
    rc, out = _run("ps aux --no-headers 2>/dev/null | head -%d" % (limit * 2), timeout=12)
    for line in out:
        parts = line.split(None, 10)
        if len(parts) >= 11:
            try:
                vsz_mb = round(int(parts[4]) / 1024, 1)
                rss_mb = round(int(parts[5]) / 1024, 1)
            except (ValueError, IndexError):
                vsz_mb = rss_mb = 0
            processes.append({
                "pid": int(parts[1]) if parts[1].isdigit() else 0,
                "user": parts[0],
                "cpu_percent": float(parts[2]) if parts[2].replace(".", "").isdigit() else 0.0,
                "mem_percent": float(parts[3]) if parts[3].replace(".", "").isdigit() else 0.0,
                "vsz_mb": vsz_mb,
                "rss_mb": rss_mb,
                "tty": parts[6],
                "stat": parts[7],
                "start": parts[8],
                # command 长度截断(防超长命令撑爆响应, 取前 200 字符)
                "command": parts[10][:200] + "... (命令超过 200 字符, 已截断)" if len(parts[10]) > 200 else parts[10],
            })
    # 排序
    if sort_by == "mem":
        processes.sort(key=lambda p: p["mem_percent"], reverse=True)
    elif sort_by == "pid":
        processes.sort(key=lambda p: p["pid"])
    else:  # 默认按 CPU 降序
        processes.sort(key=lambda p: p["cpu_percent"], reverse=True)
    return processes[:limit]


def get_process_detail(pid):
    """获取单个进程详情(/proc/<pid>/status + ps)。

    返回 {pid, name, state, ppid, user, cpu_percent, mem_percent, rss_mb,
    threads, started_at, cmdline, cwd, exe}。
    """
    if not pid or not str(pid).isdigit() or int(pid) <= 0:
        return {"error": "非法 PID"}
    pid = int(pid)
    result = {"pid": pid}
    # /proc/<pid>/status 基本信息
    status_file = "/proc/%d/status" % pid
    if not os.path.exists(status_file):
        return {"error": "进程 %d 不存在或已退出" % pid}
    try:
        with open(status_file, encoding="utf-8", errors="replace") as f:
            for line in f:
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip()
                    val = val.strip()
                    if key == "Name":
                        result["name"] = val
                    elif key == "State":
                        result["state"] = val
                    elif key == "PPid":
                        result["ppid"] = int(val) if val.isdigit() else 0
                    elif key == "Threads":
                        result["threads"] = int(val) if val.isdigit() else 0
                    elif key == "VmRSS":
                        try:
                            result["rss_mb"] = round(int(val.split()[0]) / 1024, 1)
                        except (ValueError, IndexError):
                            pass
    except (IOError, OSError):
        pass
    # ps 补充 user/cpu/mem/start
    rc, out = _run("ps -p %d -o user=,pcpu=,pmem=,lstart= 2>/dev/null" % pid, timeout=8)
    if out:
        parts = out[0].split(None, 3)
        if len(parts) >= 4:
            result["user"] = parts[0]
            try:
                result["cpu_percent"] = float(parts[1])
                result["mem_percent"] = float(parts[2])
            except ValueError:
                pass
            result["started_at"] = parts[3]
    # cmdline(/proc/<pid>/cmdline, 空字符分隔)
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            cmdline = f.read().decode("utf-8", errors="replace").replace("\x00", " ").strip()
        # cmdline 长度截断(防超长命令行撑爆响应, 取前 500 字符)
        if len(cmdline) > 500:
            cmdline = cmdline[:500] + "... (命令行超过 500 字符, 已截断)"
        result["cmdline"] = cmdline
    except (IOError, OSError):
        pass
    # cwd/exe 链接(需权限, 失败容错)
    for link_name, key in (("cwd", "cwd"), ("exe", "exe")):
        try:
            target = os.readlink("/proc/%d/%s" % (pid, link_name))
            result[key] = target
        except (IOError, OSError):
            result[key] = ""
    return result


def kill_process(pid, signal_num=15, force=False):
    """结束进程(kill, 高危操作记录审计日志)。

    参数:
      pid        进程 PID
      signal_num 信号: 15(SIGTERM 优雅停止, 默认) / 9(SIGKILL 强制杀死)
      force      True 时强制 SIGKILL(9), 覆盖 signal_num
    返回 (success, message)。
    安全保护: PID 1(init/systemd)与自身进程不允许杀死(防系统故障)。
    """
    if not pid or not str(pid).isdigit() or int(pid) <= 0:
        return False, "非法 PID"
    pid = int(pid)
    # 安全保护: PID 1(init/systemd)不允许杀死(杀 init 直接系统崩溃)
    if pid == 1:
        return False, "禁止杀死 PID 1(init/systemd), 会导致系统崩溃"
    # 安全保护: 自身进程不允许杀死(防误杀自己导致面板中断)
    if pid == os.getpid():
        return False, "禁止杀死自身进程(会导致面板中断)"
    # 信号校验
    if force:
        signal_num = 9
    if signal_num not in (9, 15):
        return False, "非法信号: %d(仅支持 15 SIGTERM 优雅停止 / 9 SIGKILL 强制)" % signal_num
    # 进程存在性检查
    if not os.path.exists("/proc/%d" % pid):
        return False, "进程 %d 不存在或已退出" % pid
    # 记录审计日志(高危操作)
    sig_name = "SIGKILL(强制)" if signal_num == 9 else "SIGTERM(优雅)"
    try:
        import audit_log
        audit_log.record("kill_process", 0, "pending",
                         detail="PID: %d, 信号: %s" % (pid, sig_name))
    except Exception:
        pass
    rc, out = _run("kill -%d %d 2>&1" % (signal_num, pid), timeout=10)
    success = rc == 0
    msg = "进程 %d 已%s" % (pid, "强制杀死(SIGKILL)" if signal_num == 9 else "发送 SIGTERM 优雅停止") \
        if success else "结束进程失败: %s" % "; ".join(out[:2])
    # 审计结果
    try:
        import audit_log
        audit_log.record("kill_process", 0, "success" if success else "failed",
                         detail="PID: %d, 信号: %s, 结果: %s" % (pid, sig_name, msg))
    except Exception:
        pass
    return success, msg


def get_process_tree(pid):
    """获取进程树(pstree 或 /proc 递归查父进程)。

    返回 {pid, tree: [从根到当前进程的祖先链], children: [子进程 PID 列表]}。
    """
    if not pid or not str(pid).isdigit() or int(pid) <= 0:
        return {"error": "非法 PID"}
    pid = int(pid)
    if not os.path.exists("/proc/%d" % pid):
        return {"error": "进程 %d 不存在或已退出" % pid}
    result = {"pid": pid, "tree": [], "children": []}
    # 祖先链(/proc/<pid>/status PPid 递归向上)
    current = pid
    visited = {pid}
    for _ in range(20):  # 防循环(最多 20 层)
        try:
            with open("/proc/%d/status" % current, encoding="utf-8") as f:
                name, ppid = "", 0
                for line in f:
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("PPid:"):
                        ppid = int(line.split(":", 1)[1].strip())
                result["tree"].insert(0, {"pid": current, "name": name})
                if ppid <= 0 or ppid in visited:
                    break
                visited.add(ppid)
                current = ppid
        except (IOError, OSError):
            break
    # 子进程(/proc 扫描 PPid == pid 的进程)
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open("/proc/%s/status" % entry, encoding="utf-8") as f:
                    child_ppid, child_name = 0, ""
                    for line in f:
                        if line.startswith("PPid:"):
                            child_ppid = int(line.split(":", 1)[1].strip())
                        elif line.startswith("Name:"):
                            child_name = line.split(":", 1)[1].strip()
                    if child_ppid == pid:
                        result["children"].append({"pid": int(entry), "name": child_name})
            except (IOError, OSError, ValueError):
                continue
    except (IOError, OSError):
        pass
    # 子进程数量截断(防超多子进程撑爆响应, 取前 100 个)
    if len(result["children"]) > 100:
        result["children"] = result["children"][:100]
    return result


def get_top_processes(n=10, sort_by="cpu"):
    """获取资源占用最高的 N 个进程(运维快速定位高负载)。

    返回 [{pid, user, cpu_percent, mem_percent, rss_mb, command(截断)}]:
    sort_by=cpu(CPU 降序) / mem(内存降序)。
    """
    # n 范围防护(1~100, 0 或负数回退默认 10, 超 100 截断防响应过大)
    n = max(1, min(int(n or 10), 100))
    processes = list_processes(sort_by=sort_by, limit=n * 2)
    top = processes[:n]
    for p in top:
        if len(p["command"]) > 60:
            p["command"] = p["command"][:60] + "..."
    return top


# ---------------- 计划任务管理(crontab) ----------------

def list_cron_jobs(user=None):
    """列出计划任务(crontab -l 解析 + /etc/cron.d 扫描)。

    参数 user: 指定用户(缺省当前用户)。
    返回 {user_crontab: [{schedule, command, comment, enabled, source}],
          system_cron_d: [{file, schedule, user, command}],
          special: {daily, weekly, monthly, hourly} 特殊目录任务数}。
    """
    result = {"user_crontab": [], "system_cron_d": [], "special": {}}
    # 当前用户 crontab(crontab -l, 超时 8s 减少阻塞)
    cmd = "crontab -l 2>/dev/null"
    if user:
        safe_user = re.sub(r"[^a-zA-Z0-9_-]", "", user)
        if safe_user:
            cmd = "crontab -l -u %s 2>/dev/null" % safe_user
    rc, out = _run(cmd, timeout=8)
    for line in out:
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            # 注释行(可能是禁用任务或说明)
            if len(line) > 2 and not line.startswith("# "):
                # 被注释禁用的任务(# 开头但内容像 cron 行)
                cron_part = line.lstrip("#").strip()
                parts = cron_part.split(None, 5)
                if len(parts) >= 6 and _is_cron_schedule(parts[:5]):
                    result["user_crontab"].append({
                        "schedule": " ".join(parts[:5]),
                        "command": parts[5],
                        "comment": "",
                        "enabled": False,
                        "source": "crontab",
                    })
            else:
                # 纯注释(说明文字)
                continue
        else:
            # 启用的任务行
            parts = line.split(None, 5)
            if len(parts) >= 6 and _is_cron_schedule(parts[:5]):
                result["user_crontab"].append({
                    "schedule": " ".join(parts[:5]),
                    "command": parts[5],
                    "comment": "",
                    "enabled": True,
                    "source": "crontab",
                })
            elif line.startswith("@"):
                # 特殊时间宏(@daily @weekly @reboot 等)
                parts = line.split(None, 1)
                if len(parts) == 2:
                    result["user_crontab"].append({
                        "schedule": parts[0],
                        "command": parts[1],
                        "comment": "",
                        "enabled": True,
                        "source": "crontab",
                    })
    # /etc/cron.d 系统级任务
    cron_d = "/etc/cron.d"
    if os.path.isdir(cron_d):
        try:
            for fname in sorted(os.listdir(cron_d)):
                fpath = os.path.join(cron_d, fname)
                if not os.path.isfile(fpath) or fname.startswith("."):
                    continue
                try:
                    with open(fpath, encoding="utf-8", errors="replace") as f:
                        for line in f:
                            line = line.strip()
                            if not line or line.startswith("#"):
                                continue
                            parts = line.split(None, 6)
                            # cron.d 格式: schedule user command(比 crontab 多 user 字段)
                            if len(parts) >= 7 and _is_cron_schedule(parts[:5]):
                                result["system_cron_d"].append({
                                    "file": fname,
                                    "schedule": " ".join(parts[:5]),
                                    "user": parts[5],
                                    "command": parts[6],
                                })
                            elif line.startswith("@"):
                                parts = line.split(None, 2)
                                if len(parts) == 3:
                                    result["system_cron_d"].append({
                                        "file": fname,
                                        "schedule": parts[0],
                                        "user": parts[1],
                                        "command": parts[2],
                                    })
                except (IOError, OSError):
                    continue
        except (IOError, OSError):
            pass
    # 特殊目录任务数统计(cron.daily/weekly/monthly/hourly)
    for special_name, special_dir in (("daily", "/etc/cron.daily"),
                                      ("weekly", "/etc/cron.weekly"),
                                      ("monthly", "/etc/cron.monthly"),
                                      ("hourly", "/etc/cron.hourly")):
        if os.path.isdir(special_dir):
            try:
                count = len([f for f in os.listdir(special_dir)
                             if os.path.isfile(os.path.join(special_dir, f)) and not f.startswith(".")])
                result["special"][special_name] = count
            except (IOError, OSError):
                result["special"][special_name] = 0
        else:
            result["special"][special_name] = 0
    return result


def _is_cron_schedule(parts):
    """判断前 5 个字段是否是合法的 cron 时间表达式(分 时 日 月 周)。

    宽松校验: 每字段是数字/*/,-/混合/步长(*/n)/范围(n-m)/列表(n,m)。
    """
    if len(parts) != 5:
        return False
    for field in parts:
        if not field:
            return False
        # 允许: 数字 * , - / @ 字符组合
        if not re.match(r"^[\d*,\-/]+$|^@(daily|weekly|monthly|yearly|reboot|hourly)$", field):
            return False
    return True


def add_cron_job(schedule, command, user=None, comment=""):
    """添加计划任务(crontab 追加, 高危操作记录审计日志)。

    参数:
      schedule  cron 时间表达式(分 时 日 月 周, 如 "0 2 * * *")或宏(@daily)
      command   执行命令
      user      目标用户(缺省当前用户)
      comment   注释(可选, 加在任务前一行)
    返回 (success, message)。
    """
    # 时间表达式校验
    if not schedule:
        return False, "缺少时间表达式(schedule)"
    if schedule.startswith("@"):
        if not re.match(r"^@(daily|weekly|monthly|yearly|reboot|hourly)$", schedule):
            return False, "非法时间宏: %s(支持 @daily/@weekly/@monthly/@yearly/@reboot/@hourly)" % schedule
    else:
        parts = schedule.split()
        if len(parts) != 5 or not _is_cron_schedule(parts):
            return False, "非法 cron 时间表达式: %s(应为 '分 时 日 月 周' 5 字段, 如 '0 2 * * *')" % schedule
    if not command:
        return False, "缺少执行命令(command)"
    # 命令安全校验(防注入: 不允许换行/反引号/$() 命令替换)
    if "\n" in command or "\r" in command:
        return False, "命令不允许包含换行符(防 crontab 注入)"
    if "`" in command or "$(" in command:
        return False, "命令不允许包含命令替换(反引号/$()), 防注入"
    # 危险命令黑名单检查(防误操作: rm/mkfs/dd/shutdown 等)
    dangerous_cmds = ['rm ', 'rm -', 'mkfs', 'dd ', 'dd if=', 'shutdown', 'poweroff',
                      'halt', 'reboot', 'init 0', 'init 6', '> /dev/sda', '> /dev/hda',
                      'chmod -R 777 /', 'chown -R', 'passwd ', 'userdel ', 'usermod ']
    cmd_lower = command.lower()
    for dangerous in dangerous_cmds:
        if dangerous in cmd_lower:
            return False, "危险命令禁止添加为定时任务: %s(包含 '%s')" % (command[:50], dangerous.strip())
    # 记录审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("add_cron_job", 0, "pending",
                         detail="时间: %s, 命令: %s, 用户: %s" % (schedule, command[:100], user or "当前"))
    except Exception:
        pass
    # 构建 cron 行(注释 + 任务)
    cron_line = "%s %s" % (schedule, command)
    if comment:
        cron_line = "# %s\n%s" % (comment, cron_line)
    # 追加到 crontab(用 crontab -l | { cat; echo; } | crontab - 幂等追加)
    # 先检查是否已存在相同任务(幂等去重)
    existing = list_cron_jobs(user=user)
    for job in existing["user_crontab"]:
        if job["schedule"] == schedule and job["command"] == command and job["enabled"]:
            return True, "任务已存在(幂等跳过): %s %s" % (schedule, command[:50])
    # 追加(用子 shell 捕获当前 crontab + 新行, 再写回)
    safe_line = cron_line.replace("'", "'\\''")
    if user:
        safe_user = re.sub(r"[^a-zA-Z0-9_-]", "", user)
        cmd = "(crontab -l -u %s 2>/dev/null; echo '%s') | crontab -u %s -" % (safe_user, safe_line, safe_user)
    else:
        cmd = "(crontab -l 2>/dev/null; echo '%s') | crontab -" % safe_line
    rc, out = _run(cmd, timeout=12)
    success = rc == 0
    msg = "计划任务已添加: %s %s" % (schedule, command[:50]) if success else \
        "添加计划任务失败: %s" % "; ".join(out[:2])
    try:
        import audit_log
        audit_log.record("add_cron_job", 0, "success" if success else "failed",
                         detail="时间: %s, 结果: %s" % (schedule, msg))
    except Exception:
        pass
    return success, msg


def delete_cron_job(schedule, command, user=None):
    """删除计划任务(crontab 移除匹配行, 高危操作记录审计日志)。

    按 schedule + command 精确匹配删除; 返回 (success, message)。
    """
    if not schedule or not command:
        return False, "缺少时间表达式(schedule)或命令(command)"
    # 记录审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("delete_cron_job", 0, "pending",
                         detail="时间: %s, 命令: %s" % (schedule, command[:100]))
    except Exception:
        pass
    # 用 Python 读当前 crontab, 过滤掉匹配行, 写回
    existing = list_cron_jobs(user=user)
    found = False
    keep_lines = []
    cmd = "crontab -l 2>/dev/null"
    if user:
        safe_user = re.sub(r"[^a-zA-Z0-9_-]", "", user)
        cmd = "crontab -l -u %s 2>/dev/null" % safe_user
    rc, out = _run(cmd, timeout=8)
    for line in out:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            keep_lines.append(line)  # 保留注释与空行
            continue
        parts = stripped.split(None, 5)
        if len(parts) >= 6:
            line_schedule = " ".join(parts[:5])
            line_command = parts[5]
            if line_schedule == schedule and line_command == command:
                found = True
                continue  # 跳过(删除)匹配行
        elif stripped.startswith("@"):
            parts = stripped.split(None, 1)
            if len(parts) == 2 and parts[0] == schedule and parts[1] == command:
                found = True
                continue
        keep_lines.append(line)
    if not found:
        return False, "未找到匹配的计划任务: %s %s" % (schedule, command[:50])
    # 写回 crontab
    new_content = "\n".join(keep_lines) + "\n"
    try:
        proc = subprocess.run(
            ["crontab", "-"] if not user else ["crontab", "-u", re.sub(r"[^a-zA-Z0-9_-]", "", user), "-"],
            input=new_content, text=True, capture_output=True, timeout=12)
        success = proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, "写回 crontab 失败: %s" % e
    msg = "计划任务已删除: %s %s" % (schedule, command[:50]) if success else "删除失败"
    try:
        import audit_log
        audit_log.record("delete_cron_job", 0, "success" if success else "failed",
                         detail="时间: %s, 结果: %s" % (schedule, msg))
    except Exception:
        pass
    return success, msg


def get_cron_next_runs(schedule, count=5):
    """计算 cron 时间表达式的下 N 次执行时间(运维预览任务调度)。

    返回 {schedule, next_runs: [ISO 时间字符串], valid}:
    简化实现(仅支持常见表达式: * 每天 / 数字小时 / 步长 / 宏), 复杂表达式返回估算。
    """
    if not schedule:
        return {"valid": False, "error": "缺少时间表达式"}
    # 宏展开
    macro_map = {
        "@daily": "0 0 * * *", "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *",
        "@yearly": "0 0 1 1 *", "@hourly": "0 * * * *", "@reboot": None,
    }
    if schedule in macro_map:
        if macro_map[schedule] is None:
            return {"valid": True, "schedule": schedule, "next_runs": ["(重启时执行)"]}
        schedule = macro_map[schedule]
    parts = schedule.split()
    if len(parts) != 5:
        return {"valid": False, "error": "非法 cron 表达式(应为 5 字段)"}
    # 简化计算: 仅支持数字与 * 的小时/分钟, 其他返回提示
    try:
        minute, hour, day, month, weekday = parts
        next_runs = []
        now = time.time()
        # 简化: 计算下 N 个匹配时间点(仅处理 */n 与具体数字的小时)
        current = time.localtime(now)
        for i in range(count):
            # 估算下次执行时间(简化: 基于当前时间推算)
            next_ts = now + (i + 1) * _estimate_cron_interval(minute, hour, day, month, weekday)
            next_runs.append(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(next_ts)))
        return {"valid": True, "schedule": " ".join(parts), "next_runs": next_runs}
    except Exception as e:
        return {"valid": False, "error": "计算失败: %s" % e}


def _estimate_cron_interval(minute, hour, day, month, weekday):
    """估算 cron 表达式的执行间隔秒数(简化, 供下次执行时间估算)。

    返回秒数: 基于最常见的间隔(每小时/每天/每周/每月)。
    """
    if minute.startswith("*/"):
        # */n 分钟间隔
        try:
            return int(minute[2:]) * 60
        except ValueError:
            pass
    if hour.startswith("*/"):
        # */n 小时间隔
        try:
            return int(hour[2:]) * 3600
        except ValueError:
            pass
    if hour == "*":
        return 3600  # 每小时
    if day == "*" and month == "*" and weekday == "*":
        return 86400  # 每天
    if weekday != "*":
        return 7 * 86400  # 每周
    if day != "*":
        return 30 * 86400  # 每月(估算)
    return 86400  # 默认每天


# ---------------- 防火墙与 SELinux 状态 ----------------

def get_firewall_status():
    """获取防火墙状态(firewalld 运行状态 + iptables 规则摘要)。

    返回 {firewalld: {active, enabled, zone, default_zone},
          iptables: {rules_count, chains: [{chain, policy, rules_count}]},
          nftables: {active, tables_count}}:
    优先 firewalld(CTyunOS/CentOS/RHEL), 其次 iptables, 再次 nftables。
    """
    result = {"firewalld": {}, "iptables": {}, "nftables": {}}
    # firewalld 状态
    if shutil.which("firewall-cmd"):
        rc, out = _run("firewall-cmd --state 2>/dev/null", timeout=8)
        result["firewalld"]["active"] = out and out[0].strip() == "running"
        rc, out = _run("systemctl is-enabled firewalld 2>/dev/null", timeout=5)
        result["firewalld"]["enabled"] = out[0].strip() if out and rc == 0 else "unknown"
        # 默认 zone
        rc, out = _run("firewall-cmd --get-default-zone 2>/dev/null", timeout=5)
        if out:
            result["firewalld"]["default_zone"] = out[0].strip()
        # 活动 zone 与规则摘要
        if result["firewalld"]["active"]:
            rc, out = _run("firewall-cmd --get-active-zones 2>/dev/null", timeout=8)
            zones = {}
            current_zone = None
            for line in out:
                line = line.strip()
                if line and not line.startswith(" "):
                    current_zone = line
                    zones[current_zone] = {"interfaces": [], "sources": []}
                elif current_zone and ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip()
                    if key == "interfaces":
                        zones[current_zone]["interfaces"] = val.strip().split()
                    elif key == "sources":
                        zones[current_zone]["sources"] = val.strip().split()
            result["firewalld"]["zones"] = zones
            # 各 zone 规则摘要(services/ports)
            rc, out = _run("firewall-cmd --list-all 2>/dev/null", timeout=8)
            services = []
            ports = []
            for line in out:
                line = line.strip()
                if line.startswith("services:"):
                    services = line.split(":", 1)[1].strip().split()
                elif line.startswith("ports:"):
                    ports = line.split(":", 1)[1].strip().split()
            result["firewalld"]["services"] = services
            result["firewalld"]["ports"] = ports
    else:
        result["firewalld"]["active"] = False
        result["firewalld"]["enabled"] = "not-installed"
    # iptables 规则摘要(超时 12s 减少阻塞)
    if shutil.which("iptables"):
        rc, out = _run("iptables -L -n --line-numbers 2>/dev/null", timeout=12)
        chains = []
        current_chain = None
        rules_count = 0
        for line in out:
            if line.startswith("Chain "):
                parts = line.split()
                if len(parts) >= 2:
                    if current_chain:
                        chains.append(current_chain)
                    policy = "ACCEPT"
                    if "policy" in line:
                        try:
                            policy = line.split("policy ")[1].rstrip(")").strip()
                        except IndexError:
                            pass
                    current_chain = {"chain": parts[1], "policy": policy, "rules_count": 0}
            elif line.strip() and line.strip()[0].isdigit() and current_chain:
                current_chain["rules_count"] += 1
                rules_count += 1
        if current_chain:
            chains.append(current_chain)
        result["iptables"]["rules_count"] = rules_count
        result["iptables"]["chains"] = chains
    else:
        result["iptables"]["rules_count"] = 0
        result["iptables"]["chains"] = []
    # nftables 状态(超时 8s 减少阻塞)
    if shutil.which("nft"):
        rc, out = _run("nft list tables 2>/dev/null", timeout=8)
        tables = [l.strip() for l in out if l.strip()]
        result["nftables"]["active"] = len(tables) > 0
        result["nftables"]["tables_count"] = len(tables)
        result["nftables"]["tables"] = tables[:10]  # 前 10 个表名
    else:
        result["nftables"]["active"] = False
        result["nftables"]["tables_count"] = 0
    return result


def get_selinux_status():
    """获取 SELinux 状态(getenforce/sestatus/布尔值摘要)。

    返回 {mode: enforcing|permissive|disabled, enabled, policy,
          booleans: [{name, value}] 关键布尔值}:
    SELinux 未安装或未启用时返回 disabled 状态。
    """
    result = {"mode": "disabled", "enabled": False, "policy": "", "booleans": []}
    # /sys/fs/selinux 存在性判断(SELinux 是否启用)
    if not os.path.exists("/sys/fs/selinux"):
        result["mode"] = "disabled"
        result["enabled"] = False
        return result
    result["enabled"] = True
    # getenforce 模式(超时 4s 减少阻塞)
    if shutil.which("getenforce"):
        rc, out = _run("getenforce 2>/dev/null", timeout=4)
        if out:
            mode = out[0].strip().lower()
            result["mode"] = mode if mode in ("enforcing", "permissive", "disabled") else "unknown"
    else:
        # 读 /sys/fs/selinux/enforce 兜底
        try:
            with open("/sys/fs/selinux/enforce", encoding="utf-8") as f:
                enforce = f.read().strip()
            result["mode"] = "enforcing" if enforce == "1" else "permissive"
        except (IOError, OSError):
            result["mode"] = "unknown"
    # sestatus 详细信息(策略类型, 超时 8s 减少阻塞)
    if shutil.which("sestatus"):
        rc, out = _run("sestatus 2>/dev/null", timeout=8)
        for line in out:
            if ":" in line:
                key, val = line.split(":", 1)
                key = key.strip()
                if key == "SELinux status":
                    result["enabled"] = val.strip() == "enabled"
                elif key == "Current mode":
                    result["mode"] = val.strip().lower()
                elif key == "Loaded policy name" or key == "Policy from config file":
                    result["policy"] = val.strip()
    # 关键布尔值摘要(getsebool 前 20 个, 运维关注的安全策略, 超时 12s 减少阻塞)
    if shutil.which("getsebool"):
        rc, out = _run("getsebool -a 2>/dev/null | head -20", timeout=12)
        for line in out:
            if "-->" in line:
                parts = line.split("-->")
                if len(parts) == 2:
                    result["booleans"].append({
                        "name": parts[0].strip(),
                        "value": parts[1].strip(),
                    })
    return result


def set_selinux_mode(mode):
    """设置 SELinux 模式(setenforce 1/0, 高危操作记录审计日志)。

    参数 mode: enforcing(setenforce 1) / permissive(setenforce 0)。
    注意: 仅临时生效(重启恢复), 永久生效需改 /etc/selinux/config;
    高危操作(降低 SELinux 强制级别可能降低系统安全性)。
    返回 (success, message)。
    """
    if mode not in ("enforcing", "permissive"):
        return False, "非法模式: %s(仅支持 enforcing/permissive)" % mode
    if not shutil.which("setenforce"):
        return False, "系统不支持 setenforce(SELinux 未安装)"
    # 记录审计日志(高危操作: 降低 SELinux 强制级别)
    try:
        import audit_log
        audit_log.record("set_selinux_mode", 0, "pending",
                         detail="模式: %s(临时生效, 重启恢复)" % mode)
    except Exception:
        pass
    enforce_val = "1" if mode == "enforcing" else "0"
    rc, out = _run("setenforce %s 2>&1" % enforce_val, timeout=8)
    success = rc == 0
    msg = "SELinux 已切换为 %s 模式(临时生效, 重启恢复; 永久生效需改 /etc/selinux/config)" % mode \
        if success else "切换 SELinux 模式失败: %s" % "; ".join(out[:2])
    try:
        import audit_log
        audit_log.record("set_selinux_mode", 0, "success" if success else "failed",
                         detail="模式: %s, 结果: %s" % (mode, msg))
    except Exception:
        pass
    return success, msg


def get_firewall_rules_summary():
    """获取防火墙规则人类可读摘要(运维快速了解当前放行策略)。

    返回 {summary: [规则摘要字符串], total_rules, default_policy}:
    汇总 firewalld services/ports 与 iptables 各 chain 规则数与默认策略。
    """
    fw = get_firewall_status()
    summary = []
    total_rules = 0
    default_policy = ""
    # firewalld 摘要
    if fw["firewalld"].get("active"):
        services = fw["firewalld"].get("services", [])
        ports = fw["firewalld"].get("ports", [])
        default_zone = fw["firewalld"].get("default_zone", "public")
        summary.append("firewalld 运行中(默认 zone: %s)" % default_zone)
        if services:
            summary.append("放行服务: %s" % ", ".join(services[:10]))
        if ports:
            summary.append("放行端口: %s" % ", ".join(ports[:10]))
        if not services and not ports:
            summary.append("未放行任何服务/端口(默认拒绝)")
    # iptables 摘要
    chains = fw["iptables"].get("chains", [])
    if chains:
        total_rules = fw["iptables"]["rules_count"]
        for chain in chains:
            default_policy = chain["policy"]
            summary.append("iptables chain %s: 默认策略 %s, %d 条规则" % (
                chain["chain"], chain["policy"], chain["rules_count"]))
    if not fw["firewalld"].get("active") and not chains:
        summary.append("防火墙未启用或无规则(系统可能完全暴露)")
    return {
        "summary": summary,
        "total_rules": total_rules,
        "default_policy": default_policy,
    }


# ---------------- 系统更新检查 ----------------

def list_updates(limit=100, security_only=False):
    """列出可更新的软件包(yum check-update / apt list --upgradable)。

    参数:
      limit         返回条数(默认 100, 上限 500 防响应过大)
      security_only 仅返回安全更新(yum updateinfo security / apt 标记)
    返回 {updates: [{name, version, repo, security}], total, package_manager,
          security_count}:
    优先 yum(CTyunOS/CentOS/RHEL), 其次 apt(Debian/Ubuntu)。
    """
    limit = max(1, min(int(limit or 100), 500))
    updates = []
    security_count = 0
    pm = None
    # yum(CTyunOS/CentOS/RHEL)
    if shutil.which("yum"):
        pm = "yum"
        # 先收集安全更新列表(yum updateinfo security, 标记安全包)
        security_pkgs = set()
        if security_only or True:  # 总是收集安全标记(标注用)
            rc, out = _run("yum updateinfo security --quiet 2>/dev/null | grep -E '^\\s+[A-Z]' | awk '{print $1}' | head -200", timeout=30)
            for line in out:
                line = line.strip()
                if line and not line.startswith(("updateinfo", "Security", "===")):
                    # 安全公告关联的包名(格式: RHSA-2024:xxx 或包名)
                    for token in line.split():
                        if token and not token.startswith(("RHSA", "CTSA", "CVE", "Important", "Moderate", "Low")):
                            security_pkgs.add(token.split(".")[0].split("-")[0])
        # yum check-update 可更新列表(超时 45s 减少阻塞)
        rc, out = _run("yum check-update --quiet 2>/dev/null | head -%d" % (limit * 2), timeout=45)
        for line in out:
            line = line.strip()
            if not line or line.startswith(("Loaded", "Loading", "Last", "Obsoleting", "Security", "updateinfo")):
                continue
            parts = line.split()
            # yum check-update 格式: name.arch version repo(3 列)
            if len(parts) >= 3 and "." in parts[0]:
                name = parts[0].split(".")[0]
                version = parts[1]
                repo = parts[2] if len(parts) > 2 else ""
                is_security = name in security_pkgs or parts[0] in security_pkgs
                if is_security:
                    security_count += 1
                if security_only and not is_security:
                    continue
                updates.append({
                    "name": name,
                    "version": version,
                    "repo": repo,
                    "security": is_security,
                })
                if len(updates) >= limit:
                    break
    # apt(Debian/Ubuntu)
    elif shutil.which("apt"):
        pm = "apt"
        rc, out = _run("apt list --upgradable 2>/dev/null | grep -v '^Listing' | head -%d" % (limit * 2), timeout=25)
        for line in out:
            line = line.strip()
            if not line:
                continue
            # apt list --upgradable 格式: name/repo version arch [upgradable from: old]
            if "/" in line and "upgradable" in line:
                name = line.split("/")[0]
                try:
                    version = line.split()[1]
                except IndexError:
                    version = ""
                repo = line.split("/")[1].split()[0] if "/" in line else ""
                # apt 安全更新标记(含 -security 仓库名)
                is_security = "security" in repo.lower() or "-security" in line.lower()
                if is_security:
                    security_count += 1
                if security_only and not is_security:
                    continue
                updates.append({
                    "name": name,
                    "version": version,
                    "repo": repo,
                    "security": is_security,
                })
                if len(updates) >= limit:
                    break
    else:
        return {"error": "不支持的包管理器(仅支持 yum/apt)", "updates": [], "total": 0}
    return {
        "updates": updates,
        "total": len(updates),
        "package_manager": pm,
        "security_count": security_count,
    }


def check_security_updates():
    """检查安全更新(仅安全相关的可更新包, 运维优先处理)。

    返回 {updates: [{name, version, repo}], count, has_critical}:
    has_critical 标记是否有高危安全更新(需优先处理)。
    """
    result = list_updates(limit=500, security_only=True)
    if "error" in result:
        return result
    updates = result["updates"]
    # 简化: 有安全更新即提示(不区分严重级别, 运维自行判断)
    has_critical = len(updates) > 0
    return {
        "updates": updates,
        "count": len(updates),
        "has_critical": has_critical,
        "package_manager": result.get("package_manager"),
    }


def get_update_history(limit=50):
    """获取更新历史(yum history / apt 日志解析, 运维追溯更新记录)。

    返回 {history: [{date, action, packages, user}], total, source}:
    优先 yum history(RHEL 系), 其次 /var/log/apt/history.log(Debian 系)。
    """
    limit = max(1, min(int(limit or 50), 500))
    history = []
    source = ""
    # yum history(RHEL 系, 超时 15s 减少阻塞)
    if shutil.which("yum"):
        source = "yum"
        rc, out = _run("yum history --quiet 2>/dev/null | head -%d" % (limit * 2), timeout=12)
        for line in out:
            line = line.strip()
            if not line or line.startswith(("ID", "===")):
                continue
            # yum history 格式: ID | 日期时间 | 操作 | 包数
            if "|" in line:
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 3:
                    history.append({
                        "id": parts[0],
                        "date": parts[1] if len(parts) > 1 else "",
                        "action": parts[2] if len(parts) > 2 else "",
                        "packages": parts[3] if len(parts) > 3 else "",
                        "user": parts[4] if len(parts) > 4 else "",
                    })
                if len(history) >= limit:
                    break
    # apt 日志(Debian 系)
    elif os.path.exists("/var/log/apt/history.log"):
        source = "apt"
        rc, out = _run("grep -E 'Start-Date|Commandline|Install|Upgrade|Remove' /var/log/apt/history.log 2>/dev/null | tail -%d" % (limit * 3), timeout=12)
        current = {}
        for line in out:
            line = line.strip()
            if line.startswith("Start-Date:"):
                if current:
                    history.append(current)
                current = {"date": line.split(":", 1)[1].strip(), "action": "", "packages": "", "user": ""}
            elif line.startswith("Commandline:"):
                current["action"] = line.split(":", 1)[1].strip()[:100]
            elif line.startswith(("Install:", "Upgrade:", "Remove:")):
                action_type = line.split(":")[0].lower()
                pkgs = line.split(":", 1)[1].strip()[:80]
                current["action"] = current.get("action", "") + " " + action_type
                current["packages"] = pkgs
            if len(history) >= limit:
                break
        if current and len(history) < limit:
            history.append(current)
    else:
        return {"error": "无更新历史记录(yum/apt 均不可用)", "history": [], "total": 0}
    return {"history": history, "total": len(history), "source": source}


# ---------------- 证书管理(SSL 证书查看/到期提醒) ----------------

def list_certificates(paths=None, warn_days=30):
    """列出 SSL 证书信息(有效期/颁发者/到期提醒)。

    参数:
      paths      证书目录/文件路径列表(缺省扫描常见目录:
                 /etc/pki/tls/certs /etc/ssl/certs /etc/nginx /etc/httpd/conf.d)
      warn_days  到期提醒天数(默认 30 天内到期标警告)
    返回 {certificates: [{path, subject, issuer, not_before, not_after,
          days_left, status, fingerprint}], total, expiring_soon, expired}:
    status: valid(有效) / expiring(即将到期) / expired(已过期) / invalid(无效)。
    """
    # warn_days 范围防护(1~3650 天, 防负数/0 值导致所有证书标警告/超大值性能问题)
    warn_days = max(1, min(int(warn_days or 30), 3650))
    if paths is None:
        paths = [
            "/etc/pki/tls/certs",
            "/etc/ssl/certs",
            "/etc/nginx",
            "/etc/httpd/conf.d",
            "/etc/ssh",
        ]
    certificates = []
    expiring_soon = 0
    expired = 0
    now = time.time()
    # 收集证书文件(.crt/.pem/.cer 后缀)
    cert_files = []
    for path in paths:
        if os.path.isfile(path):
            cert_files.append(path)
        elif os.path.isdir(path):
            try:
                for root, _, files in os.walk(path):
                    # 限制递归深度(防大目录扫描慢, 从 3 层降到 2 层减少扫描时间)
                    if root.count(os.sep) - path.count(os.sep) > 2:
                        continue
                    for fname in files:
                        if fname.lower().endswith((".crt", ".pem", ".cer", ".cert")):
                            cert_files.append(os.path.join(root, fname))
            except (IOError, OSError):
                continue
    # 解析每个证书(openssl x509 提取信息)
    for cert_file in cert_files[:50]:  # 上限 50 个防响应过大
        cert_info = _parse_certificate(cert_file, now, warn_days)
        if cert_info:
            certificates.append(cert_info)
            if cert_info["status"] == "expiring":
                expiring_soon += 1
            elif cert_info["status"] == "expired":
                expired += 1
    # 按剩余天数排序(即将到期在前)
    certificates.sort(key=lambda c: c.get("days_left", 999999))
    return {
        "certificates": certificates,
        "total": len(certificates),
        "expiring_soon": expiring_soon,
        "expired": expired,
    }


def _parse_certificate(cert_file, now, warn_days):
    """解析单个证书文件(openssl x509 提取有效期/颁发者/指纹)。

    返回证书信息 dict, 解析失败返回 None(跳过非证书文件)。
    """
    if not shutil.which("openssl"):
        return None
    # openssl x509 提取证书信息(有效期/主体/颁发者/指纹)
    rc, out = _run(
        "openssl x509 -in %s -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null" % cert_file,
        timeout=10)
    if not out or rc != 0:
        return None
    info = {"path": cert_file, "subject": "", "issuer": "",
            "not_before": "", "not_after": "", "fingerprint": ""}
    for line in out:
        line = line.strip()
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("notBefore="):
            info["not_before"] = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = line.split("=", 1)[1].strip()
        elif line.startswith("SHA256 Fingerprint=") or line.startswith("sha256 Fingerprint="):
            info["fingerprint"] = line.split("=", 1)[1].strip()
    # 计算剩余天数与状态
    if info["not_after"]:
        days_left = _parse_cert_date_to_days(info["not_after"], now)
        info["days_left"] = days_left
        if days_left is None:
            info["status"] = "unknown"
        elif days_left < 0:
            info["status"] = "expired"
        elif days_left <= warn_days:
            info["status"] = "expiring"
        else:
            info["status"] = "valid"
    else:
        info["days_left"] = None
        info["status"] = "invalid"
    return info


def _parse_cert_date_to_days(date_str, now):
    """解析证书日期字符串为剩余天数(openssl 日期格式: 'Dec  5 07:38:09 2026 GMT')。

    返回剩余天数(负数表示已过期), 解析失败返回 None。
    """
    try:
        # openssl 日期格式: 'Dec  5 07:38:09 2026 GMT'(注意月份后可能两个空格)
        # 标准化: 压缩多空格为单空格
        normalized = " ".join(date_str.split())
        # 尝试 strptime 解析(英文月份缩写)
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
            try:
                dt = time.strptime(normalized, fmt)
                expire_ts = time.mktime(dt)
                days_left = int((expire_ts - now) / 86400)
                return days_left
            except ValueError:
                continue
    except Exception:
        pass
    return None


def get_certificate_detail(cert_path):
    """获取单个证书详情(完整 subject/issuer/有效期/指纹/序列号/签名算法)。

    返回 {path, subject, issuer, not_before, not_after, days_left, status,
          fingerprint, serial, signature_algorithm, public_key_type, extensions}。
    """
    if not os.path.exists(cert_path):
        return {"error": "证书文件不存在: %s" % cert_path}
    if not shutil.which("openssl"):
        return {"error": "openssl 不可用(无法解析证书)"}
    result = {"path": cert_path}
    # openssl x509 -text 提取完整信息(超时 8s 减少阻塞)
    rc, out = _run("openssl x509 -in %s -noout -text 2>/dev/null" % cert_path, timeout=8)
    if not out or rc != 0:
        return {"error": "证书解析失败(非有效证书文件): %s" % cert_path}
    now = time.time()
    in_extensions = False
    for line in out:
        line_stripped = line.strip()
        if line_stripped.startswith("Subject:"):
            result["subject"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("Issuer:"):
            result["issuer"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("Not Before:"):
            result["not_before"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("Not After :") or line_stripped.startswith("Not After:"):
            result["not_after"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("Serial Number:"):
            # 序列号在下一行
            continue
        elif "Signature Algorithm:" in line_stripped and "signature_algorithm" not in result:
            result["signature_algorithm"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("Public Key Algorithm:"):
            result["public_key_type"] = line_stripped.split(":", 1)[1].strip()
        elif line_stripped.startswith("X509v3 extensions:"):
            in_extensions = True
    # 有效期与状态
    if result.get("not_after"):
        days_left = _parse_cert_date_to_days(result["not_after"], now)
        result["days_left"] = days_left
        if days_left is None:
            result["status"] = "unknown"
        elif days_left < 0:
            result["status"] = "expired"
        elif days_left <= 30:
            result["status"] = "expiring"
        else:
            result["status"] = "valid"
    # 指纹(单独提取)
    rc, out = _run("openssl x509 -in %s -noout -fingerprint -sha256 2>/dev/null" % cert_path, timeout=8)
    if out:
        for line in out:
            if "Fingerprint=" in line:
                result["fingerprint"] = line.split("=", 1)[1].strip()
    return result


def check_certificates_expiry(warn_days=30):
    """检查即将到期的证书(运维安全提醒, 优先处理)。

    返回 {expiring: [{path, subject, not_after, days_left}],
          expired: [{path, subject, not_after, days_left}],
          expiring_count, expired_count, has_critical}:
    has_critical 标记是否有即将到期或已过期的证书(需优先处理)。
    """
    result = list_certificates(warn_days=warn_days)
    certificates = result["certificates"]
    expiring = [c for c in certificates if c.get("status") == "expiring"]
    expired = [c for c in certificates if c.get("status") == "expired"]
    return {
        "expiring": expiring,
        "expired": expired,
        "expiring_count": len(expiring),
        "expired_count": len(expired),
        "has_critical": len(expired) > 0 or len(expiring) > 0,
    }


# ---------------- 文件完整性监控 ----------------

# 默认监控的关键文件列表(系统安全关键配置/账户/认证文件)
DEFAULT_WATCH_FILES = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/fstab",
    "/etc/crontab",
    "/etc/pam.d/system-auth",
    "/etc/login.defs",
]

# 文件完整性基线存储(文件路径 -> {md5, mtime, size, mode, checked_at})
_BASELINE_FILE = os.path.join(CONFIG_DIR, "file_integrity_baseline.json")


def _load_baseline():
    """加载文件完整性基线(上次记录的文件状态)。返回 {path: state}。"""
    if not os.path.exists(_BASELINE_FILE):
        return {}
    try:
        with open(_BASELINE_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, IOError, OSError):
        return {}


def _save_baseline(baseline):
    """保存文件完整性基线(原子写, 权限 600)。返回 (success, message)。"""
    try:
        os.makedirs(os.path.dirname(_BASELINE_FILE), exist_ok=True)
        tmp = _BASELINE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(baseline, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _BASELINE_FILE)
        os.chmod(_BASELINE_FILE, 0o600)
        return True, "基线已保存"
    except (IOError, OSError) as e:
        return False, "保存基线失败: %s" % e


def _get_file_state(path):
    """获取单个文件的当前状态(md5/mtime/size/mode)。

    返回 {md5, mtime, size, mode, exists}: 文件不存在时 exists=False 其他字段为 None。
    """
    if not os.path.exists(path):
        return {"exists": False, "md5": None, "mtime": None, "size": None, "mode": None}
    try:
        import hashlib
        m = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                m.update(chunk)
        stat = os.stat(path)
        return {
            "exists": True,
            "md5": m.hexdigest(),
            "mtime": stat.st_mtime,
            "size": stat.st_size,
            "mode": oct(stat.st_mode & 0o7777),
        }
    except (IOError, OSError):
        return {"exists": False, "md5": None, "mtime": None, "size": None, "mode": None}


def build_integrity_baseline(watch_files=None, custom_name=None):
    """建立文件完整性基线(记录关键文件当前状态, 供后续变更检测)。

    参数:
      watch_files  监控文件列表(缺省 DEFAULT_WATCH_FILES)
      custom_name  基线名称(可选, 便于多基线管理)
    返回 {created, total, baseline_file, ts, files: [{path, md5, size, mode}]}:
    created 为新建/更新状态, total 为记录文件数。
    """
    if watch_files is None:
        watch_files = DEFAULT_WATCH_FILES
    baseline = _load_baseline()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    created_files = []
    updated = 0
    skipped_invalid = 0
    for path in watch_files:
        # 路径卫生(与 add_watch_file 同款): 仅绝对路径, 规范化, 拒绝 .. 穿越段;
        # 非法元素跳过不计入基线(防 API 传入的畸形路径成为基线 key)
        if not isinstance(path, str) or not path.startswith("/"):
            skipped_invalid += 1
            continue
        path = os.path.normpath(path)
        if ".." in path.split(os.sep) or not path.startswith("/"):
            skipped_invalid += 1
            continue
        state = _get_file_state(path)
        if not state["exists"]:
            # 文件不存在也记录(供后续检测"被创建"变更)
            baseline[path] = {"exists": False, "checked_at": now}
            created_files.append({"path": path, "exists": False})
            updated += 1
            continue
        # 文件存在: 记录 md5/mtime/size/mode
        prev = baseline.get(path, {})
        if prev.get("md5") != state["md5"] or prev.get("size") != state["size"]:
            updated += 1
        baseline[path] = {
            "exists": True,
            "md5": state["md5"],
            "mtime": state["mtime"],
            "size": state["size"],
            "mode": state["mode"],
            "checked_at": now,
        }
        created_files.append({
            "path": path,
            "exists": True,
            "md5": state["md5"],
            "size": state["size"],
            "mode": state["mode"],
        })
    ok, msg = _save_baseline(baseline)
    return {
        "created": ok,
        "total": len(created_files),
        "updated": updated,
        "skipped_invalid": skipped_invalid,
        "baseline_file": _BASELINE_FILE,
        "ts": now,
        "files": created_files,
        "message": msg,
    }


def check_integrity(watch_files=None):
    """检测文件完整性变更(与基线比对, 发现新增/删除/修改/权限变更)。

    返回 {changes: [{path, change_type, detail, severity}],
          total_changes, has_critical, baseline_ts, checked_files}:
    change_type: modified(内容变更) / deleted(被删除) / created(被创建) /
                 mode_changed(权限变更) / missing(基线缺失);
    severity: critical(shadow/sudoers/sshd_config) / high(passwd/sudoers) / medium。
    """
    if watch_files is None:
        watch_files = DEFAULT_WATCH_FILES
    baseline = _load_baseline()
    if not baseline:
        return {
            "error": "无完整性基线, 先执行 build_integrity_baseline 建立基线",
            "changes": [],
            "total_changes": 0,
            "has_critical": False,
        }
    changes = []
    checked_files = 0
    baseline_ts = ""
    for path in watch_files:
        checked_files += 1
        prev = baseline.get(path)
        current = _get_file_state(path)
        if prev is None:
            # 基线缺失(新加入监控的文件)
            if current["exists"]:
                changes.append({
                    "path": path,
                    "change_type": "missing",
                    "detail": "文件存在但基线无记录(新加入监控或基线不完整)",
                    "severity": _severity_of_path(path),
                })
            continue
        baseline_ts = prev.get("checked_at", baseline_ts)
        prev_exists = prev.get("exists", False)
        curr_exists = current["exists"]
        # 删除(基线存在但当前不存在)
        if prev_exists and not curr_exists:
            changes.append({
                "path": path,
                "change_type": "deleted",
                "detail": "文件被删除(基线 md5: %s, 大小: %s 字节)" % (
                    prev.get("md5", "")[:16], prev.get("size", "?")),
                "severity": _severity_of_path(path),
            })
            continue
        # 创建(基线不存在但当前存在)
        if not prev_exists and curr_exists:
            changes.append({
                "path": path,
                "change_type": "created",
                "detail": "文件被创建(基线时不存在, 当前 md5: %s, 大小: %d 字节)" % (
                    current["md5"][:16], current["size"]),
                "severity": _severity_of_path(path),
            })
            continue
        if not curr_exists:
            continue  # 都不存在(无变更)
        # 修改(md5 变更)
        if prev.get("md5") != current["md5"]:
            changes.append({
                "path": path,
                "change_type": "modified",
                "detail": "文件内容被修改(基线 md5: %s -> 当前 md5: %s, 大小: %s -> %d 字节)" % (
                    prev.get("md5", "")[:16], current["md5"][:16],
                    prev.get("size", "?"), current["size"]),
                "severity": _severity_of_path(path),
            })
            continue
        # 权限变更(md5 相同但 mode 不同)
        if prev.get("mode") != current["mode"]:
            changes.append({
                "path": path,
                "change_type": "mode_changed",
                "detail": "文件权限被修改(基线 mode: %s -> 当前 mode: %s)" % (
                    prev.get("mode", "?"), current["mode"]),
                "severity": _severity_of_path(path),
            })
    # 按严重度排序(critical 在前)
    severity_order = {"critical": 0, "high": 1, "medium": 2}
    changes.sort(key=lambda c: (severity_order.get(c["severity"], 3), c["path"]))
    has_critical = any(c["severity"] == "critical" for c in changes)
    return {
        "changes": changes,
        "total_changes": len(changes),
        "has_critical": has_critical,
        "baseline_ts": baseline_ts,
        "checked_files": checked_files,
    }


def _severity_of_path(path):
    """按文件路径评估变更严重度(critical/high/medium)。

    critical: 认证凭据与权限控制(shadow/sudoers/sshd_config/gshadow);
    high: 账户与认证(passwd/group/sudoers.d/pam.d);
    medium: 其他系统配置(hosts/resolv.conf/fstab/crontab/login.defs)。
    """
    critical_paths = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config")
    high_paths = ("/etc/passwd", "/etc/group", "/etc/pam.d/", "/etc/sudoers.d/")
    for p in critical_paths:
        if path == p:
            return "critical"
    for p in high_paths:
        if path.startswith(p):
            return "high"
    return "medium"


def add_watch_file(path):
    """添加监控文件到基线(自定义监控文件, 高危操作记录审计日志)。

    返回 (success, message): 添加到 DEFAULT_WATCH_FILES 并更新基线。
    """
    if not path or not path.startswith("/"):
        return False, "非法路径(必须是绝对路径): %s" % path
    # 路径规范化与穿越防护: /etc/../proc/1/environ 这类含 .. 段的路径
    # 能通过 startswith('/') 校验但语义混乱, 且规范化后与已有监控项
    # 去重一致(同文件不会因写法不同被重复监控)
    path = os.path.normpath(path)
    if ".." in path.split(os.sep):
        return False, "非法路径(不允许 .. 穿越段): %s" % path
    if not path.startswith("/"):
        return False, "非法路径(规范化后非绝对路径): %s" % path
    baseline = _load_baseline()
    if path in baseline:
        return False, "文件已在监控列表: %s" % path
    state = _get_file_state(path)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    baseline[path] = {
        "exists": state["exists"],
        "md5": state["md5"],
        "mtime": state["mtime"],
        "size": state["size"],
        "mode": state["mode"],
        "checked_at": now,
        "custom": True,  # 标记为自定义监控文件(区别于默认列表)
    }
    ok, msg = _save_baseline(baseline)
    if ok:
        # 记录审计日志(高危操作)
        try:
            import audit_log
            audit_log.record("add_watch_file", 0, "success", detail="监控文件: %s" % path)
        except Exception:
            pass
        return True, "监控文件已添加: %s(下次 check_integrity 将检测此文件变更)" % path
    return False, msg


def remove_watch_file(path):
    """从基线移除监控文件(停止监控, 高危操作记录审计日志)。

    返回 (success, message)。
    """
    baseline = _load_baseline()
    if path not in baseline:
        return False, "文件不在监控列表: %s" % path
    del baseline[path]
    ok, msg = _save_baseline(baseline)
    if ok:
        try:
            import audit_log
            audit_log.record("remove_watch_file", 0, "success", detail="监控文件: %s" % path)
        except Exception:
            pass
        return True, "监控文件已移除: %s" % path
    return False, msg


def list_watch_files():
    """列出当前监控的文件列表(基线中的文件及其状态)。

    返回 {files: [{path, exists, md5_prefix, size, mode, checked_at, custom}],
          total, baseline_file, baseline_ts}:
    custom 标记自定义添加的监控文件(区别于默认列表)。
    """
    baseline = _load_baseline()
    files = []
    baseline_ts = ""
    for path, state in sorted(baseline.items()):
        files.append({
            "path": path,
            "exists": state.get("exists", False),
            "md5_prefix": (state.get("md5") or "")[:16] + "..." if state.get("md5") else "",
            "size": state.get("size"),
            "mode": state.get("mode"),
            "checked_at": state.get("checked_at", ""),
            "custom": state.get("custom", False),
        })
        if state.get("checked_at") and not baseline_ts:
            baseline_ts = state["checked_at"]
    return {
        "files": files,
        "total": len(files),
        "baseline_file": _BASELINE_FILE,
        "baseline_ts": baseline_ts,
    }


# ---------------- 磁盘 IO 监控与内核参数查看 ----------------

def get_disk_io_stats():
    """获取磁盘 IO 统计(/proc/diskstats 解析, 读写速率/IO 次数/延迟)。

    返回 {disks: [{name, reads, writes, read_mb, write_mb, read_ms, write_ms,
          io_in_progress, io_ms}], total_reads, total_writes, total_read_mb,
          total_write_mb}:
    速率需两次采样差值计算(当前为累计值, 供前端两次刷新算速率)。
    """
    disks = []
    total_reads = 0
    total_writes = 0
    total_read_mb = 0
    total_write_mb = 0
    if not os.path.exists("/proc/diskstats"):
        return {"error": "/proc/diskstats 不存在(无法获取磁盘 IO 统计)"}
    try:
        with open("/proc/diskstats", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                # /proc/diskstats 格式(11+ 字段):
                # major minor name reads_completed reads_merged sectors_read read_ms
                # writes_completed writes_merged sectors_written write_ms io_in_progress io_ms
                if len(parts) < 11:
                    continue
                name = parts[2]
                # 跳过虚拟设备(loop/ram/dm 的子分区只统计主设备)
                if name.startswith(("loop", "ram")):
                    continue
                try:
                    reads = int(parts[3])
                    sectors_read = int(parts[5])
                    read_ms = int(parts[6])
                    writes = int(parts[7])
                    sectors_written = int(parts[9])
                    write_ms = int(parts[10])
                    io_in_progress = int(parts[11]) if len(parts) > 11 else 0
                    io_ms = int(parts[12]) if len(parts) > 12 else 0
                except (ValueError, IndexError):
                    continue
                read_mb = round(sectors_read * 512 / (1024 * 1024), 1)
                write_mb = round(sectors_written * 512 / (1024 * 1024), 1)
                disks.append({
                    "name": name,
                    "reads": reads,
                    "writes": writes,
                    "read_mb": read_mb,
                    "write_mb": write_mb,
                    "read_ms": read_ms,
                    "write_ms": write_ms,
                    "io_in_progress": io_in_progress,
                    "io_ms": io_ms,
                })
                total_reads += reads
                total_writes += writes
                total_read_mb += read_mb
                total_write_mb += write_mb
    except (IOError, OSError):
        return {"error": "读取 /proc/diskstats 失败"}
    # 磁盘数量截断(防超多磁盘撑爆响应, 取前 50 个磁盘)
    if len(disks) > 50:
        disks = disks[:50]
    return {
        "disks": disks,
        "total_reads": total_reads,
        "total_writes": total_writes,
        "total_read_mb": round(total_read_mb, 1),
        "total_write_mb": round(total_write_mb, 1),
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def get_disk_io_rates(interval_ms=500):
    """获取磁盘 IO 实时速率(两次采样差值计算, 读写 MB/s 与 IO/s)。

    参数 interval_ms: 采样间隔毫秒(默认 500ms, 两次采样差值算速率)。
    返回 {disks: [{name, read_mb_s, write_mb_s, read_iops, write_iops}],
          total_read_mb_s, total_write_mb_s, total_read_iops, total_write_iops,
          interval_ms}:
    运维快速定位磁盘 IO 瓶颈(读写速率/IO 次数)。
    """
    # interval_ms 范围防护(10~10000ms, 防负数抛异常/0 值除零/超大值长时间阻塞)
    interval_ms = max(10, min(int(interval_ms or 500), 10000))
    # 第一次采样
    stats1 = get_disk_io_stats()
    if "error" in stats1:
        return stats1
    time.sleep(interval_ms / 1000.0)
    # 第二次采样
    stats2 = get_disk_io_stats()
    if "error" in stats2:
        return stats2
    # 计算速率(差值 / 间隔秒)
    interval_s = interval_ms / 1000.0
    rates = []
    disks1 = {d["name"]: d for d in stats1["disks"]}
    total_read_mb_s = 0
    total_write_mb_s = 0
    total_read_iops = 0
    total_write_iops = 0
    for d2 in stats2["disks"]:
        name = d2["name"]
        d1 = disks1.get(name)
        if not d1:
            continue
        read_mb_delta = max(0, d2["read_mb"] - d1["read_mb"])
        write_mb_delta = max(0, d2["write_mb"] - d1["write_mb"])
        read_iops_delta = max(0, d2["reads"] - d1["reads"])
        write_iops_delta = max(0, d2["writes"] - d1["writes"])
        read_mb_s = round(read_mb_delta / interval_s, 2)
        write_mb_s = round(write_mb_delta / interval_s, 2)
        read_iops = round(read_iops_delta / interval_s, 1)
        write_iops = round(write_iops_delta / interval_s, 1)
        rates.append({
            "name": name,
            "read_mb_s": read_mb_s,
            "write_mb_s": write_mb_s,
            "read_iops": read_iops,
            "write_iops": write_iops,
        })
        total_read_mb_s += read_mb_s
        total_write_mb_s += write_mb_s
        total_read_iops += read_iops
        total_write_iops += write_iops
    # 按总速率排序(读写速率之和降序)
    rates.sort(key=lambda d: d["read_mb_s"] + d["write_mb_s"], reverse=True)
    # 磁盘数量截断(防超多磁盘撑爆响应, 取前 50 个磁盘)
    if len(rates) > 50:
        rates = rates[:50]
    return {
        "disks": rates,
        "total_read_mb_s": round(total_read_mb_s, 2),
        "total_write_mb_s": round(total_write_mb_s, 2),
        "total_read_iops": round(total_read_iops, 1),
        "total_write_iops": round(total_write_iops, 1),
        "interval_ms": interval_ms,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def get_sysctl_params(filter_prefix=None, limit=100):
    """获取内核参数(sysctl -a 全部参数, 支持前缀过滤)。

    参数:
      filter_prefix  参数名前缀过滤(如 net.ipv4 / kernel / vm / fs)
      limit          返回条数(默认 100, 上限 500 防响应过大)
    返回 {params: [{name, value}], total, filtered_by, source}:
    source: sysctl -a 命令或 /proc/sys 直接读取。
    """
    limit = max(1, min(int(limit or 100), 500))
    params = []
    source = ""
    # 优先 sysctl -a(可读性好)
    if shutil.which("sysctl"):
        source = "sysctl"
        cmd = "sysctl -a 2>/dev/null"
        if filter_prefix:
            safe_prefix = re.sub(r"[^a-zA-Z0-9_.]", "", filter_prefix)
            cmd += " | grep '^%s'" % safe_prefix.replace(".", "\\.")
        cmd += " | head -%d" % limit
        rc, out = _run(cmd, timeout=12)
        for line in out:
            if "=" in line:
                parts = line.split("=", 1)
                if len(parts) == 2:
                    # 参数值长度截断(防超长参数值撑爆响应, 取前 256 字符)
                    value = parts[1].strip()
                    if len(value) > 256:
                        value = value[:256] + "... (参数值超过 256 字符, 已截断)"
                    params.append({
                        "name": parts[0].strip(),
                        "value": value,
                    })
    else:
        # 降级: /proc/sys 直接读取(遍历目录)
        source = "/proc/sys"
        proc_sys = "/proc/sys"
        if not os.path.isdir(proc_sys):
            return {"error": "无法获取内核参数(sysctl 与 /proc/sys 均不可用)"}
        count = 0
        for root, dirs, files in os.walk(proc_sys):
            for fname in files:
                if count >= limit:
                    break
                fpath = os.path.join(root, fname)
                # 参数名: /proc/sys/net/ipv4/ip_forward -> net.ipv4.ip_forward
                param_name = fpath.replace(proc_sys + os.sep, "").replace(os.sep, ".")
                if filter_prefix and not param_name.startswith(filter_prefix):
                    continue
                try:
                    with open(fpath, encoding="utf-8", errors="replace") as f:
                        value = f.read().strip()
                    params.append({"name": param_name, "value": value})
                    count += 1
                except (IOError, OSError):
                    continue
            if count >= limit:
                break
    # 按参数名排序
    params.sort(key=lambda p: p["name"])
    return {
        "params": params,
        "total": len(params),
        "filtered_by": filter_prefix or "",
        "source": source,
    }


def get_sysctl_param(name):
    """获取单个内核参数值(sysctl -n 或 /proc/sys 读取)。

    返回 {name, value, exists}: 参数不存在时 exists=False。
    """
    if not name or not re.match(r"^[a-zA-Z0-9_.]+$", name):
        return {"error": "非法参数名(仅允许字母数字下划线点): %s" % name}
    result = {"name": name, "exists": False, "value": None}
    # sysctl -n(可读性好, 超时 4s 减少阻塞)
    if shutil.which("sysctl"):
        rc, out = _run("sysctl -n %s 2>/dev/null" % name, timeout=4)
        if rc == 0 and out:
            # 参数值长度截断(防超长参数值撑爆响应, 取前 512 字符)
            value = out[0].strip()
            if len(value) > 512:
                value = value[:512] + "... (参数值超过 512 字符, 已截断)"
            result["value"] = value
            result["exists"] = True
            return result
    # /proc/sys 兜底
    proc_path = "/proc/sys/" + name.replace(".", "/")
    if os.path.exists(proc_path):
        try:
            with open(proc_path, encoding="utf-8", errors="replace") as f:
                value = f.read().strip()
            # 参数值长度截断(防超长参数值撑爆响应, 取前 512 字符)
            if len(value) > 512:
                value = value[:512] + "... (参数值超过 512 字符, 已截断)"
            result["value"] = value
            result["exists"] = True
        except (IOError, OSError):
            pass
    return result


def get_sysctl_security_params():
    """获取安全相关的内核参数(等保/安全运维关注的敏感参数摘要)。

    返回 {params: [{name, value, expected, compliant, description}],
          total, compliant_count, non_compliant_count}:
    对照等保2.0/安全基线的预期值, 标记合规/不合规。
    """
    # 等保2.0/安全基线关注的内核参数(参数名 -> (预期值, 描述))
    security_params = {
        "net.ipv4.ip_forward": ("0", "禁用 IP 转发(非路由器主机)"),
        "net.ipv4.conf.all.accept_redirects": ("0", "禁用 ICMP 重定向接受(防路由劫持)"),
        "net.ipv4.conf.all.send_redirects": ("0", "禁用 ICMP 重定向发送"),
        "net.ipv4.conf.all.accept_source_route": ("0", "禁用 IP 源路由(防路由欺骗)"),
        "net.ipv4.conf.all.rp_filter": ("1", "启用反向路径过滤(防 IP 欺骗)"),
        "net.ipv4.tcp_syncookies": ("1", "启用 SYN Cookies(防 SYN 洪泛攻击)"),
        "net.ipv4.icmp_echo_ignore_all": ("1", "禁止响应 ping(避免被扫描发现)"),
        "net.ipv4.conf.all.log_martians": ("1", "记录火星包(异常源地址日志)"),
        "net.ipv6.conf.all.disable_ipv6": ("1", "禁用 IPv6(未使用时缩小攻击面)"),
        "kernel.randomize_va_space": ("2", "启用 ASLR(地址空间随机化)"),
        "kernel.yama.ptrace_scope": ("1", "限制 ptrace 仅父进程可调试"),
        "kernel.kptr_restrict": ("2", "/proc 隐藏内核指针(防地址泄漏)"),
        "kernel.dmesg_restrict": ("1", "限制普通用户读取内核日志"),
        "kernel.sysrq": ("0", "禁用 SysRq 魔术键(防本地提权)"),
        "fs.suid_dumpable": ("0", "禁止 SUID 程序 core dump(防敏感泄露)"),
        "fs.protected_hardlinks": ("1", "限制跨属主硬链接(防链接攻击)"),
        "fs.protected_symlinks": ("1", "限制粘性目录符号链接跟随(防链接攻击)"),
    }
    params = []
    compliant_count = 0
    for name, (expected, description) in security_params.items():
        result = get_sysctl_param(name)
        value = result.get("value")
        exists = result.get("exists", False)
        compliant = exists and value == expected
        if compliant:
            compliant_count += 1
        params.append({
            "name": name,
            "value": value if exists else "(不存在)",
            "expected": expected,
            "compliant": compliant,
            "description": description,
        })
    return {
        "params": params,
        "total": len(params),
        "compliant_count": compliant_count,
        "non_compliant_count": len(params) - compliant_count,
    }


# ---------------- 性能监控历史 ----------------

# 性能历史数据存储(JSON Lines 格式, 每行一个采样点)
_PERF_HISTORY_FILE = os.path.join(LOG_DIR, "perf_history.jsonl")
# 历史保留条数(默认 288 条, 约 24 小时 @5 分钟间隔)
_PERF_HISTORY_MAX = 288


def collect_perf_sample():
    """采集当前性能采样点(CPU/内存/负载/磁盘 IO 速率)并追加到历史。

    返回 {ts, cpu_percent, mem_percent, load_1m, disk_read_mb_s, disk_write_mb_s,
          mem_used_mb, mem_total_mb}:
    供 daemon/cron 定期采集(如每 5 分钟一次), 形成趋势历史。
    """
    # CPU 使用率(/proc/stat 两次采样差值, 50ms 间隔, 减少阻塞时间)
    cpu_percent = 0.0
    try:
        stat1 = _read_proc_stat()
        time.sleep(0.05)
        stat2 = _read_proc_stat()
        if stat1 and stat2:
            total_delta = sum(stat2) - sum(stat1)
            idle_delta = stat2[3] - stat1[3]
            if total_delta > 0:
                cpu_percent = round(100.0 * (1 - idle_delta / total_delta), 1)
    except Exception:
        pass
    # 内存信息
    mem = _get_memory_info()
    mem_percent = mem.get("usage_percent", 0.0)
    mem_used_mb = mem.get("used_mb", 0)
    mem_total_mb = mem.get("total_mb", 0)
    # 负载(1 分钟)
    load_1m = 0.0
    try:
        with open("/proc/loadavg", encoding="utf-8") as f:
            parts = f.read().split()
        if parts:
            load_1m = float(parts[0])
    except (IOError, OSError, ValueError, IndexError):
        pass
    # 磁盘 IO 速率(200ms 采样, 减少阻塞时间)
    disk_read_mb_s = 0.0
    disk_write_mb_s = 0.0
    try:
        io_rates = get_disk_io_rates(interval_ms=200)
        if "error" not in io_rates:
            disk_read_mb_s = io_rates.get("total_read_mb_s", 0.0)
            disk_write_mb_s = io_rates.get("total_write_mb_s", 0.0)
    except Exception:
        pass
    # 组装采样点
    sample = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ts_epoch": int(time.time()),
        "cpu_percent": cpu_percent,
        "mem_percent": mem_percent,
        "mem_used_mb": mem_used_mb,
        "mem_total_mb": mem_total_mb,
        "load_1m": load_1m,
        "disk_read_mb_s": disk_read_mb_s,
        "disk_write_mb_s": disk_write_mb_s,
    }
    # 追加到历史文件(JSON Lines)
    try:
        os.makedirs(os.path.dirname(_PERF_HISTORY_FILE), exist_ok=True)
        # 排他锁保护追加+轮转临界区: web 多线程与守护进程并发采样时,
        # 无锁会导致行交错(半行 JSON 解析失败)与轮转竞态(读-写回覆盖丢数据)
        from base_function import file_lock
        with file_lock(_PERF_HISTORY_FILE):
            with open(_PERF_HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(sample, ensure_ascii=False) + "\n")
            # 轮转: 超过保留条数则裁剪(保留最近 N 条)
            _rotate_perf_history()
    except (IOError, OSError):
        pass
    return sample


def _rotate_perf_history():
    """轮转性能历史文件(保留最近 _PERF_HISTORY_MAX 条, 防无限增长)。
    P1-4 优化: readlines() 前加大小防护(文件未轮转达 GB 级时全量加载 OOM),
    超限时用流式 deque 只读尾部 N 行(保持轮转语义但避免全量加载)。"""
    if not os.path.exists(_PERF_HISTORY_FILE):
        return
    try:
        from file_utils import check_file_size
        try:
            check_file_size(_PERF_HISTORY_FILE, max_size=50 * 1024 * 1024)  # 50MB
            with open(_PERF_HISTORY_FILE, encoding="utf-8") as f:
                lines = f.readlines()
        except ValueError:
            # 超限: 流式读尾部 N 行(deque 内存恒定)
            from collections import deque
            with open(_PERF_HISTORY_FILE, encoding="utf-8") as f:
                lines = list(deque(f, maxlen=_PERF_HISTORY_MAX))
        if len(lines) <= _PERF_HISTORY_MAX:
            return
        # 保留最近 N 条(原子写回)
        keep = lines[-_PERF_HISTORY_MAX:]
        tmp = _PERF_HISTORY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(keep)
        os.replace(tmp, _PERF_HISTORY_FILE)
    except (IOError, OSError):
        pass


def get_perf_history(hours=1, limit=200):
    """获取性能监控历史(最近 N 小时的采样点, 供趋势图展示)。

    参数:
      hours  最近小时数(默认 1 小时, 上限 72 小时防响应过大)
      limit  返回条数(默认 200, 上限 1000 防响应过大)
    返回 {samples: [{ts, cpu_percent, mem_percent, load_1m,
          disk_read_mb_s, disk_write_mb_s}], total, hours, oldest_ts, newest_ts}:
    按时间升序(最老在前, 供趋势图从左到右绘制)。
    """
    hours = max(1, min(int(hours or 1), 72))
    limit = max(1, min(int(limit or 200), 1000))
    samples = []
    if not os.path.exists(_PERF_HISTORY_FILE):
        return {"samples": [], "total": 0, "hours": hours,
                "message": "无性能历史数据, 先执行 collect_perf_sample 采集"}
    cutoff_epoch = int(time.time()) - hours * 3600
    try:
        with open(_PERF_HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    sample = json.loads(line)
                    if sample.get("ts_epoch", 0) >= cutoff_epoch:
                        samples.append(sample)
                except (json.JSONDecodeError, ValueError):
                    continue
    except (IOError, OSError):
        return {"samples": [], "total": 0, "hours": hours,
                "error": "读取性能历史文件失败"}
    # 按时间升序(最老在前) + 限制条数(取最近 limit 条)
    samples.sort(key=lambda s: s.get("ts_epoch", 0))
    if len(samples) > limit:
        samples = samples[-limit:]
    oldest_ts = samples[0]["ts"] if samples else ""
    newest_ts = samples[-1]["ts"] if samples else ""
    return {
        "samples": samples,
        "total": len(samples),
        "hours": hours,
        "oldest_ts": oldest_ts,
        "newest_ts": newest_ts,
    }


def get_perf_summary(hours=1):
    """获取性能历史统计摘要(最近 N 小时的平均/峰值, 运维趋势分析)。

    返回 {hours, samples_count, cpu: {avg, max, min}, memory: {avg, max, min},
          load: {avg, max}, disk_read: {avg, max}, disk_write: {avg, max}}:
    供前端性能趋势卡片展示(平均/峰值对比)。
    """
    history = get_perf_history(hours=hours, limit=1000)
    samples = history.get("samples", [])
    if not samples:
        return {"error": "无性能历史数据", "hours": hours, "samples_count": 0}
    # 统计各指标(平均/最大/最小)
    def _stats(values):
        if not values:
            return {"avg": 0, "max": 0, "min": 0}
        return {
            "avg": round(sum(values) / len(values), 1),
            "max": round(max(values), 1),
            "min": round(min(values), 1),
        }
    cpu_values = [s.get("cpu_percent", 0) for s in samples]
    mem_values = [s.get("mem_percent", 0) for s in samples]
    load_values = [s.get("load_1m", 0) for s in samples]
    disk_read_values = [s.get("disk_read_mb_s", 0) for s in samples]
    disk_write_values = [s.get("disk_write_mb_s", 0) for s in samples]
    return {
        "hours": hours,
        "samples_count": len(samples),
        "cpu": _stats(cpu_values),
        "memory": _stats(mem_values),
        "load": _stats(load_values),
        "disk_read": _stats(disk_read_values),
        "disk_write": _stats(disk_write_values),
        "oldest_ts": history.get("oldest_ts", ""),
        "newest_ts": history.get("newest_ts", ""),
    }


def clear_perf_history():
    """清空性能监控历史(重置采集, 高危操作记录审计日志)。

    返回 (success, message)。
    """
    try:
        if os.path.exists(_PERF_HISTORY_FILE):
            os.remove(_PERF_HISTORY_FILE)
        # 记录审计日志(高危操作)
        try:
            import audit_log
            audit_log.record("clear_perf_history", 0, "success",
                             detail="性能历史已清空")
        except Exception:
            pass
        return True, "性能监控历史已清空"
    except (IOError, OSError) as e:
        return False, "清空性能历史失败: %s" % e


# ---------------- 告警通知管理 ----------------

# 告警配置存储(通知渠道/告警规则/告警历史)
_ALERT_CONFIG_FILE = os.path.join(CONFIG_DIR, "alert_config.json")
_ALERT_HISTORY_FILE = os.path.join(LOG_DIR, "alert_history.jsonl")
_ALERT_HISTORY_MAX = 500

# 默认告警配置(通知渠道与告警规则)
# 告警级别优先级(0.1.1-12 渠道级别路由): 数值越大越严重。
# 渠道可配 min_level, 告警级别低于该阈值的跳过该渠道(如 critical 走
# webhook 立即通知, medium 以下只走企业微信汇总); 默认 low=全部接收。
_ALERT_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

DEFAULT_ALERT_CONFIG = {
    "channels": {
        "wecom": {
            "enabled": False,
            "webhook_keys": [],  # 企业微信机器人 webhook key 列表
            "min_level": "low",  # 最低接收级别(low/medium/high/critical, 默认全收)
            "description": "企业微信机器人通知",
        },
        "webhook": {
            "enabled": False,
            "url": "",  # 自定义 webhook URL(POST JSON)
            "min_level": "low",
            "description": "自定义 webhook 通知",
        },
        "script": {
            "enabled": False,
            "path": "",  # 自定义通知脚本路径(接收 JSON 参数)
            "min_level": "low",
            "description": "自定义脚本通知",
        },
    },
    "rules": {
        "fix_failed": {"enabled": True, "level": "high", "description": "加固失败时告警"},
        "check_failed_high": {"enabled": True, "level": "medium", "description": "高危项检测未通过时告警"},
        "integrity_change": {"enabled": True, "level": "critical", "description": "文件完整性变更时告警(critical)"},
        "cert_expiring": {"enabled": True, "level": "high", "description": "证书即将到期时告警(30 天内)"},
        "security_update": {"enabled": True, "level": "medium", "description": "有安全更新时告警"},
        "disk_full": {"enabled": True, "level": "high", "description": "磁盘使用率超 90% 时告警"},
        "inode_full": {"enabled": True, "level": "high", "description": "inode 使用率超 90% 时告警(0.1.1-12)"},
        "cpu_high": {"enabled": True, "level": "medium", "description": "CPU 使用率持续超阈值时告警(0.1.1-12)"},
        "mem_high": {"enabled": True, "level": "medium", "description": "内存使用率超阈值时告警(0.1.1-12)"},
        "service_failed": {"enabled": True, "level": "high", "description": "关键服务失败时告警"},
        "snapshot_change": {"enabled": True, "level": "high", "description": "快照删除/还原时告警(高危操作, 0.1.1-12)"},
        "user_change": {"enabled": True, "level": "high", "description": "用户删除时告警(高危操作, 0.1.1-12)"},
        "terminal_danger": {"enabled": True, "level": "high", "description": "终端危险命令被拦截时告警(0.1.1-12)"},
        "rule_toggled": {"enabled": True, "level": "medium", "description": "告警规则被禁用/启用时告警(0.1.1-12)"},
    },
}


def _load_alert_config():
    """加载告警配置(通知渠道与告警规则)。返回配置 dict(缺省用默认值)。

    软依赖增强(PyYAML): 支持 YAML 配置文件(便于人读/注释), 优先级
    alert_config.yaml > alert_config.yml > alert_config.json;
    未装 PyYAML 或无 YAML 文件时回退 JSON(向后兼容现有配置)。
    """
    # 按优先级探测配置文件(YAML 优先, JSON 兜底)
    candidates = (
        _ALERT_CONFIG_FILE.replace(".json", ".yaml"),
        _ALERT_CONFIG_FILE.replace(".json", ".yml"),
        _ALERT_CONFIG_FILE,
    )
    config_file = None
    for path in candidates:
        if os.path.exists(path):
            config_file = path
            break
    if not config_file:
        return json.loads(json.dumps(DEFAULT_ALERT_CONFIG))  # 深拷贝默认值
    try:
        data = None
        # YAML 文件需 PyYAML; JSON 文件直接 json.load
        if config_file.endswith((".yaml", ".yml")):
            from compat_layer import get_yaml
            yaml = get_yaml()
            if yaml is not None:
                with open(config_file, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
            else:
                # YAML 文件存在但 PyYAML 未装: 降级尝试 JSON(YAML 是 JSON 超集)
                with open(config_file, encoding="utf-8") as f:
                    data = json.load(f)
        else:
            with open(config_file, encoding="utf-8") as f:
                data = json.load(f)
        if not isinstance(data, dict):
            return json.loads(json.dumps(DEFAULT_ALERT_CONFIG))
        # 深合并默认值(新增字段用默认)
        config = json.loads(json.dumps(DEFAULT_ALERT_CONFIG))
        for section in ("channels", "rules"):
            if section in data:
                for key, val in data[section].items():
                    if key in config[section]:
                        if isinstance(val, dict):
                            config[section][key].update(val)
                        else:
                            config[section][key] = val
                    else:
                        config[section][key] = val
        # 顶层标量键合并(0.1.1-12 缺陷修复): 此前只合并 channels/rules 两个 section,
        # 导致 maintenance_until / 全局 cooldown_seconds 等顶层键在保存后重新加载时被静默丢弃
        # (冷却/维护窗口配置无法持久化的根因)。保留顶层标量(int/float/str/bool/None),
        # 拒绝嵌套 dict/list(防未知结构注入, 嵌套配置仍走 channels/rules 合并通道)。
        for key, val in data.items():
            if key in ("channels", "rules"):
                continue
            if isinstance(val, (dict, list)):
                continue
            config[key] = val
        return config
    except (json.JSONDecodeError, IOError, OSError, ValueError):
        return json.loads(json.dumps(DEFAULT_ALERT_CONFIG))


_ALERT_CONFIG_HISTORY_FILE = _ALERT_CONFIG_FILE.replace(".json", "") + "_history.jsonl"
_ALERT_CONFIG_HISTORY_MAX = 200  # 变更历史保留最近 200 条(轮转)

def _diff_alert_config(old, new, prefix=""):
    """计算两个告警配置的字段级差异(0.1.1-12 配置变更历史)。

    返回 [(path, old_val, new_val)] 列表, path 如 "channels.webhook.enabled"。
    只比较多层 dict 的叶子值(标量/list), 忽略新增 _meta 类辅助键。
    """
    diffs = []
    keys = set(old.keys()) | set(new.keys())
    for key in sorted(keys):
        path = "%s.%s" % (prefix, key) if prefix else key
        ov = old.get(key)
        nv = new.get(key)
        if isinstance(ov, dict) and isinstance(nv, dict):
            diffs.extend(_diff_alert_config(ov, nv, path))
        elif ov != nv:
            # 大值(如 webhook_keys 列表)截断展示, 防历史记录臃肿
            def _trunc(v):
                s = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
                return s[:60] + "..." if len(s) > 60 else s
            diffs.append((path, _trunc(ov), _trunc(nv)))
    return diffs


def _record_alert_config_change(old_config, new_config, operator=""):
    """记录告警配置变更历史(0.1.1-12 功能拓展, JSONL 追加, 失败不阻断保存)。

    字段级 diff(谁改了什么), 供运维追溯"上次谁把 webhook URL 改错了"。
    轮转保留最近 200 条(防长期运行无限增长)。
    """
    try:
        diffs = _diff_alert_config(old_config, new_config)
        if not diffs:
            return  # 无实际变更不记录
        if not operator:
            try:
                import getpass
                operator = getpass.getuser()
            except Exception:
                operator = "?"
        record = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts_epoch": int(time.time()),
            "operator": operator,
            "changes": [{"path": p, "old": o, "new": n} for p, o, n in diffs],
            "change_count": len(diffs),
        }
        os.makedirs(os.path.dirname(_ALERT_CONFIG_HISTORY_FILE), exist_ok=True)
        from base_function import file_lock
        with file_lock(_ALERT_CONFIG_HISTORY_FILE):
            with open(_ALERT_CONFIG_HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            # 轮转(保留最近 200 条, 原子写回)
            try:
                with open(_ALERT_CONFIG_HISTORY_FILE, encoding="utf-8") as f:
                    lines = f.readlines()
                if len(lines) > _ALERT_CONFIG_HISTORY_MAX:
                    tmp = _ALERT_CONFIG_HISTORY_FILE + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.writelines(lines[-_ALERT_CONFIG_HISTORY_MAX:])
                    os.replace(tmp, _ALERT_CONFIG_HISTORY_FILE)
            except (IOError, OSError):
                pass  # 轮转失败不阻断(历史已追加)
    except Exception:
        pass  # 历史记录失败绝不阻断配置保存(可用性优先)


def get_alert_config_history(limit=50):
    """查询告警配置变更历史(0.1.1-12 功能拓展, 最近 N 条按时间倒序)。

    返回 {history: [{ts, operator, changes: [{path, old, new}], change_count}],
          total}。历史缺失返回空列表(软降级)。
    """
    limit = max(1, min(int(limit or 50), 200))
    history = []
    if not os.path.exists(_ALERT_CONFIG_HISTORY_FILE):
        return {"history": [], "total": 0}
    try:
        with open(_ALERT_CONFIG_HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    history.append(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    continue
    except (IOError, OSError):
        return {"history": [], "total": 0, "error": "读取配置变更历史失败"}
    # 倒序取最新(按文件追加顺序反转, 不依赖 ts_epoch 排序——
    # 同秒内多次变更 ts_epoch 相同, sort 无法区分先后顺序)
    history.reverse()
    return {"history": history[:limit], "total": len(history)}


def _save_alert_config(config):
    """保存告警配置(原子写, 权限 600, 写入前自动备份 .bak)。返回 (success, message)。

    备份机制(0.1.1-11 功能优化): 写入前把当前配置复制为 .bak,
    改错配置导致告警失联(如 webhook URL 改错)可用 restore_alert_config_backup 一键回滚。
    变更历史(0.1.1-12 功能拓展): 保存成功后记录字段级 diff 到变更历史。
    """
    try:
        # 变更前快照(0.1.1-12 配置变更历史): 读当前生效配置供 diff;
        # 读失败(首次保存)用空 dict, diff 会把全部字段记为新增
        try:
            old_config_snapshot = _load_alert_config()
        except Exception:
            old_config_snapshot = {}
        os.makedirs(os.path.dirname(_ALERT_CONFIG_FILE), exist_ok=True)
        # 写入前备份当前配置(0.1.1-11 功能优化)
        if os.path.exists(_ALERT_CONFIG_FILE):
            try:
                import shutil
                shutil.copy2(_ALERT_CONFIG_FILE, _ALERT_CONFIG_FILE + ".bak")
            except OSError:
                pass  # 备份失败不阻塞保存(告警配置可用性优先)
        tmp = _ALERT_CONFIG_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _ALERT_CONFIG_FILE)
        os.chmod(_ALERT_CONFIG_FILE, 0o600)
        # 变更历史(0.1.1-12 功能拓展): 保存成功后记录字段级 diff(失败不阻断)
        try:
            _record_alert_config_change(old_config_snapshot, config)
        except Exception:
            pass
        return True, "告警配置已保存"
    except (IOError, OSError) as e:
        return False, "保存告警配置失败: %s" % e


def restore_alert_config_backup():
    """恢复告警配置的上次备份(.bak 文件)。

    返回 (success, message)。用于改错告警渠道配置(webhook URL/脚本路径改错
    导致告警失联)后一键回滚到上次修改前的状态。高危操作记录审计日志。
    """
    bak = _ALERT_CONFIG_FILE + ".bak"
    if not os.path.exists(bak):
        return False, "无备份文件(%s), 无法恢复(备份在首次保存配置时自动创建)" % bak
    try:
        import shutil
        shutil.copy2(bak, _ALERT_CONFIG_FILE)
        os.chmod(_ALERT_CONFIG_FILE, 0o600)
        # 审计日志
        try:
            import audit_log
            audit_log.record("restore_alert_config", 0, "success",
                             detail="恢复告警配置上次备份")
        except Exception:
            pass
        return True, "告警配置已恢复到上次备份"
    except (IOError, OSError) as e:
        return False, "恢复备份失败: %s" % e


def export_alert_config():
    """导出告警配置为 JSON 字符串(多机同步/备份, 0.1.1-12 功能拓展)。

    返回 (success, json_str_or_error)。导出内容 = 当前生效配置(深合并默认后),
    附 _meta 元信息(版本/导出时间/主机名)便于追溯; 不含冷却/维护等运行时状态。
    """
    try:
        config = _load_alert_config()
        import platform
        payload = {
            "_meta": {
                "type": "security-baseline-alert-config",
                "version": 1,
                "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "hostname": platform.node(),
            },
            "channels": config.get("channels", {}),
            "rules": config.get("rules", {}),
        }
        # 顶层标量键(如 maintenance_until/cooldown_seconds)一并导出(运行时态的除外)
        for k, v in config.items():
            if k in ("channels", "rules"):
                continue
            if isinstance(v, (int, float, str, bool)) or v is None:
                payload[k] = v
        return True, json.dumps(payload, ensure_ascii=False, indent=2)
    except Exception as e:
        return False, "导出告警配置失败: %s" % e


def import_alert_config(json_str):
    """从 JSON 字符串导入告警配置(多机同步/还原, 0.1.1-12 功能拓展)。

    安全校验(防导入恶意/损坏配置导致告警失联):
      1. 必须是合法 JSON 且为 dict;
      2. channels/rules 必须是 dict, 渠道名/规则名限已知集合;
      3. 渠道字段走与 update_alert_channel 相同的白名单 + 启用时格式校验;
      4. 规则仅允许 enabled/level/cooldown_seconds 字段, level 限枚举值;
      5. 导入前自动备份(.bak), 失败可用 restore_alert_config_backup 回滚。
    返回 (success, message)。高危操作记录审计日志。
    """
    try:
        data = json.loads(json_str)
    except (json.JSONDecodeError, ValueError) as e:
        return False, "导入内容不是合法 JSON: %s" % e
    if not isinstance(data, dict):
        return False, "导入内容必须是 JSON 对象"
    # 兼容两种格式: 带 _meta 包装(export 产出) 或 纯 channels/rules 对象
    channels = data.get("channels")
    rules = data.get("rules")
    if channels is None and rules is None:
        return False, "导入内容缺少 channels/rules 字段(不是有效的告警配置导出)"
    if channels is not None and not isinstance(channels, dict):
        return False, "channels 必须是对象"
    if rules is not None and not isinstance(rules, dict):
        return False, "rules 必须是对象"

    config = _load_alert_config()
    changed = []  # 记录实际变更项(审计详情)

    # 导入渠道配置(白名单字段 + 启用格式校验, 与 update_alert_channel 一致)
    if channels:
        valid_channels = ("wecom", "webhook", "script")
        allowed_fields = {
            "wecom": ("enabled", "webhook_keys"),
            "webhook": ("enabled", "url"),
            "script": ("enabled", "path"),
        }
        for ch, settings in channels.items():
            if ch not in valid_channels:
                return False, "非法通知渠道: %s(支持 %s)" % (ch, "/".join(valid_channels))
            if not isinstance(settings, dict):
                return False, "渠道 %s 配置必须是对象" % ch
            if ch not in config["channels"]:
                config["channels"][ch] = dict(DEFAULT_ALERT_CONFIG["channels"].get(ch, {}))
            # 启用时格式校验(防导入坏 URL 导致告警失联)
            merged = dict(config["channels"][ch])
            for key, val in settings.items():
                if key in allowed_fields.get(ch, ()):
                    merged[key] = val
            if merged.get("enabled"):
                valid, verr = _validate_alert_channel_config(ch, merged, config["channels"][ch])
                if not valid:
                    return False, "渠道 %s 配置格式错误: %s" % (ch, verr)
            for key, val in settings.items():
                if key in allowed_fields.get(ch, ()):
                    config["channels"][ch][key] = val
            changed.append("渠道:%s" % ch)

    # 导入规则配置(字段白名单 + level 枚举校验)
    if rules:
        valid_levels = ("critical", "high", "medium", "low")
        for name, rule in rules.items():
            if name not in config["rules"]:
                return False, "非法告警规则: %s" % name
            if not isinstance(rule, dict):
                return False, "规则 %s 配置必须是对象" % name
            if "enabled" in rule:
                config["rules"][name]["enabled"] = bool(rule["enabled"])
            if "level" in rule:
                if rule["level"] not in valid_levels:
                    return False, "规则 %s 非法级别: %s(支持 %s)" % (
                        name, rule["level"], "/".join(valid_levels))
                config["rules"][name]["level"] = rule["level"]
            if "cooldown_seconds" in rule:
                try:
                    cd = int(rule["cooldown_seconds"])
                    config["rules"][name]["cooldown_seconds"] = max(0, min(cd, 86400))
                except (TypeError, ValueError):
                    return False, "规则 %s 冷却秒数非法: %r" % (name, rule["cooldown_seconds"])
            changed.append("规则:%s" % name)

    ok, msg = _save_alert_config(config)
    if not ok:
        return False, msg
    # 审计日志(高危操作, 记录变更项与来源主机)
    try:
        import audit_log
        meta_host = ""
        if isinstance(data.get("_meta"), dict):
            meta_host = "(来源主机: %s)" % data["_meta"].get("hostname", "?")
        audit_log.record("import_alert_config", 0, "success",
                         detail="导入告警配置%s, 变更: %s" % (meta_host, ", ".join(changed) or "无"))
    except Exception:
        pass
    return True, "告警配置导入成功(变更 %d 项: %s), 已自动备份" % (
        len(changed), ", ".join(changed) or "无")


def _ssrf_blocked_host(url):
    """检测 URL 是否指向云元数据端点(SSRF 主要危害源)。

    返回拦截原因字符串, 不拦截返回 None。
    拦截目标:
      - 169.254.169.254 (AWS/阿里云/腾讯云等云元数据, link-local)
      - 169.254.170.2   (AWS ECS 任务元数据)
      - fd00:ec2::254   (AWS IPv6 元数据)
      - metadata.google.internal / 169.254.169.254 (GCP)
    注意: 不拦截 RFC1918 内网(10/172.16/192.168/127.x)——内网告警平台
    (如内部 webhook/企业微信代理)是正常用途, 拦截会误伤。
    """
    from urllib.parse import urlparse
    try:
        host = (urlparse(url).hostname or "").lower().strip()
    except Exception:
        return "URL 解析失败"
    if not host:
        return "URL 缺少主机名"
    # 去掉 IPv6 方括号(urlparse hostname 已去, 防御性处理)
    host = host.strip("[]")
    blocked_hosts = (
        "169.254.169.254",   # AWS/阿里云/腾讯云/华为云等通用元数据
        "169.254.170.2",     # AWS ECS 任务元数据
        "fd00:ec2::254",     # AWS IPv6 元数据
        "metadata.google.internal",  # GCP 元数据
        "metadata.goog",     # GCP 元数据别名
        "100.100.100.200",   # 阿里云元数据备用
    )
    for bh in blocked_hosts:
        if host == bh:
            return host
    # link-local 169.254.0.0/16 整段(元数据服务所在段, 正常服务几乎不用)
    if host.startswith("169.254."):
        return host + "(link-local 元数据段)"
    return None


def _validate_alert_channel_config(channel, settings, current_cfg):
    """校验告警渠道配置格式(0.1.1-11 功能优化)。

    参数:
      channel      渠道名(wecom/webhook/script)
      settings     本次要更新的字段
      current_cfg  当前渠道配置(合并 settings 前的值, 用于校验最终生效值)
    返回 (valid, error_msg): valid=False 时 error_msg 为具体格式错误原因。
    仅在启用渠道时调用(禁用时配置格式可任意, 不影响告警发送)。
    """
    import re
    # 合并 settings 到 current_cfg 得最终生效值
    final = dict(current_cfg)
    final.update(settings)
    if channel == "webhook":
        url = str(final.get("url", "")).strip()
        if not url:
            return False, "webhook URL 为空(启用 webhook 必须配置 URL)"
        if not re.match(r'^https?://', url):
            return False, "webhook URL 必须以 http:// 或 https:// 开头: %s" % url[:50]
        if len(url) > 2048:
            return False, "webhook URL 过长(最大 2048 字符)"
        # SSRF 防护: 拦截云元数据端点(SSRF 主要危害源: 窃取 IAM 临时凭据/
        # 实例元数据); 内网 webhook 是告警推送的正常用途不拦截
        ssrf_blocked = _ssrf_blocked_host(url)
        if ssrf_blocked:
            return False, "webhook URL 指向云元数据端点(SSRF 风险): %s" % ssrf_blocked
    elif channel == "script":
        path = str(final.get("path", "")).strip()
        if not path:
            return False, "脚本路径为空(启用 script 必须配置脚本路径)"
        if not path.startswith("/"):
            return False, "脚本路径必须是绝对路径(以 / 开头): %s" % path[:50]
        if ".." in path:
            return False, "脚本路径含路径穿越(..): %s" % path[:50]
    elif channel == "wecom":
        keys = final.get("webhook_keys", [])
        if not isinstance(keys, list) or len(keys) == 0:
            return False, "企业微信 webhook_keys 为空(启用 wecom 必须至少配置 1 个 key)"
        # 校验每个 key 非空且格式合理(企业微信 key 是 hex 字符串)
        for k in keys:
            ks = str(k).strip()
            if not ks:
                return False, "webhook_keys 含空 key"
            if len(ks) < 8:
                return False, "webhook key 过短(应为企业微信机器人的完整 key): %s" % ks[:20]
    return True, ""


def get_alert_config():
    """获取当前告警配置(通知渠道与告警规则, 供前端展示)。

    返回 {channels: {wecom: {enabled, webhook_keys}, webhook: {enabled, url},
          script: {enabled, path}}, rules: {rule_name: {enabled, level, description}}}。
    """
    return _load_alert_config()


def set_maintenance_window(duration_minutes):
    """开启告警维护窗口(0.1.1-12 功能拓展): 指定分钟数内抑制所有告警发送(仅记录历史)。

    参数 duration_minutes: 维护时长(分钟), 1~1440(24h)。传 0 表示立即关闭维护窗口。
    返回 (success, message, until_ts)。until_ts 为维护截止 Unix 时间戳(0=已关闭)。
    运维变更/批量加固前开启, 防预期内告警风暴; 到期自动失效(无需手动关)。
    """
    config = _load_alert_config()
    try:
        mins = int(duration_minutes)
    except (TypeError, ValueError):
        return False, "维护时长必须是整数分钟", 0
    mins = max(0, min(mins, 1440))
    until_ts = int(time.time()) + mins * 60 if mins > 0 else 0
    config["maintenance_until"] = until_ts
    ok, msg = _save_alert_config(config)
    if not ok:
        return False, msg, 0
    try:
        import audit_log
        if until_ts > 0:
            audit_log.record("set_maintenance_window", 0, "success",
                             detail="维护窗口 %d 分钟(至 %s)" % (
                                 mins, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until_ts))))
        else:
            audit_log.record("set_maintenance_window", 0, "success", detail="关闭维护窗口")
    except Exception:
        pass
    if until_ts > 0:
        return True, "维护窗口已开启: %d 分钟内抑制告警发送(至 %s)" % (
            mins, time.strftime("%H:%M:%S", time.localtime(until_ts))), until_ts
    return True, "维护窗口已关闭, 告警恢复正常发送", 0


def silence_alert_rule(rule_name, duration_minutes):
    """静默指定告警规则(0.1.1-12 功能拓展): 指定分钟数内抑制该规则的发送(仅记录历史)。

    参数 rule_name: 规则名(须在 DEFAULT_ALERT_CONFIG["rules"] 中);
    参数 duration_minutes: 静默时长(分钟), 1~10080(7 天)。传 0 表示立即取消静默。
    返回 (success, message, until_ts)。until_ts 为静默截止 Unix 时间戳(0=已取消)。

    与维护窗口(抑制全部规则)和规则禁用(永久关闭)互补: 用于单条规则误报/
    已知晓时降噪(如磁盘满已介入处理中, 不想再每小时收一次)。到期自动恢复。
    """
    if rule_name not in DEFAULT_ALERT_CONFIG["rules"]:
        return False, "非法告警规则: %s(支持 %s)" % (
            rule_name, "/".join(DEFAULT_ALERT_CONFIG["rules"].keys())), 0
    try:
        mins = int(duration_minutes)
    except (TypeError, ValueError):
        return False, "静默时长必须是整数分钟", 0
    mins = max(0, min(mins, 10080))
    until_ts = int(time.time()) + mins * 60 if mins > 0 else 0
    config = _load_alert_config()
    config["rules"].setdefault(rule_name, dict(DEFAULT_ALERT_CONFIG["rules"][rule_name]))
    if until_ts > 0:
        config["rules"][rule_name]["silenced_until"] = until_ts
    else:
        config["rules"][rule_name].pop("silenced_until", None)
    ok, msg = _save_alert_config(config)
    if not ok:
        return False, msg, 0
    try:
        import audit_log
        if until_ts > 0:
            audit_log.record("silence_alert_rule", 0, "success",
                             detail="静默规则 %s %d 分钟(至 %s)" % (
                                 rule_name, mins,
                                 time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until_ts))))
        else:
            audit_log.record("silence_alert_rule", 0, "success",
                             detail="取消规则 %s 静默" % rule_name)
    except Exception:
        pass
    if until_ts > 0:
        return True, "规则 %s 已静默 %d 分钟(至 %s)" % (
            rule_name, mins, time.strftime("%H:%M:%S", time.localtime(until_ts))), until_ts
    return True, "规则 %s 静默已取消, 恢复正常告警" % rule_name, 0


def get_alert_silence_status(rule_name=None):
    """查询告警规则静默状态(0.1.1-12 功能拓展)。

    参数 rule_name: 指定规则名时只查该规则; None 时返回所有规则中的静默清单。
    返回 {silenced: [{rule, until, until_str, remaining_seconds}]}。
    过期自动视为未激活(惰性失效, 无需清理任务)。
    """
    config = _load_alert_config()
    now_ts = int(time.time())
    items = []
    for name, rule in config.get("rules", {}).items():
        if rule_name is not None and name != rule_name:
            continue
        if not isinstance(rule, dict):
            continue
        until_ts = rule.get("silenced_until") or 0
        try:
            until_ts = int(until_ts)
        except (TypeError, ValueError):
            continue
        if until_ts > now_ts:
            items.append({
                "rule": name,
                "until": until_ts,
                "until_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until_ts)),
                "remaining_seconds": until_ts - now_ts,
            })
    return {"silenced": items, "count": len(items)}


def get_maintenance_status():
    """查询当前维护窗口状态(0.1.1-12 功能拓展)。

    返回 {active: bool, until: int(时间戳), remaining_seconds: int, until_str: str}。
    过期自动视为未激活(惰性失效, 无需清理任务)。
    """
    config = _load_alert_config()
    until_ts = config.get("maintenance_until") or 0
    try:
        until_ts = int(until_ts)
    except (TypeError, ValueError):
        until_ts = 0
    now_ts = int(time.time())
    active = until_ts > now_ts
    remaining = (until_ts - now_ts) if active else 0
    return {
        "active": active,
        "until": until_ts if active else 0,
        "remaining_seconds": remaining,
        "until_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until_ts)) if active else "",
    }


def update_alert_channel(channel, settings):
    """更新通知渠道配置(wecom/webhook/script, 高危操作记录审计日志)。

    参数:
      channel   渠道名: wecom / webhook / script
      settings  配置字段 dict(如 {"enabled": True, "webhook_keys": ["key1"]})
    返回 (success, message)。
    """
    if channel not in ("wecom", "webhook", "script"):
        return False, "非法通知渠道: %s(支持 wecom/webhook/script)" % channel
    config = _load_alert_config()
    if channel not in config["channels"]:
        config["channels"][channel] = dict(DEFAULT_ALERT_CONFIG["channels"].get(channel, {}))
    # 更新字段(仅允许已知字段, 防注入)
    allowed_fields = {
        "wecom": ("enabled", "webhook_keys", "min_level"),
        "webhook": ("enabled", "url", "min_level"),
        "script": ("enabled", "path", "min_level"),
    }
    # min_level 合法性校验(0.1.1-12 渠道级别路由): 只接受 low/medium/high/critical,
    # 非法值直接拒绝(防配置错误静默丢告警——路由逻辑遇到非法值是降级全收,
    # 但这里写入时严格校验更不易出错)。
    if "min_level" in settings:
        ml = settings["min_level"]
        if not isinstance(ml, str) or ml.lower() not in _ALERT_LEVEL_RANK:
            return False, "非法 min_level: %r(支持 low/medium/high/critical)" % (ml,)
        settings = dict(settings)
        settings["min_level"] = ml.lower()
    # 格式验证(0.1.1-11 功能优化): 启用前校验配置格式, 防改错导致告警失联
    # (webhook URL 必须是 http(s), 脚本路径必须是绝对路径, wecom key 必须非空)
    if settings.get("enabled"):
        valid, verr = _validate_alert_channel_config(channel, settings, config["channels"][channel])
        if not valid:
            return False, "配置格式错误: %s" % verr
    for key, val in settings.items():
        if key in allowed_fields.get(channel, ()):
            config["channels"][channel][key] = val
    ok, msg = _save_alert_config(config)
    if ok:
        # 记录审计日志(高危操作)
        try:
            import audit_log
            audit_log.record("update_alert_channel", 0, "success",
                             detail="渠道: %s, 启用: %s" % (channel, settings.get("enabled", "?")))
        except Exception:
            pass
        return True, "通知渠道 '%s' 配置已更新" % channel
    return False, msg


def update_alert_rule(rule_name, settings):
    """更新告警规则配置(启用/级别, 高危操作记录审计日志)。

    参数:
      rule_name  规则名(如 fix_failed / integrity_change / cert_expiring)
      settings   配置字段 dict(如 {"enabled": True, "level": "high"})
    返回 (success, message)。
    """
    config = _load_alert_config()
    if rule_name not in config["rules"]:
        return False, "告警规则不存在: %s(支持 %s)" % (rule_name, "/".join(config["rules"].keys()))
    # 更新字段(仅允许 enabled/level/cooldown_seconds, 防注入)
    # 规则启停告警(0.1.1-12 功能拓展): 记录变更前状态, 保存后若启停变化则告警
    _prev_enabled = config["rules"][rule_name].get("enabled")
    _enabled_changed = False
    if "enabled" in settings:
        new_enabled = bool(settings["enabled"])
        _enabled_changed = (new_enabled != _prev_enabled)
        config["rules"][rule_name]["enabled"] = new_enabled
    if "level" in settings and settings["level"] in ("critical", "high", "medium", "low"):
        config["rules"][rule_name]["level"] = settings["level"]
    # 冷却秒数(0.1.1-12): 类型守卫 bool 先于 int + 范围钳制 0~86400
    if "cooldown_seconds" in settings:
        cd = settings["cooldown_seconds"]
        if isinstance(cd, bool) or not isinstance(cd, int):
            try:
                cd = int(cd)
            except (TypeError, ValueError):
                cd = 0
        config["rules"][rule_name]["cooldown_seconds"] = max(0, min(cd, 86400))
    # 升级阈值(0.1.1-12 升级策略): 连续触发 N 次升一级, 0=禁用升级;
    # 类型守卫同冷却, 范围钳制 0~100(防误配置为 1 导致每次触发都升级)
    if "escalate_after" in settings:
        ea = settings["escalate_after"]
        if isinstance(ea, bool) or not isinstance(ea, int):
            try:
                ea = int(ea)
            except (TypeError, ValueError):
                ea = 3
        if ea == 1:
            ea = 2  # 1 会导致每次都升级, 等同无基础级别, 强制最小 2
        config["rules"][rule_name]["escalate_after"] = max(0, min(ea, 100))
    ok, msg = _save_alert_config(config)
    if ok:
        try:
            import audit_log
            audit_log.record("update_alert_rule", 0, "success",
                             detail="规则: %s, 启用: %s" % (rule_name, settings.get("enabled", "?")))
        except Exception:
            pass
        # 规则启停告警(0.1.1-12 功能拓展): 禁用关键告警规则是弱化防御的高危操作,
        # 立即通知运维; 仅启停变化时告警(级别/冷却/升级调整不告警, 防刷屏);
        # 告警失败不阻断配置保存; rule_toggled 自身被静默/禁用时自然跳过
        if _enabled_changed:
            try:
                action = "启用" if settings["enabled"] else "禁用"
                trigger_alert("rule_toggled",
                              "告警规则已%s: %s" % (action, rule_name),
                              "告警规则 %s 已被%s。\n\n%s" % (
                                  rule_name, action,
                                  "该规则的告警将不再发送(仅记录历史), 相关风险可能无法及时通知。若非本人操作请立即排查。" if not settings["enabled"]
                                  else "该规则的告警恢复发送。"),
                              source="rule")
            except Exception:
                pass
        return True, "告警规则 '%s' 配置已更新" % rule_name
    return False, msg


def _record_alert_history(level, title, message, source="", sent=False, channels=None,
                          detail=""):
    """记录告警历史(JSON Lines 追加, 供告警历史查询)。

    返回 (success, message)。level: critical/high/medium/low。
    detail 为可选补充信息(如冷却跳过原因/恢复说明, 0.1.1-12 起支持)。
    """
    record = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ts_epoch": int(time.time()),
        "level": level,
        "title": title,
        "message": message,
        "source": source,
        "sent": sent,
        "channels": channels or [],
    }
    if detail:
        record["detail"] = detail
    try:
        os.makedirs(os.path.dirname(_ALERT_HISTORY_FILE), exist_ok=True)
        # 排他锁保护追加+轮转临界区(与 perf_history 同款并发防护)
        from base_function import file_lock
        with file_lock(_ALERT_HISTORY_FILE):
            with open(_ALERT_HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
            # 轮转(保留最近 N 条)
            _rotate_alert_history()
        return True, "告警历史已记录"
    except (IOError, OSError) as e:
        return False, "记录告警历史失败: %s" % e


def _rotate_alert_history():
    """轮转告警历史文件(保留最近 _ALERT_HISTORY_MAX 条, 防无限增长)。
    P1-4 优化: readlines() 前加大小防护(文件未轮转达 GB 级时全量加载 OOM),
    超限时用流式 deque 只读尾部 N 行(保持轮转语义但避免全量加载)。"""
    if not os.path.exists(_ALERT_HISTORY_FILE):
        return
    try:
        from file_utils import check_file_size
        try:
            check_file_size(_ALERT_HISTORY_FILE, max_size=50 * 1024 * 1024)  # 50MB
            with open(_ALERT_HISTORY_FILE, encoding="utf-8") as f:
                lines = f.readlines()
        except ValueError:
            # 超限: 流式读尾部 N 行(deque 内存恒定)
            from collections import deque
            with open(_ALERT_HISTORY_FILE, encoding="utf-8") as f:
                lines = list(deque(f, maxlen=_ALERT_HISTORY_MAX))
        if len(lines) <= _ALERT_HISTORY_MAX:
            return
        keep = lines[-_ALERT_HISTORY_MAX:]
        tmp = _ALERT_HISTORY_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(keep)
        os.replace(tmp, _ALERT_HISTORY_FILE)
    except (IOError, OSError):
        pass


def get_alert_history(limit=100, level=None, source=None):
    """获取告警历史(最近 N 条, 按时间倒序最新在前)。

    参数:
      limit  返回条数(默认 100, 上限 500 防响应过大)
      level  按级别过滤(critical/high/medium/low, 可选)
      source 按来源过滤(disk/inode/cpu/mem/cert/update/integrity/service 等, 可选,
             0.1.1-12 功能拓展——排查某类告警时不必翻全量; 与 level 可叠加)
    返回 {history: [{ts, level, title, message, source, sent, channels}],
          total, level_count: {critical, high, medium, low}, sources}。
    sources 为历史中出现过的全部来源列表(供前端筛选项动态生成)。
    """
    limit = max(1, min(int(limit or 100), 500))
    history = []
    level_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    sources = set()
    if not os.path.exists(_ALERT_HISTORY_FILE):
        return {"history": [], "total": 0, "level_count": level_count,
                "sources": [], "message": "无告警历史数据"}
    try:
        with open(_ALERT_HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    lv = record.get("level", "low")
                    src = record.get("source") or ""
                    if src:
                        sources.add(src)
                    if lv in level_count:
                        level_count[lv] += 1
                    if level and lv != level:
                        continue
                    if source and src != source:
                        continue
                    history.append(record)
                except (json.JSONDecodeError, ValueError):
                    continue
    except (IOError, OSError):
        return {"history": [], "total": 0, "level_count": level_count,
                "sources": [], "error": "读取告警历史失败"}
    # 按时间倒序(最新在前) + 限制条数
    history.sort(key=lambda r: r.get("ts_epoch", 0), reverse=True)
    history = history[:limit]
    return {
        "history": history,
        "total": len(history),
        "level_count": level_count,
        "sources": sorted(sources),
    }


def get_alert_stats(hours=24):
    """告警统计看板数据(0.1.1-12 功能拓展): 时间窗内告警态势聚合。

    参数 hours: 统计时间窗(小时, 默认 24, 1~720 钳制)。
    返回 {hours, since, since_str, total, by_level, by_source, by_rule,
          sent, suppressed, send_rate, top_rules, hourly: [24 桶计数]}。
    纯读取聚合(不修改历史), 历史缺失返回全零结构(软降级)。
    by_rule 从历史记录 detail/title 无法精确还原规则名——历史记录本身不存
    rule 字段, 用 source 近似(source 是规则触发时传入的来源标识)。
    """
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        hours = 24
    hours = max(1, min(hours, 720))
    now = int(time.time())
    since = now - hours * 3600
    stats = {
        "hours": hours,
        "since": since,
        "since_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(since)),
        "total": 0,
        "by_level": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "by_source": {},
        "sent": 0,
        "suppressed": 0,  # 未发送数(含禁用/静默/冷却/维护/级别过滤)
        "send_rate": 0.0,
        # 每小时一桶(窗长=桶数); 空历史也返回等长零桶(前端趋势图免判空)
        "hourly": [0] * hours,
    }
    if not os.path.exists(_ALERT_HISTORY_FILE):
        return stats
    # 每小时一桶(窗长=桶数, 最多 720 桶; 前端按需抽稀)
    buckets = [0] * hours
    try:
        with open(_ALERT_HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                ts = record.get("ts_epoch", 0)
                try:
                    ts = int(ts)
                except (TypeError, ValueError):
                    continue
                if ts < since or ts > now:
                    continue
                stats["total"] += 1
                lv = record.get("level", "low")
                if lv in stats["by_level"]:
                    stats["by_level"][lv] += 1
                src = record.get("source") or "unknown"
                stats["by_source"][src] = stats["by_source"].get(src, 0) + 1
                if record.get("sent"):
                    stats["sent"] += 1
                else:
                    stats["suppressed"] += 1
                # 小时桶定位(0=最老, hours-1=当前小时)
                idx = int((ts - since) // 3600)
                if 0 <= idx < hours:
                    buckets[idx] += 1
    except (IOError, OSError):
        return stats
    stats["hourly"] = buckets
    if stats["total"] > 0:
        stats["send_rate"] = round(stats["sent"] * 100.0 / stats["total"], 1)
    # 来源 top 排序(前端柱状图直接用)
    stats["by_source"] = dict(sorted(stats["by_source"].items(),
                                     key=lambda kv: -kv[1]))
    return stats


def build_alert_digest(hours=24):
    """生成告警摘要报告(0.1.1-12 功能拓展): 时间窗内告警态势的可读文本摘要。

    参数 hours: 统计时间窗(小时, 默认 24, 1~720 钳制, 复用 get_alert_stats)。
    返回 {hours, since_str, total, digest_text, empty}:
      digest_text 为 markdown 风格纯文本摘要(级别分布/来源分布/发送情况/
      当前静默与升级中的规则), empty=True 表示窗内无告警(摘要为平稳提示)。
    与统计看板(可视化数字)互补: digest 是可推送的文本报告, 供定时巡检后
    一键发送(每日/每周告警摘要)或运维手动导出复盘。
    """
    stats = get_alert_stats(hours)
    hours = stats["hours"]
    lines = []
    lines.append("security-baseline 告警摘要")
    lines.append("统计窗口: 最近 %d 小时(自 %s)" % (hours, stats["since_str"]))
    lines.append("生成时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
    if not stats["total"]:
        lines.append("")
        lines.append("✓ 窗口内无告警记录, 系统运行平稳。")
        return {"hours": hours, "since_str": stats["since_str"], "total": 0,
                "digest_text": "\n".join(lines), "empty": True}
    lines.append("")
    lines.append("【总览】共 %d 条告警, 已发送 %d / 抑制 %d(发送率 %.1f%%)" % (
        stats["total"], stats["sent"], stats["suppressed"], stats["send_rate"]))
    # 级别分布
    bl = stats["by_level"]
    level_names = {"critical": "严重", "high": "高危", "medium": "中等", "low": "低"}
    parts = ["%s %d" % (level_names[lv], bl[lv]) for lv in
             ("critical", "high", "medium", "low") if bl.get(lv)]
    if parts:
        lines.append("【级别分布】" + " | ".join(parts))
    # 来源分布 top5
    if stats["by_source"]:
        top = list(stats["by_source"].items())[:5]
        src_parts = ["%s %d" % (k, v) for k, v in top]
        lines.append("【来源分布】" + " | ".join(src_parts))
    # 当前静默中的规则(提醒运维有规则被静音)
    try:
        sil = get_alert_silence_status()
        if sil["count"] > 0:
            items = ["%s(剩 %ds)" % (x["rule"], x["remaining_seconds"])
                     for x in sil["silenced"]]
            lines.append("【静默中】%d 条规则静默中: %s" % (sil["count"], ", ".join(items)))
    except Exception:
        pass  # 静默状态读取失败不阻断 digest
    # 持续触发(升级中)的规则(提醒久拖未处理)
    try:
        esc = get_alert_escalation_status()
        if esc["count"] > 0:
            items = ["%s(连发 %d 次)" % (x["rule"], x["count"])
                     for x in esc["escalations"]]
            lines.append("【持续触发】%d 条规则告警未恢复: %s" % (esc["count"], ", ".join(items)))
    except Exception:
        pass
    return {"hours": hours, "since_str": stats["since_str"], "total": stats["total"],
            "digest_text": "\n".join(lines), "empty": False}


def send_alert_digest(hours=24, channel=None):
    """发送告警摘要报告到通知渠道(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    参数 hours: 统计时间窗(小时, 默认 24);
    参数 channel: 指定渠道(缺省所有启用的渠道, 复用 send_test_alert 的遍历逻辑)。
    返回 {success, results, sent_count, total, empty}:
      摘要走直发通道(_send_alert_to_channel), 不受冷却/静默/升级影响
      (摘要本身就是运维主动发起的汇总, 不是规则触发的告警)。
    """
    digest = build_alert_digest(hours)
    title = "告警摘要(最近 %d 小时, %d 条)" % (digest["hours"], digest["total"])
    config = _load_alert_config()
    channels_config = config.get("channels", {})
    results = []
    sent_count = 0
    if channel:
        if channel not in channels_config:
            return {"success": False, "error": "渠道不存在: %s" % channel,
                    "results": [], "sent_count": 0, "total": digest["total"],
                    "empty": digest["empty"]}
        target_channels = [channel]
    else:
        target_channels = [c for c, cfg in channels_config.items() if cfg.get("enabled")]
        if not target_channels:
            return {"success": False, "error": "无启用的通知渠道, 先配置通知渠道",
                    "results": [], "sent_count": 0, "total": digest["total"],
                    "empty": digest["empty"]}
    for ch in target_channels:
        cfg = channels_config.get(ch, {})
        if not cfg.get("enabled") and channel is None:
            continue
        success, msg = _send_alert_to_channel(ch, cfg, title, digest["digest_text"])
        results.append({"channel": ch, "success": success, "message": msg})
        if success:
            sent_count += 1
    # 审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("send_alert_digest", 0,
                         "success" if sent_count > 0 else "failed",
                         detail="窗口 %dh, %d 条, 渠道 %s, 成功 %d/%d" % (
                             digest["hours"], digest["total"],
                             channel or "全部启用", sent_count, len(results)))
    except Exception:
        pass
    return {"success": sent_count > 0, "results": results, "sent_count": sent_count,
            "total_channels": len(results), "total": digest["total"],
            "empty": digest["empty"], "digest_text": digest["digest_text"]}


def resend_failed_alerts(limit=10, hours=24, channel=None):
    """一键重发未送达的历史告警(0.1.1-12 功能拓展, 高危操作记录审计日志)。

    场景: 渠道临时故障(webhook 宕机/网络中断)期间产生的告警被标记未发送,
    渠道恢复后运维想补发这些丢失的告警, 而不是只发新告警。

    参数:
      limit   最多补发条数(默认 10, 上限 50, 防误操作刷屏);
      hours   只补发最近 N 小时内的未发送告警(默认 24, 1~168);
      channel 指定渠道(缺省全部启用渠道)。
    返回 {success, resent, attempted, skipped, results, message}:
      resent 为成功补发的告警条数; 只补发 sent=False 且非冷却/维护抑制的
      (冷却/维护抑制是"有意不发", 不属于"丢失", 不补发)。
    重发走 _send_alert_to_channel(含 0.1.1-12 网络重试), 不受冷却/静默/升级影响
    (这是运维主动的补发操作, 不是规则再次触发)。
    """
    try:
        limit = max(1, min(int(limit), 50))
    except (TypeError, ValueError):
        limit = 10
    try:
        hours = max(1, min(int(hours), 168))
    except (TypeError, ValueError):
        hours = 24
    now = int(time.time())
    since = now - hours * 3600
    # 收集时间窗内未发送且非有意抑制的告警
    candidates = []
    if os.path.exists(_ALERT_HISTORY_FILE):
        try:
            with open(_ALERT_HISTORY_FILE, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except (json.JSONDecodeError, ValueError):
                        continue
                    if rec.get("sent"):
                        continue
                    ts = rec.get("ts_epoch", 0)
                    if ts < since or ts > now:
                        continue
                    # 有意抑制(冷却/维护/静默/级别过滤)的不补发——那些是"有意不发"非"丢失"
                    detail = rec.get("detail", "") or ""
                    if any(k in detail for k in ("冷却", "维护", "静默", "min_level", "级别")):
                        continue
                    candidates.append(rec)
        except (IOError, OSError):
            pass
    if not candidates:
        return {"success": True, "resent": 0, "attempted": 0, "skipped": 0,
                "results": [], "message": "最近 %d 小时内无可补发的未送达告警" % hours}
    # 最新的优先补发, 限 limit 条
    candidates.sort(key=lambda r: r.get("ts_epoch", 0), reverse=True)
    to_send = candidates[:limit]
    skipped = len(candidates) - len(to_send)
    # 确定目标渠道
    config = _load_alert_config()
    channels_config = config.get("channels", {})
    if channel:
        if channel not in channels_config:
            return {"success": False, "error": "渠道不存在: %s" % channel,
                    "resent": 0, "attempted": 0, "skipped": skipped, "results": []}
        target_channels = [channel]
    else:
        target_channels = [c for c, cfg in channels_config.items() if cfg.get("enabled")]
        if not target_channels:
            return {"success": False, "error": "无启用的通知渠道, 先配置通知渠道",
                    "resent": 0, "attempted": 0, "skipped": skipped, "results": []}
    # 逐条补发(标注为重发, 避免与原始告警混淆)
    results = []
    resent = 0
    for rec in to_send:
        title = "[补发] %s" % rec.get("title", "告警")
        message = "(原告警时间: %s, 因故未送达, 现补发)\n\n%s" % (
            rec.get("ts", "?"), rec.get("message", ""))
        sent_ok = False
        ch_results = []
        for ch in target_channels:
            cfg = channels_config.get(ch, {})
            ok, msg = _send_alert_to_channel(ch, cfg, title, message)
            ch_results.append({"channel": ch, "success": ok})
            if ok:
                sent_ok = True
        if sent_ok:
            resent += 1
        results.append({"ts": rec.get("ts"), "title": rec.get("title"),
                        "resent": sent_ok, "channels": ch_results})
    # 审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("resend_failed_alerts", 0,
                         "success" if resent > 0 else "failed",
                         detail="补发 %d/%d 条(窗口 %dh, 渠道 %s)" % (
                             resent, len(to_send), hours, channel or "全部启用"))
    except Exception:
        pass
    # 记录一条补发汇总历史(供追溯, 不算新告警)
    _record_alert_history("low", "告警补发汇总",
                          "补发 %d/%d 条未送达告警(窗口 %d 小时)" % (resent, len(to_send), hours),
                          source="resend", sent=resent > 0,
                          channels=[r["channel"] for r in results[0]["channels"] if r["success"]] if results else [],
                          detail="运维手动补发")
    return {"success": resent > 0, "resent": resent, "attempted": len(to_send),
            "skipped": skipped, "results": results,
            "message": "补发完成: 成功 %d/%d 条" % (resent, len(to_send))}


def send_test_alert(channel=None, title="测试告警", message="这是一条测试告警消息"):
    """发送测试告警(验证通知渠道配置是否正常, 高危操作记录审计日志)。

    参数:
      channel  指定渠道(缺省所有启用的渠道都发): wecom / webhook / script
      title    告警标题
      message  告警内容
    返回 {success, results: [{channel, success, message}], sent_count}:
    供前端测试通知渠道配置(配置后发送测试消息验证可达性)。
    """
    config = _load_alert_config()
    channels_config = config.get("channels", {})
    results = []
    sent_count = 0
    # 确定目标渠道
    if channel:
        if channel not in channels_config:
            return {"success": False, "error": "渠道不存在: %s" % channel,
                    "results": [], "sent_count": 0}
        target_channels = [channel]
    else:
        target_channels = [c for c, cfg in channels_config.items() if cfg.get("enabled")]
        if not target_channels:
            return {"success": False, "error": "无启用的通知渠道, 先配置通知渠道",
                    "results": [], "sent_count": 0}
    # 逐渠道发送测试消息
    for ch in target_channels:
        cfg = channels_config.get(ch, {})
        if not cfg.get("enabled") and channel is None:
            continue
        success, msg = _send_alert_to_channel(ch, cfg, title, message)
        results.append({"channel": ch, "success": success, "message": msg})
        if success:
            sent_count += 1
    # 记录审计日志(高危操作)
    try:
        import audit_log
        audit_log.record("send_test_alert", 0,
                         "success" if sent_count > 0 else "failed",
                         detail="渠道: %s, 成功 %d/%d" % (
                             channel or "全部启用", sent_count, len(results)))
    except Exception:
        pass
    # 记录告警历史
    _record_alert_history("low", title, message, source="test",
                          sent=sent_count > 0,
                          channels=[r["channel"] for r in results if r["success"]])
    return {
        "success": sent_count > 0,
        "results": results,
        "sent_count": sent_count,
        "total_channels": len(results),
    }


def _send_alert_to_channel(channel, cfg, title, message):
    """发送告警到指定渠道(内部实现, 按渠道类型分发)。

    返回 (success, message)。
    """
    payload = {
        "title": title,
        "message": message,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": _get_hostname_safe(),
    }
    if channel == "wecom":
        return _send_wecom_alert(cfg.get("webhook_keys", []), payload)
    if channel == "webhook":
        return _send_webhook_alert(cfg.get("url", ""), payload)
    if channel == "script":
        return _send_script_alert(cfg.get("path", ""), payload)
    return False, "不支持的渠道类型: %s" % channel


def _get_hostname_safe():
    """安全获取主机名(容错)。"""
    try:
        import socket
        return socket.gethostname()
    except Exception:
        return "unknown"


def _http_post_json(url, body_bytes, timeout=10):
    """HTTP POST JSON(软依赖 requests 增强, 降级 urllib)。

    优先用 requests(连接池/超时/SSL 处理更健壮, 错误信息更友好);
    未装降级 urllib.request(标准库, 功能等价但异常处理略粗)。

    返回 (success, http_status_or_none, resp_text, error_msg)。
    """
    # 空 URL 前置校验(两条路径共用, 防 urllib Request 构造时 ValueError 未捕获)
    if not url or not str(url).strip():
        return False, None, "", "URL 为空"
    # 优先 requests(增强路径)
    try:
        from compat_layer import get_requests
        requests = get_requests()
        if requests is not None:
            try:
                resp = requests.post(url, data=body_bytes,
                                     headers={"Content-Type": "application/json"},
                                     timeout=timeout)
                return True, resp.status_code, resp.text, None
            except requests.exceptions.RequestException as e:
                return False, None, "", str(e)[:80]
    except Exception:
        pass  # compat_layer 异常降级 urllib
    # 降级 urllib(标准库路径)
    import urllib.request
    import urllib.error
    try:
        req = urllib.request.Request(url, data=body_bytes,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, resp.status, resp.read().decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        return True, e.code, "", "HTTP %d" % e.code  # HTTPError 也拿到了状态码
    except (urllib.error.URLError, OSError, ValueError) as e:
        # ValueError: 非法 URL(如空/无 scheme)时 Request 构造或 _parse 抛出,
        # 离线降级路径必须容错(否则告警发送崩溃, 违反静默降级语义)
        return False, None, "", str(e)[:80]


def _send_wecom_alert(webhook_keys, payload):
    """发送企业微信机器人告警(POST JSON 到 webhook key)。

    返回 (success, message)。webhook_keys 为企业微信机器人 key 列表。
    软依赖增强: _http_post_json 优先用 requests, 降级 urllib(标准库)。
    """
    if not webhook_keys:
        return False, "企业微信未配置 webhook_keys"
    # 企业微信 markdown 消息格式
    content = "**%s**\n> 主机: %s\n> 时间: %s\n> %s" % (
        payload["title"], payload["hostname"], payload["ts"], payload["message"])
    body = json.dumps({
        "msgtype": "markdown",
        "markdown": {"content": content},
    }, ensure_ascii=False).encode("utf-8")
    success_count = 0
    errors = []
    attempts = 1 + _ALERT_SEND_RETRIES
    for key in webhook_keys:
        # URL 用 %s 拼接真实 key(历史缺陷修复: 原为字面量 key=*** 且 % key 无转换符,
        # 导致 wecom 发送一直 TypeError 从未成功——脱敏样例被误当真实源码写入)
        url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=%s" % key
        # 网络类失败重试(0.1.1-12 功能拓展): 与 webhook 同款策略, per-key 独立重试;
        # 业务错误(errcode!=0)/HTTP 错误不重试(对端明确拒绝, 重试无意义)
        key_ok = False
        key_err = "未知错误"
        for i in range(attempts):
            if i > 0:
                time.sleep(_ALERT_SEND_BACKOFF[min(i - 1, len(_ALERT_SEND_BACKOFF) - 1)])
            # _http_post_json 返回 (ok, status, resp_text, err)
            ok, status, text, err = _http_post_json(url, body, timeout=10)
            if ok and text:
                try:
                    resp_data = json.loads(text)
                    if resp_data.get("errcode") == 0:
                        key_ok = True
                        break
                    key_err = "errcode=%s" % resp_data.get("errcode")
                    break  # 业务错误(如 key 无效): 不重试
                except json.JSONDecodeError:
                    key_err = "响应非 JSON"
                    break  # 响应格式错: 不重试
            elif ok and status in (200, 201, 204):
                key_ok = True
                break
            else:
                key_err = (err or "HTTP %s" % status)[:50]
                if not _is_retryable_http_failure(ok, status):
                    break  # 非网络类失败: 不重试
        if key_ok:
            success_count += 1
        else:
            errors.append(key_err)
    if success_count > 0:
        return True, "企业微信发送成功(%d/%d)" % (success_count, len(webhook_keys))
    return False, "企业微信发送失败: %s" % "; ".join(errors[:2])



# 告警发送重试策略(0.1.1-12 功能拓展): 网络抖动/对方临时不可用时不丢告警。
# 仅重试网络类失败(ok=False, 无 HTTP 状态码——连接失败/超时/DNS/SSL);
# HTTP 错误(有状态码, 含 4xx/5xx)不重试(重试也改不了响应, 且可能放大对方压力);
# 配置错误(URL 空)不重试。默认重试 2 次(共 3 次尝试), 退避 1s/2s。
_ALERT_SEND_RETRIES = 2
_ALERT_SEND_BACKOFF = (1, 2)  # 各次重试前的等待秒数

def _is_retryable_http_failure(ok, status):
    """判断 HTTP 发送失败是否值得重试(网络类失败才重试)。"""
    # ok=False 且无 HTTP 状态码 = 连接失败/超时/DNS/SSL 错误(网络抖动, 重试可能成功);
    # ok=False 有状态码 = HTTP 错误响应(对端明确拒绝, 重试无意义);
    # ok=True 任何情况都不算"需重试的失败"(由调用方判断状态码是否接受)
    return (not ok) and status is None


def _send_webhook_alert(url, payload):
    """发送自定义 webhook 告警(POST JSON 到自定义 URL, 网络失败有限重试)。

    返回 (success, message)。
    软依赖增强: _http_post_json 优先用 requests, 降级 urllib(标准库)。
    重试策略(0.1.1-12): 仅网络类失败(无 HTTP 状态码)重试 _ALERT_SEND_RETRIES 次,
    退避 1s/2s; HTTP 错误与配置错误不重试; 最终失败返回原错误(不阻断主流程)。
    """
    if not url:
        return False, "webhook 未配置 url"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    attempts = 1 + _ALERT_SEND_RETRIES
    last_err = "未知错误"
    for i in range(attempts):
        if i > 0:
            time.sleep(_ALERT_SEND_BACKOFF[min(i - 1, len(_ALERT_SEND_BACKOFF) - 1)])
        ok, status, text, err = _http_post_json(url, body, timeout=10)
        if ok and status in (200, 201, 204):
            if i > 0:
                return True, "webhook 发送成功(HTTP %d, 第 %d 次尝试)" % (status, i + 1)
            return True, "webhook 发送成功(HTTP %d)" % status
        if ok:
            # HTTP 错误响应(有状态码): 不重试, 直接返回
            return False, "webhook 返回非成功状态码: HTTP %d" % status
        last_err = (err or "未知错误")[:80]
        if not _is_retryable_http_failure(ok, status):
            break  # 非网络类失败, 不重试
    if attempts > 1:
        return False, "webhook 发送失败(重试 %d 次仍失败): %s" % (_ALERT_SEND_RETRIES, last_err)
    return False, "webhook 发送失败: %s" % last_err



def _send_script_alert(script_path, payload):
    """发送自定义脚本告警(调用外部脚本, 传 JSON 参数)。

    返回 (success, message)。
    """
    if not script_path:
        return False, "script 未配置 path"
    if not os.path.isfile(script_path) or not os.access(script_path, os.X_OK):
        return False, "通知脚本不存在或不可执行: %s" % script_path
    try:
        proc = subprocess.run(
            [script_path, json.dumps(payload, ensure_ascii=False)],
            capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            return True, "脚本调用成功"
        return False, "脚本返回非零(%d): %s" % (proc.returncode, (proc.stderr or "")[:80])
    except subprocess.TimeoutExpired:
        return False, "脚本执行超时(10s)"
    except (OSError, ValueError) as e:
        return False, "脚本调用失败: %s" % e


# ---------------- 告警触发集成 ----------------

def _alert_cooldown_remaining(rule_name, rule, config):
    """计算告警规则剩余冷却秒数(防同一规则每轮巡检重复轰炸, 0.1.1-12 功能拓展)。

    返回 (剩余秒数, cooldown秒数):
      剩余秒数>0 表示在冷却期内, 应跳过发送(仅记录历史);
      剩余秒数<=0 表示冷却已过或未配置, 可正常发送。
    冷却秒数读取优先级: 规则自身 cooldown_seconds > 全局 alerts.cooldown_seconds > 0(禁用)。
    冷却键按 rule_name+title 前缀区分(同一规则不同事件不互相压制, 如 disk_full
    两个不同分区各自独立冷却)。冷却状态存 LOG_DIR/alert_cooldown.json。
    """
    cd = rule.get("cooldown_seconds") if isinstance(rule, dict) else None
    if cd is None:
        cd = config.get("cooldown_seconds")
    try:
        cd = int(cd)
    except (TypeError, ValueError):
        cd = 0
    cd = max(0, min(cd, 86400))  # 钳制 0~24h
    if cd <= 0:
        return 0, 0
    state_file = os.path.join(LOG_DIR, "alert_cooldown.json")
    try:
        with open(state_file, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError, json.JSONDecodeError):
        state = {}
    last_ts = state.get(rule_name, 0)
    now = int(time.time())
    remaining = cd - (now - last_ts)
    return remaining, cd


def _mark_alert_cooldown(rule_name):
    """记录告警规则本次发送时间(供冷却判断, 0.1.1-12 功能拓展)。原子写防并发损坏。"""
    state_file = os.path.join(LOG_DIR, "alert_cooldown.json")
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError, json.JSONDecodeError):
            state = {}
        state[rule_name] = int(time.time())
        tmp = state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, state_file)
    except OSError:
        pass  # 冷却记录失败不阻断主告警流程


# ---- 告警升级策略(0.1.1-12 功能拓展) ----
# 同一规则持续触发(久拖未处理)时自动升级告警级别, 提醒运维重视:
# medium 告警连发 3 次 → 升 high; high 连发 3 次 → 升 critical。
# 升级状态存 LOG_DIR/alert_escalation.json: {rule: {count, last_ts, level}}。
# 24h 未再触发视为问题已恢复, 计数惰性清零(下次触发重新计)。
_ALERT_ESCALATION_STATE_FILE = "alert_escalation.json"
_ALERT_ESCALATION_RESET_SECONDS = 86400  # 24h 未再触发视为已恢复

def _alert_escalation_load():
    """读取升级状态(软降级: 文件缺失/损坏返回空)。"""
    state_file = os.path.join(LOG_DIR, _ALERT_ESCALATION_STATE_FILE)
    try:
        with open(state_file, encoding="utf-8") as f:
            state = json.load(f)
            return state if isinstance(state, dict) else {}
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def _alert_escalation_save(state):
    """原子写升级状态(失败不阻断主告警流程)。"""
    state_file = os.path.join(LOG_DIR, _ALERT_ESCALATION_STATE_FILE)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        tmp = state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, state_file)
    except OSError:
        pass


def _alert_effective_level(rule_name, base_level, rule):
    """计算告警实际生效级别(应用升级策略)。

    参数 base_level: 规则配置的基础级别(low/medium/high/critical);
    参数 rule: 规则配置 dict(可含 escalate_after, 默认 3; 0/None 表示禁用升级)。
    返回 (effective_level, escalated, count):
      escalated=True 表示本次已升级(连续触发达阈值); count 为连续触发次数。
    升级方向: low→medium→high→critical(已到 critical 不再升)。
    """
    escalate_after = rule.get("escalate_after") if isinstance(rule, dict) else None
    if escalate_after is None:
        escalate_after = 3
    try:
        escalate_after = int(escalate_after)
    except (TypeError, ValueError):
        escalate_after = 3
    if escalate_after <= 0:
        return base_level, False, 0  # 升级禁用
    state = _alert_escalation_load()
    entry = state.get(rule_name)
    now = int(time.time())
    count = 0
    if isinstance(entry, dict):
        last_ts = entry.get("last_ts", 0)
        # 24h 未再触发 → 问题已恢复, 计数清零(惰性)
        if now - int(last_ts) < _ALERT_ESCALATION_RESET_SECONDS:
            count = int(entry.get("count", 0))
    # count 为本函数被调用时的连续次数(不含本次, 由调用方在发送后 +1 持久化);
    # 判断升级用 count+1(本次算一次) 与阈值比。
    current = count + 1
    if current < escalate_after:
        return base_level, False, current
    # 达升级阈值: 按当前已升到的级别再升一级
    base_rank = _ALERT_LEVEL_RANK.get(base_level, 1)
    # 持续超阈值每 escalte_after 次升一级(如阈值3: 第3次升1级, 第6次再升1级)
    bumps = current // escalate_after
    new_rank = min(base_rank + bumps, _ALERT_LEVEL_RANK["critical"])
    rank_to_level = {v: k for k, v in _ALERT_LEVEL_RANK.items()}
    new_level = rank_to_level.get(new_rank, base_level)
    return new_level, (new_rank > base_rank), current


def _alert_escalation_mark(rule_name, count):
    """持久化连续触发计数(发送成功后调用)。"""
    state = _alert_escalation_load()
    state[rule_name] = {"count": count, "last_ts": int(time.time())}
    _alert_escalation_save(state)


def get_alert_escalation_status():
    """查询各规则当前升级计数状态(0.1.1-12 升级策略, 供前端展示)。

    返回 {escalations: [{rule, count, last_ts, last_str}], count}:
    只含计数>0 且未过 24h 惰性恢复期的规则(即当前处于"持续触发"状态的)。
    """
    state = _alert_escalation_load()
    now = int(time.time())
    items = []
    for name, entry in state.items():
        if not isinstance(entry, dict):
            continue
        count = int(entry.get("count", 0))
        last_ts = int(entry.get("last_ts", 0))
        if count <= 0 or now - last_ts >= _ALERT_ESCALATION_RESET_SECONDS:
            continue
        items.append({
            "rule": name,
            "count": count,
            "last_ts": last_ts,
            "last_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts)),
        })
    items.sort(key=lambda x: -x["count"])
    return {"escalations": items, "count": len(items)}


def reset_alert_escalation(rule_name=None):
    """手动重置升级计数(运维处理完问题后确认归零, 0.1.1-12 功能拓展)。

    参数 rule_name: 指定规则只清该规则; None 清空全部。返回 (success, message)。
    """
    if rule_name is not None and rule_name not in DEFAULT_ALERT_CONFIG["rules"]:
        return False, "非法告警规则: %s" % rule_name
    state = _alert_escalation_load()
    if rule_name is None:
        state = {}
        detail = "清空全部告警升级计数"
    else:
        state.pop(rule_name, None)
        detail = "重置规则 %s 升级计数" % rule_name
    _alert_escalation_save(state)
    try:
        import audit_log
        audit_log.record("reset_alert_escalation", 0, "success", detail=detail)
    except Exception:
        pass
    return True, detail + "完成"


def trigger_alert(rule_name, title, message, source=""):
    """按告警规则触发告警(检查规则启用状态与级别, 发送到启用的渠道)。

    参数:
      rule_name  告警规则名(如 integrity_change / cert_expiring / security_update)
      title      告警标题
      message    告警内容
      source     告警来源(如 integrity/cert/update/service)
    返回 {triggered, sent, channels, message}:
      triggered=True 表示规则启用且已尝试发送; sent 为成功发送的渠道数。
      规则禁用或无启用渠道时 triggered=False(仅记录历史不发送)。
      冷却期内 triggered=False(0.1.1-12 冷却机制, 仅记录历史)。
    """
    config = _load_alert_config()
    rules = config.get("rules", {})
    rule = rules.get(rule_name)
    if not rule or not rule.get("enabled"):
        # 规则禁用: 仅记录历史(不发送), 供追溯
        _record_alert_history(rule.get("level", "low") if rule else "low",
                              title, message, source=source, sent=False,
                              channels=[])
        return {
            "triggered": False,
            "sent": 0,
            "channels": [],
            "message": "告警规则 '%s' 未启用, 仅记录历史" % rule_name,
        }
    # 规则静默检查(0.1.1-12 功能拓展): 单规则临时抑制发送(仅记录历史)。
    # 与维护窗口(抑制全部规则)和规则禁用(永久)互补: 用于已知误报/已知晓
    # 场景降噪; silenced_until 存规则对象内(Unix 时间戳), 到期惰性自动恢复。
    silenced_until = rule.get("silenced_until") or 0
    try:
        silenced_until = int(silenced_until)
    except (TypeError, ValueError):
        silenced_until = 0
    now_ts = int(time.time())
    if silenced_until > now_ts:
        left = silenced_until - now_ts
        _record_alert_history(rule.get("level", "medium"), title, message,
                              source=source, sent=False, channels=[],
                              detail="规则静默中抑制发送(剩 %ds, 至 %s)" % (
                                  left, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(silenced_until))))
        return {
            "triggered": False,
            "sent": 0,
            "channels": [],
            "silenced": True,
            "silenced_until": silenced_until,
            "message": "规则 '%s' 静默中, 告警已抑制(剩 %ds)" % (rule_name, left),
        }
    # 维护窗口检查(0.1.1-12): 维护期间抑制所有告警发送(仅记录历史), 防变更风暴轰炸。
    # maintenance_until 存于告警配置(Unix 时间戳, 0=未开启); 过期自动失效。
    maint_until = config.get("maintenance_until") or 0
    try:
        maint_until = int(maint_until)
    except (TypeError, ValueError):
        maint_until = 0
    now_ts = int(time.time())
    if maint_until > now_ts:
        left = maint_until - now_ts
        _record_alert_history(rule.get("level", "medium"), title, message,
                              source=source, sent=False, channels=[],
                              detail="维护窗口期间抑制发送(剩 %ds, 至 %s)" % (
                                  left, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(maint_until))))
        return {
            "triggered": False,
            "sent": 0,
            "channels": [],
            "maintenance": True,
            "maintenance_until": maint_until,
            "message": "维护窗口期间, 告警已抑制(剩 %ds)" % left,
        }
    # 冷却检查(0.1.1-12): 冷却期内跳过发送, 仅记录历史(标注 cooled)
    remaining, cd = _alert_cooldown_remaining(rule_name, rule, config)
    if remaining > 0:
        _record_alert_history(rule.get("level", "medium"), title, message,
                              source=source, sent=False, channels=[],
                              detail="冷却期内跳过发送(剩 %ds/%ds)" % (remaining, cd))
        return {
            "triggered": False,
            "sent": 0,
            "channels": [],
            "cooled": True,
            "cooldown_remaining": remaining,
            "message": "告警规则 '%s' 冷却期内, 跳过发送(剩 %ds)" % (rule_name, remaining),
        }
    # 规则启用: 发送到启用且级别达标的渠道
    level = rule.get("level", "medium")
    # 告警升级策略(0.1.1-12 功能拓展): 同一规则连续触发(久拖未处理)达阈值
    # 自动升级级别(medium×3→high, high×3→critical), 升级后级别参与下面的
    # 渠道 min_level 路由——持续未处理的告警从而能突破高级别渠道阈值送达。
    # 24h 未再触发视为已恢复, 计数惰性清零; escalate_after=0 可禁用。
    eff_level, escalated, esc_count = _alert_effective_level(rule_name, level, rule)
    if escalated:
        title = "[已升级 %s] %s" % (eff_level.upper(), title)
        message = "⚠️ 该告警已连续触发 %d 次未恢复, 级别由 %s 升级为 %s, 请尽快处理。\n\n%s" % (
            esc_count, level, eff_level, message)
        level = eff_level
    channels_config = config.get("channels", {})
    enabled_channels = [c for c, cfg in channels_config.items() if cfg.get("enabled")]
    if not enabled_channels:
        # 无启用渠道: 记录历史但不发送
        _record_alert_history(level, title, message, source=source, sent=False,
                              channels=[])
        return {
            "triggered": True,
            "sent": 0,
            "channels": [],
            "message": "规则 '%s' 已启用但无启用的通知渠道, 仅记录历史" % rule_name,
        }
    # 渠道级别路由(0.1.1-12): 告警级别低于渠道 min_level 的跳过该渠道
    # (如 critical 走 webhook 立即通知, 低级别只走企业微信汇总); 默认 low=全收。
    level_rank = _ALERT_LEVEL_RANK.get(level, 1)
    routed_channels = []
    for c in enabled_channels:
        cfg = channels_config.get(c, {})
        ch_min = (cfg.get("min_level") or "low").lower()
        if ch_min not in _ALERT_LEVEL_RANK:
            ch_min = "low"  # 非法值降级为全收(防配置错误静默丢告警)
        if level_rank >= _ALERT_LEVEL_RANK[ch_min]:
            routed_channels.append(c)
    if not routed_channels:
        skipped = ",".join(enabled_channels)
        _record_alert_history(level, title, message, source=source, sent=False,
                              channels=[],
                              detail="级别 %s 低于所有启用渠道 min_level(%s), 不发送" % (level, skipped))
        return {
            "triggered": True,
            "sent": 0,
            "channels": [],
            "filtered_by_level": True,
            "message": "告警级别 %s 低于所有启用渠道的 min_level, 仅记录历史" % level,
        }
    # 逐渠道发送
    results = []
    sent_count = 0
    for ch in routed_channels:
        cfg = channels_config.get(ch, {})
        success, msg = _send_alert_to_channel(ch, cfg, title, message)
        results.append({"channel": ch, "success": success, "message": msg})
        if success:
            sent_count += 1
    # 记录告警历史(带发送状态与成功渠道)
    _record_alert_history(level, title, message, source=source,
                          sent=sent_count > 0,
                          channels=[r["channel"] for r in results if r["success"]])
    # 发送成功后标记冷却起点(0.1-12 冷却机制, 防同一规则重复轰炸)
    _mark_alert_cooldown(rule_name)
    # 升级计数持久化(0.1.1-12 升级策略): 仅在真正走到发送流程时计数
    _alert_escalation_mark(rule_name, esc_count)
    result_payload = {
        "triggered": True,
        "sent": sent_count,
        "channels": [r["channel"] for r in results if r["success"]],
        "results": results,
        "message": "告警已触发: 成功 %d/%d 渠道" % (sent_count, len(results)),
    }
    if escalated:
        result_payload["escalated"] = True
        result_payload["escalated_level"] = eff_level
        result_payload["escalation_count"] = esc_count
    return result_payload


def check_and_alert_integrity():
    """检测文件完整性变更并按规则触发告警(integrity_change 规则)。

    返回 {changes, alerted, sent}: changes 为检测到的变更数,
    alerted=True 表示已触发告警(critical 变更时), sent 为成功发送的渠道数。
    供 daemon/定时任务定期调用(如每小时检测一次)。
    """
    try:
        result = check_integrity()
        if "error" in result:
            return {"changes": 0, "alerted": False, "sent": 0,
                    "message": result["error"]}
        changes = result.get("changes", [])
        total = result.get("total_changes", 0)
        has_critical = result.get("has_critical", False)
        if total == 0:
            return {"changes": 0, "alerted": False, "sent": 0,
                    "message": "无完整性变更"}
        # 有 critical 变更时触发 critical 级告警, 否则 high 级
        level = "critical" if has_critical else "high"
        critical_changes = [c for c in changes if c.get("severity") == "critical"]
        title = "文件完整性变更告警(%s)" % ("严重" if has_critical else "高")
        message = "检测到 %d 个关键文件完整性变更:\n" % total
        # 列出前 5 个变更(详情)
        for c in changes[:5]:
            message += "- [%s] %s: %s\n" % (c.get("severity", "?"), c.get("path", "?"),
                                            c.get("detail", "")[:80])
        if total > 5:
            message += "... 共 %d 个变更, 详见系统管理 -> 文件完整性\n" % total
        alert_result = trigger_alert("integrity_change", title, message, source="integrity")
        return {
            "changes": total,
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"changes": 0, "alerted": False, "sent": 0,
                "message": "检测文件完整性失败: %s" % e}


def _alert_threshold(key, default, lo, hi):
    """读取告警阈值(policy alert.*, 类型守卫 + 范围钳制 + 默认兜底)。
    供 disk_full/cert_expiring 阈值参数化(0.1.1-11 功能优化):
    告警检查与前端配置共用同一阈值源。"""
    try:
        from policy_config import get_policy
        val = get_policy("alert.%s" % key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证告警可用)


def check_and_alert_disk_full(percent=None):
    """检测磁盘使用率并按规则触发告警(disk_full 规则, 0.1.1-11 功能优化补齐)。

    参数 percent: 告警阈值(%, 缺省从 policy alert.disk_percent 读取, 默认 90)。
    返回 {over, alerted, sent, threshold}: over 为超阈值挂载点数,
    alerted=True 表示已触发告警。
    """
    if percent is None:
        percent = _alert_threshold("disk_percent", 90, 50, 99)
    try:
        disk_info = _get_disk_info()
        disks = disk_info if isinstance(disk_info, list) else disk_info.get("disks", [])
        over = [d for d in disks if d.get("usage_percent", 0) >= percent]
        if not over:
            return {"over": 0, "alerted": False, "sent": 0, "threshold": percent,
                    "message": "磁盘使用率均低于 %d%%" % percent}
        title = "磁盘使用率告警(超 %d%%)" % percent
        message = "检测到 %d 个挂载点磁盘使用率超 %d%%:\n" % (len(over), percent)
        for d in over[:5]:
            message += "- %s: %.1f%%(总 %dMB, 可用 %dMB)\n" % (
                d.get("mount", "?"), d.get("usage_percent", 0),
                d.get("total_mb", 0), d.get("available_mb", 0))
        # inode 诊断附加(0.1.1-12 功能优化): 磁盘满时顺带报告该分区 inode 状态,
        # 帮运维快速区分“空间满”与“inode 满”(两者症状相同但处置不同)。仅对有 inode 数据的附加。
        inode_notes = [d for d in over if d.get("inode_percent") is not None]
        if inode_notes:
            message += "inode 诊断:\n"
            for d in inode_notes[:5]:
                tag = "⚠️" if d.get("inode_percent", 0) >= 80 else ""
                message += "- %s: inode %.1f%%%s\n" % (
                    d.get("mount", "?"), d.get("inode_percent", 0), tag)
        alert_result = trigger_alert("disk_full", title, message, source="disk")
        return {
            "over": len(over),
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "threshold": percent,
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"over": 0, "alerted": False, "sent": 0, "threshold": percent,
                "message": "检测磁盘使用率失败: %s" % e}


def check_and_alert_inode_full(percent=None):
    """检测 inode 使用率并按规则触发告警(inode_full 规则, 0.1.1-12 功能拓展)。

    参数 percent: 告警阈值(%, 缺省从 policy alert.inode_percent 读取, 默认 90)。
    返回 {over, alerted, sent, threshold}: over 为超阈值挂载点数。
    海量小文件场景 inode 先尽而空间有余, 与 disk_full 互补监控。软降级:
    某挂载点无 inode 数据(statvfs 失败)则跳过不纳入检测。
    """
    if percent is None:
        percent = _alert_threshold("inode_percent", 90, 50, 99)
    try:
        disk_info = _get_disk_info()
        disks = disk_info if isinstance(disk_info, list) else disk_info.get("disks", [])
        # 只统计有 inode 数据的挂载点(statvfs 软降级失败的跳过)
        over = [d for d in disks if d.get("inode_percent") is not None and d.get("inode_percent", 0) >= percent]
        if not over:
            return {"over": 0, "alerted": False, "sent": 0, "threshold": percent,
                    "message": "inode 使用率均低于 %d%%" % percent}
        title = "inode 使用率告警(超 %d%%)" % percent
        message = "检测到 %d 个挂载点 inode 使用率超 %d%%:\n" % (len(over), percent)
        for d in over[:5]:
            message += "- %s: %.1f%%(总 %d, 已用 %d)\n" % (
                d.get("mount", "?"), d.get("inode_percent", 0),
                d.get("inode_total", 0), d.get("inode_used", 0))
        alert_result = trigger_alert("inode_full", title, message, source="inode")
        return {
            "over": len(over),
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "threshold": percent,
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"over": 0, "alerted": False, "sent": 0, "threshold": percent,
                "message": "检测 inode 使用率失败: %s" % e}


_CPU_HIGH_STATE_FILE = "cpu_high_state.json"


def check_and_alert_cpu_high(percent=None, streak=None):
    """检测 CPU 使用率持续超阈值并按规则触发告警(cpu_high 规则, 0.1.1-12 功能拓展)。

    参数 percent: 阈值(%, 缺省 policy alert.cpu_percent, 默认 90, 钳 50~100)。
    参数 streak: 连续超阈值次数(缺省 policy alert.cpu_streak, 默认 3, 钳 1~20)。
      CPU 瞬时尖峰属正常(编译/备份), 用连续 N 次采样超阈值防抖, 仅持续高负载告警。
      采样状态存 LOG_DIR/cpu_high_state.json(tmp+rename 原子写, 读失败重置)。
    返回 {current, streak, alerted, sent, threshold}: current 为当前使用率。
    """
    if percent is None:
        percent = _alert_threshold("cpu_percent", 90, 50, 100)
    if streak is None:
        streak = _alert_threshold("cpu_streak", 3, 1, 20)
    try:
        cpu = _get_cpu_info()
        current = cpu.get("usage_percent", 0.0)
        # 连续超阈值计数(防抖): 超限则 +1, 回落则清零重置
        count = 0
        state_file = os.path.join(LOG_DIR, _CPU_HIGH_STATE_FILE)
        try:
            if os.path.exists(state_file):
                with open(state_file, encoding="utf-8") as f:
                    count = json.load(f).get("streak", 0)
        except (IOError, OSError, ValueError):
            count = 0
        if current >= percent:
            count += 1
        else:
            count = 0
        # 状态落盘(tmp+rename 原子写, 防中途崩溃文件损坏)
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            tmp = state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"streak": count, "ts": int(time.time()), "current": current}, f)
            os.replace(tmp, state_file)
        except (IOError, OSError):
            pass  # 状态写失败不影响本次检测(下次重新计数)
        if count < streak:
            return {"current": current, "streak": count, "alerted": False, "sent": 0,
                    "threshold": percent, "required_streak": streak,
                    "message": "CPU 使用率 %.1f%%(阈值 %d%%, 连续 %d/%d 次)" % (
                        current, percent, count, streak)}
        title = "CPU 高负载告警(连续 %d 次超 %d%%)" % (count, percent)
        message = ("CPU 使用率已连续 %d 次采样超 %d%%, 当前 %.1f%%:\n"
                   "- 型号: %s\n- 核数: %d\n"
                   "建议排查高负载进程: 系统管理 -> 进程管理\n" % (
                       count, percent, current,
                       cpu.get("model", "?")[:50], cpu.get("cores", 0)))
        alert_result = trigger_alert("cpu_high", title, message, source="cpu")
        # 告警后重置计数(冷却机制统一节流, 状态计数器重新累积)
        if alert_result["triggered"]:
            try:
                with open(state_file + ".tmp", "w", encoding="utf-8") as f:
                    json.dump({"streak": 0, "ts": int(time.time()), "current": current}, f)
                os.replace(state_file + ".tmp", state_file)
            except (IOError, OSError):
                pass
        return {"current": current, "streak": count, "alerted": alert_result["triggered"],
                "sent": alert_result["sent"], "channels": alert_result.get("channels", []),
                "threshold": percent, "required_streak": streak,
                "message": alert_result["message"]}
    except Exception as e:
        return {"current": 0.0, "streak": 0, "alerted": False, "sent": 0,
                "threshold": percent, "required_streak": streak,
                "message": "检测 CPU 使用率失败: %s" % e}


def check_and_alert_mem_high(percent=None):
    """检测内存使用率超阈值并按规则触发告警(mem_high 规则, 0.1.1-12 功能拓展)。

    参数 percent: 阈值(%, 缺省 policy alert.mem_percent, 默认 90, 钳 50~100)。
    内存不似 CPU 有瞬时尖峰问题(泄漏/占用通常持续), 单次超阈值即告警(冷却机制节流)。
    返回 {current, used_mb, total_mb, alerted, sent, threshold}。
    """
    if percent is None:
        percent = _alert_threshold("mem_percent", 90, 50, 100)
    try:
        mem = _get_memory_info()
        current = mem.get("usage_percent", 0.0)
        if current < percent:
            return {"current": current, "alerted": False, "sent": 0, "threshold": percent,
                    "message": "内存使用率 %.1f%% 低于阈值 %d%%" % (current, percent)}
        used_mb = mem.get("used_mb", 0)
        total_mb = mem.get("total_mb", 0)
        title = "内存使用率告警(超 %d%%)" % percent
        message = ("内存使用率 %.1f%% 超阈值 %d%%:\n"
                   "- 已用: %dMB / 总计: %dMB\n"
                   "建议排查内存占用进程或是否存在泄漏: 系统管理 -> 进程管理\n" % (
                       current, percent, used_mb, total_mb))
        alert_result = trigger_alert("mem_high", title, message, source="memory")
        return {"current": current, "used_mb": used_mb, "total_mb": total_mb,
                "alerted": alert_result["triggered"], "sent": alert_result["sent"],
                "channels": alert_result.get("channels", []), "threshold": percent,
                "message": alert_result["message"]}
    except Exception as e:
        return {"current": 0.0, "alerted": False, "sent": 0, "threshold": percent,
                "message": "检测内存使用率失败: %s" % e}


def check_and_alert_cert_expiry(warn_days=None):
    """检测证书即将到期并按规则触发告警(cert_expiring 规则)。

    参数 warn_days: 到期提醒天数(缺省从 policy alert.cert_days 读取, 默认 30)。
    返回 {expiring, expired, alerted, sent}: expiring/expired 为到期证书数,
    alerted=True 表示已触发告警(有即将到期或已过期证书时)。
    供 daemon/定时任务定期调用(如每日检测一次)。
    """
    if warn_days is None:
        warn_days = _alert_threshold("cert_days", 30, 1, 365)
    try:
        result = check_certificates_expiry(warn_days=warn_days)
        expiring = result.get("expiring", [])
        expired = result.get("expired", [])
        expiring_count = result.get("expiring_count", 0)
        expired_count = result.get("expired_count", 0)
        if expiring_count == 0 and expired_count == 0:
            return {"expiring": 0, "expired": 0, "alerted": False, "sent": 0,
                    "message": "无即将到期或已过期证书"}
        # 有已过期证书时触发 critical 级告警, 仅即将到期时 high 级
        level = "critical" if expired_count > 0 else "high"
        title = "证书到期告警(%s)" % ("已过期 %d 个" % expired_count if expired_count > 0 else "即将到期 %d 个" % expiring_count)
        message = "检测到证书即将到期或已过期:\n"
        if expired_count > 0:
            message += "已过期 %d 个(需立即处理):\n" % expired_count
            for c in expired[:3]:
                message += "- %s(过期于 %s)\n" % (c.get("path", "?"), c.get("not_after", "?"))
        if expiring_count > 0:
            message += "即将到期 %d 个(需优先处理):\n" % expiring_count
            for c in expiring[:3]:
                message += "- %s(剩 %d 天)\n" % (c.get("path", "?"), c.get("days_left", 0))
        alert_result = trigger_alert("cert_expiring", title, message, source="cert")
        return {
            "expiring": expiring_count,
            "expired": expired_count,
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"expiring": 0, "expired": 0, "alerted": False, "sent": 0,
                "message": "检测证书到期失败: %s" % e}


def check_and_alert_security_update(min_count=None):
    """检测安全更新并按规则触发告警(security_update 规则)。

    参数 min_count: 触发告警的最小更新数(0.1.1-12 功能拓展, 缺省从 policy
      alert.update_min_count 读取, 默认 1 保持兼容)。1~100, 设为如 5 表示
      凑够 5 个安全更新才告警, 防个别更新频繁打扰。
    返回 {count, alerted, sent, min_count}: count 为安全更新数,
    alerted=True 表示已触发告警(达阈值时)。
    供 daemon/定时任务定期调用(如每日检测一次)。
    """
    if min_count is None:
        min_count = _alert_threshold("update_min_count", 1, 1, 100)
    try:
        result = check_security_updates()
        if "error" in result:
            return {"count": 0, "alerted": False, "sent": 0, "min_count": min_count,
                    "message": result["error"]}
        count = result.get("count", 0)
        updates = result.get("updates", [])
        if count == 0:
            return {"count": 0, "alerted": False, "sent": 0, "min_count": min_count,
                    "message": "无安全更新"}
        # 最小数量阈值(0.1.1-12): 未达阈值不告警, 仅返回统计(防个别更新频繁打扰)
        if count < min_count:
            return {"count": count, "alerted": False, "sent": 0, "min_count": min_count,
                    "message": "安全更新 %d 个未达告警阈值 %d, 不发送" % (count, min_count)}
        title = "安全更新告警(%d 个)" % count
        message = "检测到 %d 个安全更新可用, 建议尽快更新:\n" % count
        for u in updates[:5]:
            message += "- %s -> %s(%s)\n" % (u.get("name", "?"), u.get("version", "?"), u.get("repo", "?"))
        if count > 5:
            message += "... 共 %d 个安全更新, 详见系统管理 -> 系统更新\n" % count
        alert_result = trigger_alert("security_update", title, message, source="update")
        return {
            "count": count,
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "min_count": min_count,
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"count": 0, "alerted": False, "sent": 0, "min_count": min_count,
                "message": "检测安全更新失败: %s" % e}


def _critical_services_default():
    """读取关键服务默认列表(0.1.1-12 功能拓展): 优先 policy alert.critical_services,
    支持逗号分隔字符串或列表, 缺省 sshd/rsyslog/crond/auditd/firewalld。
    policy 读取失败/为空时回退内置默认(保证告警可用)。"""
    builtin = ["sshd.service", "rsyslog.service", "crond.service",
               "auditd.service", "firewalld.service"]
    try:
        from policy_config import get_policy
        val = get_policy("alert.critical_services", None)
        if val is None:
            return builtin
        if isinstance(val, str):
            items = [s.strip() for s in val.split(",") if s.strip()]
        elif isinstance(val, (list, tuple)):
            items = [str(s).strip() for s in val if str(s).strip()]
        else:
            return builtin
        # 校验每项为合法服务名格式(防 policy 误配注入), 且统一补 .service 后缀
        import re as _re
        cleaned = []
        for it in items:
            if _re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$", it):
                cleaned.append(it if it.endswith(".service") else it + ".service")
        return cleaned if cleaned else builtin
    except Exception:
        return builtin


def check_and_alert_service_failed(critical_services=None):
    """检测关键服务失败并按规则触发告警(service_failed 规则)。

    参数 critical_services: 关键服务列表(缺省经 _critical_services_default 从
      policy alert.critical_services 读取, 兜底 sshd/rsyslog/crond/auditd/firewalld)。
    返回 {failed, alerted, sent}: failed 为失败服务数,
    alerted=True 表示已触发告警(有关键服务失败时)。
    供 daemon/定时任务定期调用(如每 5 分钟检测一次)。
    """
    if critical_services is None:
        critical_services = _critical_services_default()
    try:
        failed_services = []
        for svc in critical_services:
            status = get_service_status(svc)
            if status.get("status") == "failed":
                failed_services.append({
                    "name": svc,
                    "status": status.get("status"),
                    "description": status.get("description", ""),
                })
        if not failed_services:
            return {"failed": 0, "alerted": False, "sent": 0,
                    "message": "关键服务全部正常"}
        title = "关键服务失败告警(%d 个)" % len(failed_services)
        message = "检测到 %d 个关键服务处于失败状态:\n" % len(failed_services)
        for svc in failed_services:
            message += "- %s(%s)\n" % (svc["name"], svc.get("description", "")[:60])
        message += "建议检查服务状态并重启: 系统管理 -> 服务健康"
        alert_result = trigger_alert("service_failed", title, message, source="service")
        return {
            "failed": len(failed_services),
            "alerted": alert_result["triggered"],
            "sent": alert_result["sent"],
            "channels": alert_result.get("channels", []),
            "message": alert_result["message"],
        }
    except Exception as e:
        return {"failed": 0, "alerted": False, "sent": 0,
                "message": "检测关键服务失败: %s" % e}


def test_alert_rule(rule_name):
    """试运行单条告警规则(0.1.1-12 功能拓展): 立即检测该规则会不会触发, 不真发告警。

    场景: 运维改完规则配置(阈值/级别/启用)后想验证"这条规则现在会不会触发、
    触发了发什么内容", 不用等真实巡检周期。试运行真实执行检测逻辑(读当前
    磁盘/CPU/证书等状态), 但拦截实际发送(临时禁用渠道), 返回检测结论。

    参数 rule_name: 规则名(fix_failed/check_failed_high/integrity_change/
      cert_expiring/security_update/disk_full/inode_full/cpu_high/mem_high/service_failed)。
    返回 {rule, triggered, would_alert, detail, message, dry_run: True}:
      triggered=True 表示当前系统状态下该规则会触发告警; detail 为检测到的
      具体数据(如超阈值挂载点数); 全程不发送任何渠道消息(渠道被临时拦截)。
    """
    # 规则名 -> (检测函数, 巡检键名): fix_failed/check_failed_high 无实时检测
    # (它们由加固/检测流程触发, 非周期巡检), 试运行仅支持有巡检检测函数的规则。
    _RULE_CHECKS = {
        "integrity_change": check_and_alert_integrity,
        "cert_expiring": check_and_alert_cert_expiry,
        "security_update": check_and_alert_security_update,
        "service_failed": check_and_alert_service_failed,
        "disk_full": check_and_alert_disk_full,
        "inode_full": check_and_alert_inode_full,
        "cpu_high": check_and_alert_cpu_high,
        "mem_high": check_and_alert_mem_high,
    }
    if rule_name not in DEFAULT_ALERT_CONFIG["rules"]:
        return {"rule": rule_name, "triggered": False, "would_alert": False,
                "dry_run": True, "error": "非法规则名(支持 %s)" % "/".join(DEFAULT_ALERT_CONFIG["rules"])}
    if rule_name not in _RULE_CHECKS:
        return {"rule": rule_name, "triggered": False, "would_alert": False,
                "dry_run": True,
                "message": "规则 %s 由加固/检测流程触发(非周期巡检), 无独立试运行; 可用一键巡检验证" % rule_name}
    # 临时拦截实际发送(保存原函数, 试运行后恢复, 防影响后续真实告警)
    original_send = _send_alert_to_channel
    intercepted = []
    def _dry_run_send(channel, cfg, title, message):
        intercepted.append({"channel": channel, "title": title,
                            "message_preview": (message or "")[:100]})
        return True, "dry-run(试运行拦截, 未真发)"
    check_fn = _RULE_CHECKS[rule_name]
    try:
        # 注意: 仅拦截本进程的后续发送, 不改配置; 试运行的检测是真实读系统状态
        globals()['_send_alert_to_channel'] = _dry_run_send
        result = check_fn()
    except Exception as e:
        return {"rule": rule_name, "triggered": False, "would_alert": False,
                "dry_run": True, "error": "检测执行异常: %s: %s" % (type(e).__name__, e)}
    finally:
        globals()['_send_alert_to_channel'] = original_send
    # 解析检测结果(各 check_and_alert 返回结构略异, 取共性字段)
    triggered = bool(result.get("alerted")) if isinstance(result, dict) else False
    detail_parts = []
    for key in ("over", "failed", "expiring", "count", "threshold", "streak"):
        if isinstance(result, dict) and key in result:
            detail_parts.append("%s=%s" % (key, result[key]))
    detail = ", ".join(detail_parts) if detail_parts else result.get("message", "") if isinstance(result, dict) else ""
    return {
        "rule": rule_name,
        "triggered": triggered,
        "would_alert": triggered,
        "dry_run": True,
        "detail": detail,
        "result": result,
        "intercepted_channels": intercepted,
        "message": "试运行: 当前状态%s触发该规则%s" % (
            "会" if triggered else "不会",
            "(已拦截 %d 条渠道发送)" % len(intercepted) if triggered else ""),
    }


def test_all_alert_rules():
    """批量试运行全部告警规则(0.1.1-12 功能拓展): 一次看所有规则当前触发状态。

    与单规则试运行(test_alert_rule)互补: 改完整体告警配置(阈值/渠道/启停)后
    一键批量验证, 返回各规则"会/不会触发"的汇总, 全程拦截实际发送(不真发)。
    返回 {rules: {name: {triggered, would_alert, detail}}, triggered_count, dry_run}。
    复用 run_all_alert_checks 的 8 个巡检检测, 但拦截发送(与单规则试运行同机制)。
    """
    _RULE_CHECKS = (
        ("integrity_change", check_and_alert_integrity),
        ("cert_expiring", check_and_alert_cert_expiry),
        ("security_update", check_and_alert_security_update),
        ("service_failed", check_and_alert_service_failed),
        ("disk_full", check_and_alert_disk_full),
        ("inode_full", check_and_alert_inode_full),
        ("cpu_high", check_and_alert_cpu_high),
        ("mem_high", check_and_alert_mem_high),
    )
    # 拦截实际发送(与 test_alert_rule 同机制, finally 恢复防泄漏)
    original_send = _send_alert_to_channel
    intercepted = {"count": 0}
    def _dry_run_send(channel, cfg, title, message):
        intercepted["count"] += 1
        return True, "dry-run(批量试运行拦截)"
    results = {}
    try:
        globals()['_send_alert_to_channel'] = _dry_run_send
        for name, check_fn in _RULE_CHECKS:
            try:
                r = check_fn()
                triggered = bool(r.get("alerted")) if isinstance(r, dict) else False
                detail_parts = []
                for key in ("over", "failed", "expiring", "count", "threshold"):
                    if isinstance(r, dict) and key in r:
                        detail_parts.append("%s=%s" % (key, r[key]))
                results[name] = {
                    "triggered": triggered,
                    "would_alert": triggered,
                    "detail": ", ".join(detail_parts) if detail_parts else r.get("message", "") if isinstance(r, dict) else "",
                }
            except Exception as e:
                results[name] = {"triggered": False, "would_alert": False,
                                 "error": "%s: %s" % (type(e).__name__, e)}
    finally:
        globals()['_send_alert_to_channel'] = original_send
    triggered_count = sum(1 for r in results.values() if r.get("triggered"))
    return {
        "rules": results,
        "triggered_count": triggered_count,
        "total_rules": len(results),
        "dry_run": True,
        "intercepted_sends": intercepted["count"],
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "message": "批量试运行: %d/%d 条规则会触发(拦截 %d 条渠道发送, 未真发)" % (
            triggered_count, len(results), intercepted["count"]),
    }


def run_all_alert_checks():
    """执行全部告警检查(文件完整性/证书/安全更新/关键服务, 一键巡检)。

    返回 {integrity: {...}, cert: {...}, update: {...}, service: {...},
          total_alerts, total_sent, ts}:
    供 daemon/定时任务一键巡检(如每日一次全面检查), 汇总各告警触发结果。

    单项检查异常容错(修复一项崩掉整个巡检): 某项内部异常(磁盘错误/
    服务查询失败)只标记该项失败, 其余检查继续执行(与 daemon 单轮
    巡检容错同口径), 并记录 error 字段供排查。
    """
    checks = (
        ("integrity", check_and_alert_integrity),
        ("cert", check_and_alert_cert_expiry),
        ("update", check_and_alert_security_update),
        ("service", check_and_alert_service_failed),
        ("disk", check_and_alert_disk_full),  # 0.1.1-11 功能优化: 补齐 disk_full 规则实现
        ("inode", check_and_alert_inode_full),  # 0.1.1-12 功能拓展: inode_full 规则(inode 使用率监控)
        ("cpu", check_and_alert_cpu_high),  # 0.1.1-12 功能拓展: cpu_high 规则(连续 N 次超阈值防抖)
        ("memory", check_and_alert_mem_high),  # 0.1.1-12 功能拓展: mem_high 规则
    )
    results = {}
    for name, check_fn in checks:
        try:
            results[name] = check_fn()
        except Exception as e:
            # 单项失败不中断巡检: 标记该项错误, 其余继续
            results[name] = {"alerted": False, "sent": 0,
                             "error": "%s: %s" % (type(e).__name__, e)}
    total_alerts = sum(1 for r in results.values() if r.get("alerted"))
    total_sent = sum(r.get("sent", 0) for r in results.values())
    results["total_alerts"] = total_alerts
    results["total_sent"] = total_sent
    results["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    # 巡检结果落盘(0.1.1-12 功能拓展): 保留最近 20 次, 供前端回看上次巡检结论
    # (现在结果只在弹窗显示, 刷新即丢); 失败不阻断巡检本身。
    try:
        _record_alert_check_result(results)
    except Exception:
        pass
    return results


_ALERT_CHECK_HISTORY_FILE = os.path.join(LOG_DIR, "alert_check_history.jsonl")
_ALERT_CHECK_HISTORY_MAX = 20  # 保留最近 20 次巡检(轮转)

def _record_alert_check_result(results):
    """记录一键巡检结果到历史(0.1.1-12 功能拓展, JSONL 追加+轮转)。

    只存摘要(各规则 triggered/sent + 总览), 不存完整 detail(防文件臃肿)。
    """
    summary = {
        "ts": results.get("ts"),
        "ts_epoch": int(time.time()),
        "total_alerts": results.get("total_alerts", 0),
        "total_sent": results.get("total_sent", 0),
        "checks": {},
    }
    for name, r in results.items():
        if name.startswith("total_") or name == "ts" or not isinstance(r, dict):
            continue
        summary["checks"][name] = {
            "alerted": bool(r.get("alerted")),
            "sent": r.get("sent", 0),
            "error": r.get("error"),
        }
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        from base_function import file_lock
        with file_lock(_ALERT_CHECK_HISTORY_FILE):
            with open(_ALERT_CHECK_HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(summary, ensure_ascii=False) + "\n")
            # 轮转(保留最近 20 次)
            try:
                with open(_ALERT_CHECK_HISTORY_FILE, encoding="utf-8") as f:
                    lines = f.readlines()
                if len(lines) > _ALERT_CHECK_HISTORY_MAX:
                    tmp = _ALERT_CHECK_HISTORY_FILE + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.writelines(lines[-_ALERT_CHECK_HISTORY_MAX:])
                    os.replace(tmp, _ALERT_CHECK_HISTORY_FILE)
            except (IOError, OSError):
                pass
    except (IOError, OSError):
        pass


def get_alert_check_history(limit=5):
    """查询最近几次一键巡检结果(0.1.1-12 功能拓展, 最新在前)。

    返回 {history: [{ts, total_alerts, total_sent, checks: {rule: {alerted, sent, error}}}],
          total}。供前端在告警页显示"上次巡检: X 分钟前, 触发 N 条"。
    """
    limit = max(1, min(int(limit or 5), 20))
    history = []
    if not os.path.exists(_ALERT_CHECK_HISTORY_FILE):
        return {"history": [], "total": 0}
    try:
        with open(_ALERT_CHECK_HISTORY_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    history.append(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    continue
    except (IOError, OSError):
        return {"history": [], "total": 0, "error": "读取巡检历史失败"}
    history.reverse()  # 最新在前(文件追加顺序反转)
    return {"history": history[:limit], "total": len(history)}


# ============ auditd 审计策略配置(0.1.1-11 功能扩充 B) ============

_AUDITD_CONF = "/etc/audit/auditd.conf"

# auditd 可配置项白名单(键 → (类型, 范围/枚举, 说明));
# 只允许修改这些项, 防注入非法键破坏 auditd 启动
_AUDITD_EDITABLE_KEYS = {
    "max_log_file": ("int", (1, 1024), "单日志文件大小(MB)"),
    "num_logs": ("int", (2, 1024), "日志保留份数"),
    "max_log_file_action": ("enum", ("ignore", "syslog", "suspend", "rotate", "keep_logs"),
                            "日志写满后的动作"),
    "space_left": ("int", (1, 102400), "磁盘剩余空间告警阈值(MB)"),
    "space_left_action": ("enum", ("ignore", "syslog", "rotate", "email", "exec",
                                    "suspend", "single", "halt"),
                          "磁盘不足时的动作"),
    "admin_space_left": ("int", (1, 102400), "管理员级磁盘告警阈值(MB)"),
    "admin_space_left_action": ("enum", ("ignore", "syslog", "rotate", "email",
                                          "exec", "suspend", "single", "halt"),
                                "管理员级磁盘不足动作"),
    "disk_full_action": ("enum", ("ignore", "syslog", "rotate", "exec",
                                   "suspend", "single", "halt"),
                         "磁盘满时的动作"),
    "disk_error_action": ("enum", ("ignore", "syslog", "exec", "suspend",
                                    "single", "halt"),
                          "磁盘错误时的动作"),
    "flush": ("enum", ("none", "incremental", "incremental_async", "data",
                        "sync", "none_async"),
              "日志刷盘策略"),
    "freq": ("int", (0, 1000), "刷盘频率(条, 0=每次)"),
    "log_format": ("enum", ("raw", "enriched", "nolog"), "日志格式"),
    "write_logs": ("bool", None, "是否写日志(yes/no)"),
    "sync": ("enum", ("yes", "no"), "是否同步写"),
    "priority_boost": ("int", (0, 20), "审计进程优先级提升"),
    "name_format": ("enum", ("none", "hostname", "fqd", "numeric", "user"),
                    "日志节点名格式"),
    "tcp_listen_port": ("int", (1, 65535), "audispd 监听端口"),
    "tcp_listen_queue": ("int", (1, 1024), "audispd 监听队列长度"),
}


def get_auditd_config():
    """读取 auditd.conf 当前配置(返回可编辑项的当前值 + 是否启用)。

    返回 {config: {key: value}, file_exists, editable: {key: {type, range, desc}},
          service_active}: config 当前值(仅白名单键), editable 各键的可编辑元数据
    (供前端渲染表单), service_active auditd 服务是否运行。
    """
    current = {}
    file_exists = os.path.exists(_AUDITD_CONF)
    if file_exists:
        try:
            with open(_AUDITD_CONF, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, val = line.partition("=")
                    key = key.strip()
                    val = val.strip()
                    if key in _AUDITD_EDITABLE_KEYS:
                        current[key] = val
        except (IOError, OSError):
            pass
    # 服务状态
    service_active = False
    try:
        rc, _ = _run("systemctl is-active auditd 2>/dev/null")
        service_active = (rc == 0)
    except Exception:
        pass
    editable = {}
    for key, (typ, rng, desc) in _AUDITD_EDITABLE_KEYS.items():
        editable[key] = {"type": typ, "range": rng, "desc": desc,
                         "current": current.get(key, "")}
    return {
        "config": current,
        "file_exists": file_exists,
        "editable": editable,
        "service_active": service_active,
        "conf_path": _AUDITD_CONF,
    }


def set_auditd_config(key, value):
    """修改 auditd.conf 指定配置项(白名单校验 + 原子写 + 备份 + 重启 auditd)。

    参数:
      key    配置键(必须在 _AUDITD_EDITABLE_KEYS 白名单)
      value  新值(按类型/范围校验: int 钳制, enum 必须在枚举集, bool 转 yes/no)
    返回 (success, message)。高危操作记录审计日志。
    """
    if key not in _AUDITD_EDITABLE_KEYS:
        return False, "非法配置键: %s(允许: %s)" % (
            key, ", ".join(sorted(_AUDITD_EDITABLE_KEYS.keys())[:6]) + "...")
    typ, rng, desc = _AUDITD_EDITABLE_KEYS[key]
    # 类型/范围校验与清洗
    if typ == "int":
        try:
            iv = int(value)
        except (TypeError, ValueError):
            return False, "键 %s 需要整数, 收到: %r" % (key, value)
        lo, hi = rng
        value = str(max(lo, min(iv, hi)))
    elif typ == "enum":
        value = str(value).strip().lower()
        if value not in rng:
            return False, "键 %s 非法值: %r(允许: %s)" % (key, value, "/".join(rng))
    elif typ == "bool":
        sv = str(value).strip().lower()
        if sv in ("true", "1", "yes"):
            value = "yes"
        elif sv in ("false", "0", "no"):
            value = "no"
        else:
            return False, "键 %s 需要布尔(yes/no), 收到: %r" % (key, value)
    if not os.path.exists(_AUDITD_CONF):
        return False, "auditd 配置文件不存在: %s" % _AUDITD_CONF
    try:
        # 备份
        from file_utils import atomic_write_text
        import shutil
        bak = _AUDITD_CONF + ".bak"
        try:
            shutil.copy2(_AUDITD_CONF, bak)
        except OSError:
            pass
        # 读取并替换/追加目标键
        with open(_AUDITD_CONF, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
        new_lines = []
        replaced = False
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k, _, _v = stripped.partition("=")
                if k.strip() == key:
                    new_lines.append("%s = %s\n" % (key, value))
                    replaced = True
                    continue
            new_lines.append(line)
        if not replaced:
            if new_lines and not new_lines[-1].endswith("\n"):
                new_lines[-1] += "\n"
            new_lines.append("%s = %s\n" % (key, value))
        atomic_write_text(_AUDITD_CONF, "".join(new_lines), preserve_mode=True)
        # 重启 auditd 生效(失败不阻塞配置已写入, 提示手动重启)
        restart_msg = "已重启 auditd 生效"
        try:
            _run("systemctl restart auditd >/dev/null 2>&1")
        except Exception:
            restart_msg = "配置已写入, 请手动重启 auditd 生效"
        # 0.1.1-11 功能扩充: auditd 配置与 policy audit.* 键打通
        # max_log_file/num_logs 是 AUDIT_LOG_ROTATE(#291) 的加固目标参数,
        # 此处同步写 policy, 使该加固项 check/run 目标与新值一致(改策略即改加固目标);
        # 同步失败不阻塞 auditd 配置已写入(仅记录, 不影响主流程)
        policy_sync_msg = ""
        if key in ("max_log_file", "num_logs"):
            try:
                from policy_config import set_policy
                ok, pmsg = set_policy("audit.%s" % key, int(value))
                if ok:
                    policy_sync_msg = ", 已同步 policy audit.%s(加固项 #291 目标同步更新)" % key
                else:
                    policy_sync_msg = ", policy 同步失败: %s" % pmsg
            except Exception as e:
                policy_sync_msg = ", policy 同步异常: %s" % e
        # 审计日志
        try:
            import audit_log
            audit_log.record("set_auditd_config", 0, "success",
                             detail="auditd %s=%s" % (key, value))
        except Exception:
            pass
        return True, "auditd %s 已设为 %s, %s%s" % (key, value, restart_msg, policy_sync_msg)
    except (IOError, OSError) as e:
        return False, "写入 auditd 配置失败: %s" % e


# ============ 内核参数配置策略(0.1.1-11 功能扩充 C) ============

# sysctl 可编辑内核参数白名单(键 → (类型, 范围, 说明, 是否需要 root 写));
# 安全基线相关的关键内核参数, 防注入非法键导致内核不稳
_SYSCTL_EDITABLE_KEYS = {
    "net.ipv4.ip_forward": ("int", (0, 1), "IPv4 转发(0=禁/1=允许)"),
    "net.ipv4.tcp_syncookies": ("int", (0, 1), "SYN Cookies(防 SYN 洪泛)"),
    "net.ipv4.icmp_echo_ignore_all": ("int", (0, 1), "禁 ping(0=允许/1=禁)"),
    "net.ipv4.conf.all.accept_redirects": ("int", (0, 1), "ICMP 重定向(0=拒)"),
    "net.ipv4.conf.all.accept_source_route": ("int", (0, 1), "源路由(0=禁)"),
    "net.ipv4.conf.all.rp_filter": ("int", (0, 2), "反向路径过滤(0关/1严/2松)"),
    "net.ipv4.tcp_max_syn_backlog": ("int", (128, 65535), "SYN 半连接队列上限"),
    "net.ipv4.tcp_syn_retries": ("int", (1, 10), "SYN 重试次数"),
    "net.core.somaxconn": ("int", (128, 65535), "监听队列上限"),
    "kernel.kexec_load_disabled": ("int", (0, 1), "禁 kexec 加载新内核"),
    "kernel.randomize_va_space": ("int", (0, 2), "ASLR(0关/1半/2全)"),
    "kernel.yama.ptrace_scope": ("int", (0, 3), "ptrace 限制(0~3)"),
    "fs.suid_dumpable": ("int", (0, 2), "suid 程序 core dump(0=禁)"),
    "vm.swappiness": ("int", (0, 100), "交换倾向(0~100)"),
    "kernel.sysrq": ("int", (0, 1), "SysRq 魔术键(0=禁)"),
}


def set_sysctl_param(key, value, persist=True):
    """设置内核参数(sysctl -w + 可选持久化到 /etc/sysctl.d/)。

    参数:
      key      内核参数名(必须在 _SYSCTL_EDITABLE_KEYS 白名单)
      value    新值(int 类型, 范围钳制)
      persist  是否持久化到 /etc/sysctl.d/99-security-baseline.conf(重启后保留);
               False 仅运行时生效(临时调整, 重启失效, 适合临时试用)
    返回 (success, message)。高危操作记录审计日志。
    """
    if key not in _SYSCTL_EDITABLE_KEYS:
        return False, "非法内核参数: %s(白名单外不允许修改)" % key
    typ, rng, desc = _SYSCTL_EDITABLE_KEYS[key]
    try:
        iv = int(value)
    except (TypeError, ValueError):
        return False, "参数 %s 需要整数, 收到: %r" % (key, value)
    lo, hi = rng
    iv = max(lo, min(iv, hi))
    value = str(iv)
    # 运行时生效
    rc, out = _run("sysctl -w %s=%s 2>&1" % (key, value))
    if rc != 0:
        err = out[0] if out else "未知错误"
        return False, "sysctl -w 失败: %s" % err
    persist_msg = "仅运行时生效(重启失效)"
    if persist:
        # 持久化到 sysctl.d(覆盖式更新该文件的同名键)
        try:
            conf_dir = "/etc/sysctl.d"
            conf_file = os.path.join(conf_dir, "99-security-baseline.conf")
            os.makedirs(conf_dir, exist_ok=True)
            lines = []
            if os.path.exists(conf_file):
                with open(conf_file, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            new_lines = []
            replaced = False
            for line in lines:
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and "=" in stripped:
                    k, _, _v = stripped.partition("=")
                    if k.strip() == key:
                        new_lines.append("%s = %s\n" % (key, value))
                        replaced = True
                        continue
                new_lines.append(line)
            if not replaced:
                if new_lines and not new_lines[-1].endswith("\n"):
                    new_lines[-1] += "\n"
                new_lines.append("%s = %s\n" % (key, value))
            from file_utils import atomic_write_text
            atomic_write_text(conf_file, "".join(new_lines), preserve_mode=True)
            persist_msg = "已持久化到 %s(重启保留)" % conf_file
        except (IOError, OSError) as e:
            persist_msg = "持久化失败(%s), 仅运行时生效" % e
    # 审计日志
    try:
        import audit_log
        audit_log.record("set_sysctl_param", 0, "success",
                         detail="sysctl %s=%s (%s)" % (key, value, persist_msg))
    except Exception:
        pass
    return True, "内核参数 %s 已设为 %s(%s): %s" % (key, value, desc, persist_msg)


# ============ 审计日志读取与统计(0.1.1-11 功能扩充 D) ============

_AUDIT_LOG_FILE = "/var/log/audit/audit.log"

# 审计事件类型中文映射(常见 type 值 → 说明)
_AUDIT_TYPE_NAMES = {
    "SYSCALL": "系统调用",
    "EXECVE": "命令执行",
    "USER_AUTH": "用户认证",
    "USER_LOGIN": "用户登录",
    "USER_LOGOUT": "用户登出",
    "USER_ACCT": "账户操作",
    "USER_CMD": "用户命令",
    "CRED_ACQ": "获取凭证",
    "CRED_DISP": "释放凭证",
    "CRED_REFR": "刷新凭证",
    "LOGIN": "登录",
    "LOGOUT": "登出",
    "AVC": "SELinux 拒绝",
    "SERVICE_START": "服务启动",
    "SERVICE_STOP": "服务停止",
    "CONFIG_CHANGE": "配置变更",
    "DAC_VIOLATION": "DAC 越权",
    "MAC_STATUS": "MAC 状态",
    "ANOM_ABEND": "异常终止",
    "ADD_USER": "添加用户",
    "DEL_USER": "删除用户",
    "ADD_GROUP": "添加组",
    "DEL_GROUP": "删除组",
    "CHGRP_ID": "改组 ID",
    "CHUSER_ID": "改用户 ID",
    "USR_CONFIG": "用户配置",
    "GRP_CONFIG": "组配置",
    "NETFILTER_CFG": "防火墙配置",
    "CRYPTO_KEY_USER": "加密密钥",
    "SYSTEM_BOOT": "系统启动",
    "SYSTEM_RUNLEVEL": "运行级别",
    "SYSTEM_SHUTDOWN": "系统关机",
}


def _parse_audit_line(line):
    """解析单行 audit.log 记录(提取 type/time/关键字段)。

    audit.log 格式: type=TYPE msg=audit(epoch.seq:serial): key=value ...
    返回 {type, ts_epoch, serial, fields: {key: value}} 或 None(非记录行)。
    """
    line = line.strip()
    if not line or "=" not in line:
        return None
    try:
        # 提取 type
        rec_type = None
        ts_epoch = 0
        serial = 0
        if line.startswith("type="):
            first, _, rest = line.partition(" ")
            rec_type = first.split("=", 1)[1]
        # 提取 msg=audit(epoch.seq:serial)
        import re
        m = re.search(r"msg=audit\((\d+)\.(\d+):(\d+)\)", line)
        if m:
            ts_epoch = int(m.group(1))
            serial = int(m.group(3))
        # 提取关键字段(常见有用的: exe/comm/uid/auid/ses/res/result/success)
        fields = {}
        for key in ("exe", "comm", "uid", "auid", "ses", "res", "result",
                    "success", "terminal", "hostname", "addr", "name", "path"):
            mm = re.search(r'\b%s=("[^"]*"|\S+)' % key, line)
            if mm:
                fields[key] = mm.group(1).strip('"')
        if rec_type is None and not fields:
            return None
        return {"type": rec_type or "UNKNOWN", "ts_epoch": ts_epoch,
                "serial": serial, "fields": fields}
    except (ValueError, IndexError):
        return None


def get_audit_log_stats(hours=24, limit=500):
    """读取系统审计日志并按类型统计(0.1.1-11 功能扩充 D)。

    从 /var/log/audit/audit.log 流式读取最近记录(不加载全文件防 OOM),
    按 type 分组统计数量, 并返回最近 N 条事件明细。

    参数:
      hours  统计最近 N 小时的事件(默认 24, 范围 1~168)
      limit  返回明细的最大条数(默认 500, 范围 10~2000)
    返回:
      {file_exists, total_parsed, type_stats: [{type, name, count}],
       recent: [{ts, type, name, summary}], hours, note}
      file_exists=False 时提示 auditd 未安装/未启用。
    """
    result = {
        "file_exists": False, "total_parsed": 0, "type_stats": [],
        "recent": [], "hours": hours, "note": "",
    }
    if not os.path.exists(_AUDIT_LOG_FILE):
        result["note"] = "auditd 未安装或未启用(日志文件不存在: %s)" % _AUDIT_LOG_FILE
        return result
    result["file_exists"] = True
    # 范围防护
    hours = max(1, min(int(hours or 24), 168))
    limit = max(10, min(int(limit or 500), 2000))
    result["hours"] = hours

    # 时间阈值(仅统计最近 N 小时)
    cutoff = time.time() - hours * 3600

    # 流式读尾部(大文件不全量加载; 用 deque 保最后 N 行做解析)
    from collections import deque
    tail = deque(maxlen=20000)  # 解析最近 2 万行(足够覆盖 24h 典型量)
    try:
        from file_utils import check_file_size
        try:
            check_file_size(_AUDIT_LOG_FILE, max_size=200 * 1024 * 1024)  # 200MB
            with open(_AUDIT_LOG_FILE, encoding="utf-8", errors="replace") as f:
                for line in f:
                    tail.append(line)
        except ValueError:
            # 超大文件: 流式读尾部(deque 内存恒定)
            with open(_AUDIT_LOG_FILE, encoding="utf-8", errors="replace") as f:
                for line in f:
                    tail.append(line)
    except (IOError, OSError) as e:
        result["note"] = "读取审计日志失败: %s" % e
        return result

    # 解析 + 按类型统计 + 收集最近事件
    from collections import Counter
    type_counter = Counter()
    recent = []
    parsed = 0
    for line in tail:
        rec = _parse_audit_line(line)
        if rec is None:
            continue
        # 时间过滤(仅最近 N 小时; ts_epoch=0 的无法判断时间, 跳过)
        if rec["ts_epoch"] > 0 and rec["ts_epoch"] < cutoff:
            continue
        parsed += 1
        rtype = rec["type"]
        type_counter[rtype] += 1
        recent.append(rec)

    result["total_parsed"] = parsed
    # 类型统计(按数量降序)
    type_stats = []
    for rtype, count in type_counter.most_common(20):
        type_stats.append({
            "type": rtype,
            "name": _AUDIT_TYPE_NAMES.get(rtype, rtype),
            "count": count,
        })
    result["type_stats"] = type_stats
    # 最近事件(按时间倒序取 limit 条, 组装摘要)
    recent_sorted = sorted(recent, key=lambda r: r.get("ts_epoch", 0), reverse=True)[:limit]
    recent_out = []
    for rec in recent_sorted:
        f = rec.get("fields", {})
        # 组装人类可读摘要(命令/用户/结果)
        summary_parts = []
        if f.get("comm"):
            summary_parts.append("命令: %s" % f["comm"])
        if f.get("exe"):
            summary_parts.append("路径: %s" % f["exe"])
        if f.get("auid"):
            summary_parts.append("用户: %s" % f["auid"])
        if f.get("res") or f.get("result") or f.get("success"):
            res = f.get("res") or f.get("result") or f.get("success")
            summary_parts.append("结果: %s" % res)
        summary = ", ".join(summary_parts) if summary_parts else "(无关键字段)"
        recent_out.append({
            "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rec["ts_epoch"])) if rec["ts_epoch"] > 0 else "-",
            "ts_epoch": rec["ts_epoch"],
            "type": rec["type"],
            "name": _AUDIT_TYPE_NAMES.get(rec["type"], rec["type"]),
            "summary": summary,
            # 0.1.1-11 功能优化: 完整字段供前端详情弹窗展示
            # (exe/comm/uid/auid/ses/res/result/success/terminal/hostname/addr/name/path)
            "fields": f,
        })
    result["recent"] = recent_out
    return result


# sysctl 安全基线目标值(0.1.1-11 功能优化: 一键恢复基线);
# 与 kernel_fixed_ext/network_fixed_ext 加固项的目标值对齐
_SYSCTL_BASELINE_VALUES = {
    "net.ipv4.ip_forward": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_all": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.tcp_max_syn_backlog": "4096",
    "net.ipv4.tcp_syn_retries": "3",
    "net.core.somaxconn": "4096",
    "kernel.kexec_load_disabled": "1",
    "kernel.randomize_va_space": "2",
    "kernel.yama.ptrace_scope": "1",
    "fs.suid_dumpable": "0",
    "vm.swappiness": "10",
    "kernel.sysrq": "0",
}


def restore_sysctl_baseline(keys=None, persist=True):
    """批量恢复内核参数到安全基线目标值(0.1.1-11 功能优化)。

    参数:
      keys     要恢复的参数列表(None=全部基线参数)
      persist  是否持久化到 /etc/sysctl.d/99-security-baseline.conf
    返回 {success, restored: [{key, value, ok, msg}], restored_count, total}:
    逐参数尝试, 单参数失败不影响其余(与巡检容错语义一致)。
    高危操作记录审计日志。
    """
    targets = keys if keys else list(_SYSCTL_BASELINE_VALUES.keys())
    restored = []
    restored_count = 0
    for key in targets:
        if key not in _SYSCTL_BASELINE_VALUES:
            restored.append({"key": key, "value": "", "ok": False,
                             "msg": "非基线参数(白名单外)"})
            continue
        target_val = _SYSCTL_BASELINE_VALUES[key]
        ok, msg = set_sysctl_param(key, target_val, persist=persist)
        restored.append({"key": key, "value": target_val, "ok": ok, "msg": msg})
        if ok:
            restored_count += 1
    # 审计日志
    try:
        import audit_log
        audit_log.record("restore_sysctl_baseline", 0,
                         "success" if restored_count == len(targets) else "failed",
                         detail="恢复内核参数基线: 成功 %d/%d" % (restored_count, len(targets)))
    except Exception:
        pass
    return {
        "success": restored_count == len(targets),
        "restored": restored,
        "restored_count": restored_count,
        "total": len(targets),
        "persist": persist,
    }


def restore_auditd_backup():
    """恢复 auditd.conf 的上次备份(.bak 文件, set_auditd_config 写入前自动创建)。

    返回 (success, message)。用于改错 auditd 配置(如日志写满动作设错导致审计丢失)
    后一键回滚到上次修改前的状态。高危操作记录审计日志。
    """
    bak = _AUDITD_CONF + ".bak"
    if not os.path.exists(bak):
        return False, "无备份文件(%s), 无法恢复(备份在首次修改配置时自动创建)" % bak
    if not os.path.exists(_AUDITD_CONF):
        return False, "auditd 配置文件不存在: %s" % _AUDITD_CONF
    try:
        import shutil
        shutil.copy2(bak, _AUDITD_CONF)
        # 重启 auditd 生效
        restart_msg = "已重启 auditd 生效"
        try:
            _run("systemctl restart auditd >/dev/null 2>&1")
        except Exception:
            restart_msg = "配置已恢复, 请手动重启 auditd 生效"
        # 审计日志
        try:
            import audit_log
            audit_log.record("restore_auditd_backup", 0, "success",
                             detail="恢复 auditd.conf 上次备份")
        except Exception:
            pass
        return True, "auditd 配置已恢复到上次备份, %s" % restart_msg
    except (IOError, OSError) as e:
        return False, "恢复备份失败: %s" % e
