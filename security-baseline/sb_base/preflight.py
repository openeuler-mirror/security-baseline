"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固前置系统检查: fix/restore 执行前验证系统环境是否满足,
# 避免加固到一半因环境问题失败(磁盘满/权限不足/依赖命令缺失)。
#
# 检查项:
#   1. root 权限(加固必须)
#   2. 磁盘空间(快照/备份需要, 至少 100MB 可用)
#   3. 关键目录可写(/etc, /var/log, 快照根目录)
#   4. 依赖命令存在(systemctl/grep/sed, 可选 semanage/iptables)
#   5. 文件系统非只读挂载
import os
import shutil
import sys

# 检查严重级别
LEVEL_ERROR = "error"    # 必须满足, 否则拒绝执行
LEVEL_WARNING = "warning"  # 建议满足, 不满足仅警告


def check_root():
    """检查是否 root 权限。"""
    if os.geteuid() != 0:
        return (LEVEL_ERROR, "需要 root 权限执行加固(当前 euid=%d)" % os.geteuid())
    return None


def check_disk_space(path="/", min_mb=100):
    """检查磁盘空间是否充足。"""
    try:
        usage = shutil.disk_usage(path)
        free_mb = usage.free / (1024 * 1024)
        if free_mb < min_mb:
            return (LEVEL_ERROR, "磁盘空间不足: %s 剩余 %.1fMB < %dMB" % (
                path, free_mb, min_mb))
    except (OSError, AttributeError):
        return (LEVEL_WARNING, "无法获取 %s 磁盘空间信息" % path)
    return None


def check_dir_writable(path):
    """检查目录是否可写。"""
    if not os.path.exists(path):
        return (LEVEL_WARNING, "目录不存在: %s" % path)
    if not os.access(path, os.W_OK):
        return (LEVEL_ERROR, "目录不可写: %s" % path)
    return None


def check_command(cmd, required=False):
    """检查命令是否存在。"""
    if shutil.which(cmd) is None:
        level = LEVEL_ERROR if required else LEVEL_WARNING
        return (level, "命令缺失: %s%s" % (cmd, " (必需)" if required else " (可选)"))
    return None


def check_filesystem_rw(path="/etc"):
    """检查文件系统是否只读挂载。"""
    try:
        test_file = os.path.join(path, ".security-baseline-rw-test")
        with open(test_file, "w") as f:
            f.write("test")
        os.remove(test_file)
    except (IOError, OSError) as e:
        return (LEVEL_ERROR, "文件系统只读或不可写: %s (%s)" % (path, e))
    return None


def check_memory(min_mb=128):
    """检查可用内存是否充足(加固涉及快照备份/并行执行, 内存不足可能 OOM)。

    防系统故障: 内存不足时快照备份/并行加固可能触发 OOM Killer 杀进程,
    导致加固中断甚至系统服务被杀。
    """
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    avail_mb = int(line.split()[1]) / 1024
                    if avail_mb < min_mb:
                        return (LEVEL_WARNING, "可用内存偏低: %.0fMB < %dMB, "
                                "大批量加固/并行执行可能触发 OOM" % (avail_mb, min_mb))
                    return None
    except (IOError, OSError, ValueError):
        return (LEVEL_WARNING, "无法获取内存信息(/proc/meminfo)")
    return None


def check_selinux_status():
    """检查 SELinux 状态并提示(加固项可能依赖/受影响)。

    防系统故障: SELinux enforcing 模式下部分加固项(改 SSH/服务配置)可能
    被 SELinux 拦截导致配置不生效或服务异常; 提示用户注意而非拒绝。
    """
    try:
        if os.path.exists("/sys/fs/selinux/enforce"):
            with open("/sys/fs/selinux/enforce", encoding="utf-8") as f:
                enforce = f.read().strip()
            if enforce == "1":
                return (LEVEL_WARNING, "SELinux 处于 enforcing 模式, "
                        "部分加固项(改SSH/服务配置)可能被 SELinux 拦截, "
                        "请确认配置后服务可正常启动")
    except (IOError, OSError):
        pass
    return None


def check_sshd_running():
    """检查 sshd 是否运行中(本次操作可能通过 SSH 连接)。

    防系统故障: 用户当前可能正通过 SSH 操作, 加固项改 SSH 配置/
    重启 sshd 可能断开当前会话; 提醒用户准备带外/本地控制台备用通道。
    """
    import subprocess
    try:
        proc = subprocess.run(["pgrep", "-x", "sshd"], capture_output=True, timeout=5)
        if proc.returncode == 0:
            # sshd 运行中, 检查当前进程是否 SSH 会话(有 SSH_CONNECTION/SSH_TTY)
            if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
                return (LEVEL_WARNING, "检测到当前正通过 SSH 远程操作, "
                        "加固项改 SSH 配置/重启 sshd 可能断开当前会话, "
                        "建议准备带外管理(IPMI/控制台)备用通道")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def check_backup_system(backup_dir="/etc/._initialbak",
                        snapshot_root="/var/lib/security-baseline/snapshots"):
    """检查备份/快照系统可用性(fix 的安全网必须能正常工作)。

    验证:
      1. 备份目录可创建可写
      2. 快照根目录可创建可写
      3. 快照 meta 文件可写(JSON 序列化可用)
    返回 (level, msg) 或 None。
    """
    # 备份目录
    try:
        os.makedirs(backup_dir, exist_ok=True)
        test_file = os.path.join(backup_dir, ".preflight-test")
        with open(test_file, "w") as f:
            f.write("test")
        os.remove(test_file)
    except (IOError, OSError) as e:
        return (LEVEL_ERROR, "备份目录不可用: %s (%s)" % (backup_dir, e))

    # 快照根目录
    try:
        os.makedirs(snapshot_root, exist_ok=True)
        test_dir = os.path.join(snapshot_root, ".preflight-test")
        os.makedirs(test_dir, exist_ok=True)
        test_file = os.path.join(test_dir, "meta.json")
        import json
        with open(test_file, "w") as f:
            json.dump({"test": True}, f)
        import shutil
        shutil.rmtree(test_dir, ignore_errors=True)
    except (IOError, OSError, TypeError) as e:
        return (LEVEL_ERROR, "快照系统不可用: %s (%s)" % (snapshot_root, e))
    return None


def verify_backup_integrity(items, backup_dir="/etc/._initialbak"):
    """验证备份完整性: 每个有 path 的加固项, 其备份文件存在且可读。

    返回 (missing, corrupted):
      missing    list[int], 无备份的项 ID
      corrupted  list[int], 备份文件不可读的项 ID
    """
    missing = []
    corrupted = []
    for fid, (item, _name) in items.items():
        path = getattr(item, "path", "")
        if not path:
            continue
        bak_file = os.path.join(backup_dir, os.path.basename(path) + "_initialbak")
        if not os.path.exists(bak_file):
            missing.append(fid)
            continue
        if not os.access(bak_file, os.R_OK):
            corrupted.append(fid)
    return missing, corrupted


def check_config_compat(items):
    """校验加固项配置版本兼容性(多版本配置适配)。

    对涉及 PAM/OpenSSH/rsyslog/sysctl 等多版本配置的加固项,
    检测当前系统实际配置文件路径与格式是否支持;
    不支持时给出警告(不强制拒绝, 因为部分项可新建配置)。

    返回 (errors, warnings, details):
      errors    list[str], 严重不兼容(应拒绝执行)
      warnings  list[str], 兼容性提示(配置文件不存在但可新建)
      details   list[dict], 每项检测结果明细
    """
    import config_compat
    errors = []
    warnings = []
    details = []

    # 配置类型与加固项的映射(哪些项涉及多版本配置)
    config_items = {
        4: "login_defs",      # 密码有效期
        5: "pam_system_auth", # 密码复杂度
        6: "pam_system_auth", # 密码锁定
        11: "rsyslog",        # 本地日志
        12: "rsyslog",        # 远程日志
        22: "sshd_config",    # 禁 root SSH
        23: "sshd_config",    # 改 SSH 端口
        25: "sysctl",         # 禁 ping
    }

    for fid, (item, _name) in items.items():
        if fid not in config_items:
            continue
        config_type = config_items[fid]
        supported, actual_path, actual_format = config_compat.is_version_supported(config_type)
        detail = {
            "id": fid,
            "description": item.description,
            "config_type": config_type,
            "supported": supported,
            "path": actual_path,
            "format": actual_format,
        }
        details.append(detail)
        if not supported:
            if actual_path is None:
                warnings.append(
                    "编号 %d %s: 配置文件 %s 不存在(可新建), 格式 %s"
                    % (fid, item.description, config_type, actual_format))
            else:
                errors.append(
                    "编号 %d %s: 配置格式不兼容 %s (路径 %s)"
                    % (fid, item.description, actual_format, actual_path))
    return errors, warnings, details


def run_preflight(snapshot_root="/var/lib/security-baseline/snapshots"):
    """执行全部前置检查。

    返回 (errors, warnings):
      errors    list[str], 必须满足但未满足的检查项(应拒绝执行)
      warnings  list[str], 建议满足的检查项(仅警告)
    """
    errors = []
    warnings = []

    checks = [
        check_root(),
        check_disk_space("/", 100),
        check_dir_writable("/etc"),
        check_dir_writable("/var/log"),
        check_filesystem_rw("/etc"),
        check_backup_system(),  # 备份/快照系统可用性(安全网)
        check_memory(128),      # 可用内存充足(防 OOM 中断加固)
        check_selinux_status(), # SELinux enforcing 提示(防配置不生效/服务异常)
        check_sshd_running(),   # SSH 远程操作警告(防断开当前会话)
        check_command("systemctl", required=True),
        check_command("grep", required=True),
        check_command("sed", required=True),
        check_command("semanage", required=False),
        check_command("iptables", required=False),
    ]
    # 快照目录可写(快照功能依赖)
    checks.append(check_dir_writable(os.path.dirname(snapshot_root) or "/"))

    for result in checks:
        if result is None:
            continue
        level, msg = result
        if level == LEVEL_ERROR:
            errors.append(msg)
        else:
            warnings.append(msg)
    return errors, warnings


def print_preflight(errors, warnings):
    """打印前置检查结果, 有 error 时返回 False。"""
    if warnings:
        for msg in warnings:
            print("  [警告] %s" % msg)
    if errors:
        for msg in errors:
            print("  [错误] %s" % msg)
        return False
    if not warnings:
        print("  前置检查全部通过")
    return True
