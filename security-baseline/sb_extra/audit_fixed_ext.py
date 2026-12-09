"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 日志与审计安全扩展加固项(ID 290~299)。
# 参考 Linux 安全加固标准(CIS/STIG/等保), 全部支持可回退。
import os
from base_function import (
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    cp_file,
    backup_file,
    reset_file,
    BaseFix,
)
from do_shell import run_shell
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir


class ENABLE_AUDITD(BaseFix):  # 启用 auditd 审计服务
    def __init__(self):
        super().__init__()
        self.id = 290
        self.path = "/etc/audit/auditd.conf"
        self.description = "启用 auditd 审计服务"
        self.severity = "high"
        self.suggestion = "启用 auditd 记录系统调用与文件访问, 满足等保审计要求"

    def run(self):
        run_shell("systemctl enable auditd >/dev/null 2>&1", False)
        run_shell("systemctl start auditd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl stop auditd >/dev/null 2>&1", False)
        run_shell("systemctl disable auditd >/dev/null 2>&1", False)

    def check(self):
        out = run_shell("systemctl is-active auditd 2>/dev/null", False)
        return out and out[0] == "active"

    def current_config(self):
        out = run_shell("systemctl is-active auditd 2>/dev/null", False)
        status = out[0] if out else "unknown"
        out2 = run_shell("systemctl is-enabled auditd 2>/dev/null", False)
        enabled = out2[0] if out2 else "unknown"
        return "active=%s, enabled=%s" % (status, enabled)


def _audit_int_policy(key, default, lo, hi):
    """读取 audit 数值策略(policy audit.*, 类型守卫 + 范围钳制 + 默认兜底)。
    供 AUDIT_LOG_ROTATE 参数化(0.1.1-11): run/check/suggestion 统一用同一参数。"""
    try:
        from policy_config import get_policy
        val = get_policy("audit.%s" % key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证加固可用)


class AUDIT_LOG_ROTATE(BaseFix):  # 审计日志轮转(防磁盘占满)
    def __init__(self):
        super().__init__()
        self.id = 291
        self.path = "/etc/audit/auditd.conf"
        # 参数化(0.1.1-11): 轮转 2 参数从 policy audit.max_log_file/num_logs 读取
        # (默认 100MB/180 份, 与原硬编码 100/5 对齐为 policy 默认值, 5 份太少易丢日志)
        max_file = _audit_int_policy("max_log_file", 100, 10, 1024)
        num_logs = _audit_int_policy("num_logs", 180, 2, 1024)
        self.description = "审计日志轮转(单文件最大 %dMB × %d 份防磁盘占满)" % (max_file, num_logs)
        self.severity = "medium"
        self.suggestion = "auditd.conf 设 max_log_file=%d + num_logs=%d, 轮转防磁盘占满" % (max_file, num_logs)

    def run(self):
        if not os.path.exists(self.path):
            return
        # run 时重读 policy(支持热更新), 设置 max_log_file 和 num_logs
        max_file = _audit_int_policy("max_log_file", 100, 10, 1024)
        num_logs = _audit_int_policy("num_logs", 180, 2, 1024)
        for key, value in (("max_log_file", str(max_file)), ("num_logs", str(num_logs))):
            line = "%s = %s" % (key, value)
            flags = grep_find("^" + key, self.path)
            if flags:
                for flag in flags:
                    sed_replace(flag, line, self.path)
            else:
                append_line(line, self.path)
        run_shell("systemctl restart auditd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass
        run_shell("systemctl restart auditd >/dev/null 2>&1", False)

    def check(self):
        if not os.path.exists(self.path):
            return True  # 无 auditd 视为满足
        # 参数化判定: 同时校验 max_log_file 与 num_logs 均达目标值(与 run 同一参数),
        # 原 check 只查 max_log_file=100 且漏查 num_logs, 判定不完整
        max_file = _audit_int_policy("max_log_file", 100, 10, 1024)
        num_logs = _audit_int_policy("num_logs", 180, 2, 1024)
        f1 = grep_find("^max_log_file = %d" % max_file, self.path)
        f2 = grep_find("^num_logs = %d" % num_logs, self.path)
        return f1 != [] and f2 != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 auditd 配置)"
        out = run_shell("grep -E '^(max_log_file|num_logs)' %s 2>/dev/null" % self.path, False)
        return "; ".join(out) if out else "(未配置轮转)"


class AUDIT_IMMUTABLE_RULES(BaseFix):  # 审计规则不可变(防篡改)
    def __init__(self):
        super().__init__()
        self.id = 292
        self.path = "/etc/audit/rules.d/99-immutable.rules"
        self.description = "审计规则不可变(防运行时篡改)"
        self.severity = "medium"
        self.suggestion = "audit 加 '-e 2' 进入不可变模式, 防运行时篡改审计规则(需谨慎, 启用后需重启才能改规则)"

    def run(self):
        # 注意: -e 2 是危险操作, 启用后审计规则不可变, 需重启才能改
        # 默认不启用, 仅作为可选加固项(需 --allow-dangerous 显式执行)
        if not os.path.exists("/etc/audit/rules.d"):
            run_shell("mkdir -p /etc/audit/rules.d", False)
        line = "-e 2"
        if not os.path.exists(self.path):
            run_shell("echo '%s' > %s" % (line, self.path), False)
        else:
            flags = grep_find("^-e", self.path)
            if not flags:
                append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        if os.path.exists(self.path):
            remove_line("^-e 2", self.path)

    def check(self):
        if not os.path.exists(self.path):
            return False
        flags = grep_find("^-e 2", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(未启用不可变模式)"
        flags = grep_find("^-e", self.path)
        return flags[-1] if flags else "(未启用)"


class LOG_SUDO_COMMANDS(BaseFix):  # 记录 sudo 命令到日志
    def __init__(self):
        super().__init__()
        self.id = 293
        self.path = "/etc/sudoers"
        self.description = "记录 sudo 命令到日志"
        self.severity = "medium"
        self.suggestion = "sudoers 加 'Defaults logfile=/var/log/sudo.log', 记录所有 sudo 命令便于审计"

    def run(self):
        line = "Defaults logfile=/var/log/sudo.log"
        flags = grep_find("^Defaults.*logfile", self.path)
        if not flags:
            append_line(line, self.path)
        else:
            for flag in flags:
                if "sudo.log" not in flag:
                    sed_replace(flag, line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^Defaults logfile", self.path)

    def check(self):
        flags = grep_find("^Defaults logfile=/var/log/sudo.log", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^Defaults.*logfile", self.path)
        if not flags:
            return "(未记录 sudo 日志)"
        return flags[-1]


class SECURE_LOG_PERMISSION(BaseFix):  # 日志文件权限 640
    def __init__(self):
        super().__init__()
        self.id = 294
        self.path = "/var/log/messages"
        self.description = "日志文件权限设为 640(防非授权读取)"
        self.severity = "medium"
        self.suggestion = "chmod 640 /var/log/messages /var/log/secure, 防非授权用户读取日志敏感信息"

    def run(self):
        for log_file in ("/var/log/messages", "/var/log/secure", "/var/log/maillog", "/var/log/cron"):
            if os.path.exists(log_file):
                run_shell("chmod 640 %s && chown root:adm %s 2>/dev/null || chown root:root %s" % (log_file, log_file, log_file), False)

    def recovery(self, backup_path=Initial_dir):
        for log_file in ("/var/log/messages", "/var/log/secure", "/var/log/maillog", "/var/log/cron"):
            if os.path.exists(log_file):
                run_shell("chmod 644 %s" % log_file, False)

    def check(self):
        import stat
        for log_file in ("/var/log/messages", "/var/log/secure"):
            if not os.path.exists(log_file):
                continue
            mode = stat.S_IMODE(os.stat(log_file).st_mode)
            if mode != 0o640:
                return False
        return True

    def current_config(self):
        out = run_shell("stat -c '%a %n' /var/log/messages /var/log/secure 2>/dev/null | head -2", False)
        return "; ".join(out) if out else "(未知)"


class DISABLE_LASTLOG(BaseFix):  # 禁用 lastlog 记录(防登录信息泄漏)
    def __init__(self):
        super().__init__()
        self.id = 295
        self.path = "/etc/login.defs"
        self.description = "禁用 lastlog 登录记录(防登录信息泄漏)"
        self.severity = "low"
        self.suggestion = "login.defs 加 'LASTLOG_ENAB no', 禁用 lastlog 防登录时间/IP 泄漏"

    def run(self):
        line = "LASTLOG_ENAB no"
        flags = grep_find("^LASTLOG_ENAB", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^LASTLOG_ENAB", self.path)

    def check(self):
        flags = grep_find("^LASTLOG_ENAB no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^LASTLOG_ENAB", self.path)
        if not flags:
            return "(未禁用 lastlog)"
        return flags[-1]


class SECURE_AUDIT_LOG_PERM(BaseFix):  # 审计日志权限 600
    def __init__(self):
        super().__init__()
        self.id = 296
        self.path = "/var/log/audit/audit.log"
        self.description = "审计日志权限设为 600"
        self.severity = "high"
        self.suggestion = "chmod 600 /var/log/audit/audit.log, 防非 root 读取审计敏感信息"

    def run(self):
        if os.path.exists(self.path):
            run_shell("chmod 600 %s && chown root:root %s" % (self.path, self.path), False)

    def recovery(self, backup_path=Initial_dir):
        if os.path.exists(self.path):
            run_shell("chmod 644 %s" % self.path, False)

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return True  # 无 audit 日志视为满足
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o600

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无审计日志)"
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class ENABLE_PROCESS_ACCOUNTING(BaseFix):  # 启用进程记账
    def __init__(self):
        super().__init__()
        self.id = 297
        self.path = "/etc/systemd/system/psacct.service"
        self.description = "启用进程记账(psacct)"
        self.severity = "medium"
        self.suggestion = "启用 psacct 记录进程执行与资源使用, 满足等保审计要求"

    def run(self):
        run_shell("systemctl enable psacct >/dev/null 2>&1", False)
        run_shell("systemctl start psacct >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl stop psacct >/dev/null 2>&1", False)
        run_shell("systemctl disable psacct >/dev/null 2>&1", False)

    def check(self):
        out = run_shell("systemctl is-active psacct 2>/dev/null", False)
        return out and out[0] == "active"

    def current_config(self):
        out = run_shell("systemctl is-active psacct 2>/dev/null", False)
        status = out[0] if out else "unknown"
        return "active=%s" % status


class SECURE_WTMP_PERM(BaseFix):  # /var/log/wtmp 权限 640
    def __init__(self):
        super().__init__()
        self.id = 298
        self.path = "/var/log/wtmp"
        self.description = "/var/log/wtmp 权限设为 640(防登录记录泄漏)"
        self.severity = "medium"
        self.suggestion = "chmod 640 /var/log/wtmp /var/log/btmp, 防非授权用户读取登录记录"

    def run(self):
        for log_file in ("/var/log/wtmp", "/var/log/btmp"):
            if os.path.exists(log_file):
                run_shell("chmod 640 %s && chown root:utmp %s 2>/dev/null || chown root:root %s" % (log_file, log_file, log_file), False)

    def recovery(self, backup_path=Initial_dir):
        for log_file in ("/var/log/wtmp", "/var/log/btmp"):
            if os.path.exists(log_file):
                run_shell("chmod 644 %s" % log_file, False)

    def check(self):
        import stat
        for log_file in ("/var/log/wtmp", "/var/log/btmp"):
            if not os.path.exists(log_file):
                continue
            mode = stat.S_IMODE(os.stat(log_file).st_mode)
            if mode != 0o640:
                return False
        return True

    def current_config(self):
        out = run_shell("stat -c '%a %n' /var/log/wtmp /var/log/btmp 2>/dev/null | head -2", False)
        return "; ".join(out) if out else "(未知)"


class DISABLE_FAILL_LOG(BaseFix):  # 禁用失败登录日志记录到世界可读
    def __init__(self):
        super().__init__()
        self.id = 299
        self.path = "/etc/login.defs"
        self.description = "失败登录日志不记录到世界可读位置"
        self.severity = "low"
        self.suggestion = "login.defs 加 'FAILLOG_ENAB no', 失败登录日志不记录到世界可读位置"

    def run(self):
        line = "FAILLOG_ENAB no"
        flags = grep_find("^FAILLOG_ENAB", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^FAILLOG_ENAB", self.path)

    def check(self):
        flags = grep_find("^FAILLOG_ENAB no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^FAILLOG_ENAB", self.path)
        if not flags:
            return "(未禁用失败登录日志)"
        return flags[-1]
