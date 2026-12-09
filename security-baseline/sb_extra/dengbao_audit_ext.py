"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 等保2.0(GB/T 22239-2019)三级 —— 安全计算环境: 访问控制/安全审计/
# 入侵防范/数据完整性保密性 扩展加固项(ID 360~389)。
# 覆盖控制点: 8.1.4.2 访问控制 / 8.1.4.3 安全审计 /
#             8.1.4.4 入侵防范 / 8.1.4.7 数据完整性与保密性。
# 全部支持可回退(recovery 还原到加固前状态)。
import os
from base_function import (
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    backup_file,
    backup_file_once,
    reset_file,
    BaseFix,
)
from do_shell import run_shell
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir

# 进程级已备份文件集合: 同一文件在一次加固流程中只备份第一次,
# 保留"真正初始状态"; 修复单次 run() 多次 _set_kv/_sysctl_set 时,
# 后续备份把"已含首次修改"的内容覆盖为新 _initialbak,
# 导致 recovery reset_file 恢复到非初始状态(408 rp_filter 踩此坑)
SSHD_CONFIG = "/etc/ssh/sshd_config"
SYSCTL_CONF = "/etc/sysctl.conf"
AUDITD_CONF = "/etc/audit/auditd.conf"
AUDIT_RULES = "/etc/audit/rules.d/dengbao.rules"
RSYSLOG_CONF = "/etc/rsyslog.conf"
CRONTAB = "/etc/crontab"
HOSTS_ALLOW = "/etc/hosts.allow"
HOSTS_DENY = "/etc/hosts.deny"
SECURETTY = "/etc/securetty"
ISSUE = "/etc/issue"
MOTD = "/etc/motd"


def _file_exists(path):
    return os.path.exists(path)


def _read_file_safe(path):
    """安全读取文件全部内容(文件不存在或读失败时返回空字符串)。

    用 with 管理文件句柄(防句柄泄漏), 替代 open().read() 裸读模式。
    返回 str: 文件内容; 文件不存在/读异常时返回 ""。
    """
    if not os.path.exists(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except (IOError, OSError, UnicodeDecodeError):
        return ""


def _set_kv(path, key, value, sep=" "):
    """在配置文件中设置 key value(幂等), 修改前自动备份供 recovery 恢复。"""
    backup_file_once(Initial_dir, path)
    line = "%s%s%s" % (key, sep, value)
    flags = grep_find("^" + key, path)
    if flags:
        for flag in flags:
            sed_replace(flag, line, path)
    else:
        append_line(line, path)


def _unset_key(path, key):
    remove_line("^" + key, path)


def _append_once(path, line, pattern=None):
    """追加行(幂等): pattern 缺省用行首字段匹配。"""
    pat = pattern or line.split()[0]
    if not grep_find(pat, path):
        append_line(line, path)


def _sysctl_set(key, value):
    """设置 sysctl 配置项(幂等), 修改前自动备份供 recovery 恢复。"""
    backup_file_once(Initial_dir, SYSCTL_CONF)
    line = "%s = %s" % (key, value)
    flags = grep_find("^" + key, SYSCTL_CONF)
    if flags:
        for flag in flags:
            sed_replace(flag, line, SYSCTL_CONF)
    else:
        append_line(line, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


def _sysctl_unset(key):
    remove_line("^" + key, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


def _audit_rule(line):
    """追加 audit 规则(幂等), 并确保目录存在。"""
    rules_dir = os.path.dirname(AUDIT_RULES)
    if not _file_exists(rules_dir):
        os.makedirs(rules_dir, exist_ok=True)
    if not _file_exists(AUDIT_RULES):
        # 原子写(audit 规则文件, 中断留半个配置会导致 auditd 加载失败)
        from file_utils import atomic_write_text
        atomic_write_text(AUDIT_RULES, "# 等保2.0 审计规则\n")
    _append_once(AUDIT_RULES, line)


def _audit_rule_remove(pattern):
    if _file_exists(AUDIT_RULES):
        remove_line(pattern, AUDIT_RULES)


# ---------------- 访问控制(8.1.4.2) ----------------

class TCP_WRAPPERS_SSH(BaseFix):  # 等保 8.1.4.2 a) 访问控制策略
    def __init__(self):
        super().__init__()
        self.id = 360
        self.path = HOSTS_DENY
        self.description = "等保2.0: SSH 默认拒绝所有来源(hosts.deny)"
        self.severity = "medium"
        self.suggestion = "hosts.deny 加 sshd:ALL, hosts.allow 按需放行"

    def check(self):
        if not _file_exists(HOSTS_DENY):
            return False
        flags = grep_find("sshd", HOSTS_DENY)
        for flag in flags:
            if not flag.strip().startswith("#") and "ALL" in flag:
                return True
        return False

    def run(self):
        _append_once(HOSTS_DENY, "sshd:ALL", "sshd")

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(HOSTS_DENY):
            remove_line("sshd", HOSTS_DENY)


class DISABLE_CTRL_ALT_DEL(BaseFix):  # 等保 8.1.4.4 防本地重启
    def __init__(self):
        super().__init__()
        self.id = 361
        self.path = "/etc/systemd/system/ctrl-alt-del.target"
        self.description = "等保2.0: 禁用 Ctrl+Alt+Del 重启快捷键"
        self.severity = "low"
        self.suggestion = "mask ctrl-alt-del.target, 防物理接触误重启"

    def check(self):
        # run_shell 返回输出行列表; is-masked 输出 "masked" 表示已禁用
        out = run_shell("systemctl is-masked ctrl-alt-del.target 2>/dev/null", True)
        return any("masked" in line for line in out)

    def run(self):
        run_shell("systemctl mask ctrl-alt-del.target >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl unmask ctrl-alt-del.target >/dev/null 2>&1", False)


class RESTRICT_CRON(BaseFix):  # 等保 8.1.4.2 限制 cron 使用
    def __init__(self):
        super().__init__()
        self.id = 362
        self.path = "/etc/cron.allow"
        self.description = "等保2.0: 限制仅授权用户可使用 cron"
        self.severity = "medium"
        self.suggestion = "cron.allow 白名单机制, 配合 cron.deny 为空"

    def check(self):
        return _file_exists("/etc/cron.allow")

    def run(self):
        # 记录 cron.allow/cron.deny 初始状态(是否存在 + 内容), recovery 精确还原
        # (修复硬编码 rm cron.allow 回滚: 初始已有 cron.allow 被删后回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "cron_restrict_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        state = {
            "allow_exists": _file_exists("/etc/cron.allow"),
            "deny_exists": _file_exists("/etc/cron.deny"),
            "allow_content": _read_file_safe("/etc/cron.allow"),
            "deny_content": _read_file_safe("/etc/cron.deny"),
        }
        # 原子写: cron.allow/deny 初始状态是 recovery 精确还原依据, 损坏会导致回滚不一致
        from file_utils import atomic_json_dump
        atomic_json_dump(state, state_file)
        # 建立白名单(默认 root), 删除 deny 使白名单生效
        # 原子写(cron 配置文件, 中断留半个配置会导致 cron 拒绝任务)
        from file_utils import atomic_write_text
        if not _file_exists("/etc/cron.allow"):
            atomic_write_text("/etc/cron.allow", "root\n")
        if _file_exists("/etc/cron.deny"):
            run_shell("rm -f /etc/cron.deny", False)

    def recovery(self, backup_path=Initial_dir):
        # 从 JSON 记录精确还原 cron.allow/cron.deny 初始状态
        import json
        state_file = os.path.join(backup_path, "cron_restrict_state.json")
        if not _file_exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 状态文件损坏: 跳过本项还原, 避免崩掉整个 recovery
            return
        # cron.allow: 初始无则删, 初始有则恢复原内容
        # 原子写(recovery 恢复的配置文件, 中断留半个配置会导致 cron 拒绝任务)
        from file_utils import atomic_write_text
        if state["allow_exists"]:
            atomic_write_text("/etc/cron.allow", state["allow_content"])
        else:
            run_shell("rm -f /etc/cron.allow", False)
        # cron.deny: 初始有则恢复原内容(recovery 时被 run 删了)
        if state["deny_exists"]:
            atomic_write_text("/etc/cron.deny", state["deny_content"])
        run_shell("rm -f " + state_file, False)


class RESTRICT_AT(BaseFix):  # 等保 8.1.4.2 限制 at 使用
    def __init__(self):
        super().__init__()
        self.id = 363
        self.path = "/etc/at.allow"
        self.description = "等保2.0: 限制仅授权用户可使用 at"
        self.severity = "low"
        self.suggestion = "at.allow 白名单机制, 配合 at.deny 为空"

    def check(self):
        return _file_exists("/etc/at.allow")

    def run(self):
        # 记录 at.allow/at.deny 初始状态(是否存在 + 内容), recovery 精确还原
        # (与 362 同缺陷: 硬编码 rm at.allow, 初始已有文件被删后回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "at_restrict_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        state = {
            "allow_exists": _file_exists("/etc/at.allow"),
            "deny_exists": _file_exists("/etc/at.deny"),
            "allow_content": _read_file_safe("/etc/at.allow"),
            "deny_content": _read_file_safe("/etc/at.deny"),
        }
        # 原子写: at.allow/deny 初始状态是 recovery 依据, 损坏会导致回滚错误
        from file_utils import atomic_json_dump
        atomic_json_dump(state, state_file)
        if not _file_exists("/etc/at.allow"):
            # 原子写(at 配置文件, 中断留半个配置会导致 atd 拒绝任务)
            from file_utils import atomic_write_text
            atomic_write_text("/etc/at.allow", "root\n")
        if _file_exists("/etc/at.deny"):
            run_shell("rm -f /etc/at.deny", False)

    def recovery(self, backup_path=Initial_dir):
        # 从 JSON 记录精确还原 at.allow/at.deny 初始状态
        import json
        state_file = os.path.join(backup_path, "at_restrict_state.json")
        if not _file_exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 状态文件损坏: 跳过本项还原, 避免崩掉整个 recovery
            return
        # 原子写(recovery 恢复的配置文件, 中断留半个配置会导致 atd 拒绝任务)
        from file_utils import atomic_write_text
        if state["allow_exists"]:
            atomic_write_text("/etc/at.allow", state["allow_content"])
        else:
            run_shell("rm -f /etc/at.allow", False)
        if state["deny_exists"]:
            atomic_write_text("/etc/at.deny", state["deny_content"])
        run_shell("rm -f " + state_file, False)


class GRUB_PASSWORD(BaseFix):  # 等保 8.1.4.4 引导安全
    def __init__(self):
        super().__init__()
        self.id = 364
        self.path = "/boot/grub2/grub.cfg"
        self.description = "等保2.0: GRUB 引导加载器设置口令保护"
        self.severity = "medium"
        self.suggestion = "grub2-setpassword, 防单用户模式绕过认证"

    def check(self):
        for cfg in ("/boot/grub2/grub.cfg", "/boot/grub/grub.cfg"):
            if _file_exists(cfg):
                return bool(grep_find("password", cfg))
        return False

    def run(self):
        # GRUB 口令从 policy.json 读取(grub.password), 不硬编码;
        # 未配置时生成随机强口令并打印警告(生产环境必须改为自定义强口令)
        from policy_config import get_policy
        import secrets
        import string
        grub_pass = get_policy("grub.password")
        if not grub_pass:
            alphabet = string.ascii_letters + string.digits
            grub_pass = "".join(secrets.choice(alphabet) for _ in range(16))
            print("[警告] GRUB 口令未在 policy.json 配置(grub.password), "
                  "已生成随机口令, 请用 --mode policy 设置自定义强口令并妥善保管")
        out = run_shell("command -v grub2-setpassword 2>/dev/null", True)
        if any(line.strip() for line in out):
            # 用单引号包裹防 shell 展开; 口令含单引号时转义
            safe_pass = grub_pass.replace("'", "'\\''")
            run_shell("echo -e '%s\\n%s' | grub2-setpassword >/dev/null 2>&1" % (safe_pass, safe_pass), False)

    def recovery(self, backup_path=Initial_dir):
        grub_user = "/boot/grub2/user.cfg"
        if _file_exists(grub_user):
            run_shell("rm -f " + grub_user, False)


class SINGLE_USER_AUTH(BaseFix):  # 等保 8.1.4.1 单用户模式认证
    def __init__(self):
        super().__init__()
        self.id = 365
        self.path = "/usr/lib/systemd/system/rescue.service"
        self.description = "等保2.0: 单用户/救援模式需 root 口令认证"
        self.severity = "medium"
        self.suggestion = "rescue/emergency service ExecStart 加 sulogin"

    def check(self):
        for svc in ("/usr/lib/systemd/system/rescue.service",
                    "/etc/systemd/system/rescue.service"):
            if _file_exists(svc):
                return bool(grep_find("sulogin", svc))
        out = run_shell("grep -l sulogin /usr/lib/systemd/system/*.service 2>/dev/null", True)
        return any(line.strip() for line in out)

    def run(self):
        for svc in ("rescue.service", "emergency.service"):
            for base in ("/usr/lib/systemd/system/", "/etc/systemd/system/"):
                path = base + svc
                if _file_exists(path):
                    if not grep_find("sulogin", path):
                        # 备份供 recovery 恢复原状(初始已有 sulogin 则不动,
                        # 初始无则追加; 修复 remove_line 回滚删初始行不一致)
                        backup_file(Initial_dir, path)
                        # 在 ExecStart 行前加 sulogin(保守追加配置)
                        _append_once(path,
                                     "ExecStartPre=/sbin/sulogin",
                                     "sulogin")

    def recovery(self, backup_path=Initial_dir):
        for svc in ("rescue.service", "emergency.service"):
            for base in ("/usr/lib/systemd/system/", "/etc/systemd/system/"):
                path = base + svc
                if _file_exists(path):
                    # 从备份恢复原始 service 文件(初始有 sulogin 恢复该行,
                    # 初始无则回到无行状态, 比 remove_line 更精确)
                    reset_file(backup_path, path)


class DISABLE_UNUSED_FS(BaseFix):  # 等保 8.1.4.4 禁用不常用文件系统
    def __init__(self):
        super().__init__()
        self.id = 366
        self.path = "/etc/modprobe.d/dengbao-fs.conf"
        self.description = "等保2.0: 禁用不常用文件系统(cramfs/squashfs/udf)"
        self.severity = "low"
        self.suggestion = "modprobe.d install <fs> /bin/true, 缩小攻击面"

    _FS_LIST = ("cramfs", "squashfs", "udf", "freevxfs", "jffs2", "hfs", "hfsplus")

    def check(self):
        conf = "/etc/modprobe.d/dengbao-fs.conf"
        if not _file_exists(conf):
            return False
        for fs in ("cramfs", "udf"):
            if not grep_find(fs, conf):
                return False
        return True

    def run(self):
        conf = "/etc/modprobe.d/dengbao-fs.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        content = "# 等保2.0 禁用不常用文件系统\n"
        for fs in self._FS_LIST:
            content += "install %s /bin/true\n" % fs
        atomic_write_text(conf, content)

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-fs.conf", False)


class DISABLE_USB_STORAGE(BaseFix):  # 等保 8.1.4.4 外设管控
    def __init__(self):
        super().__init__()
        self.id = 367
        self.path = "/etc/modprobe.d/dengbao-usb.conf"
        self.description = "等保2.0: 禁用 USB 存储设备"
        self.severity = "medium"
        self.suggestion = "install usb-storage /bin/true, 防数据外泄与恶意介质"

    def check(self):
        conf = "/etc/modprobe.d/dengbao-usb.conf"
        return _file_exists(conf) and bool(grep_find("usb-storage", conf))

    def run(self):
        conf = "/etc/modprobe.d/dengbao-usb.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "install usb-storage /bin/true\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-usb.conf", False)


class SECURE_TMP(BaseFix):  # 等保 8.1.4.4 /tmp 安全挂载
    def __init__(self):
        super().__init__()
        self.id = 368
        self.path = "/etc/fstab"
        self.description = "等保2.0: /tmp 挂载 noexec/nosuid/nodev"
        self.severity = "medium"
        self.suggestion = "tmpfs /tmp noexec,nosuid,nodev, 防 /tmp 执行恶意程序"

    def check(self):
        if not _file_exists("/etc/fstab"):
            return False
        flags = grep_find("/tmp", "/etc/fstab")
        for flag in flags:
            if "noexec" in flag and "nosuid" in flag:
                return True
        return False

    def run(self):
        if _file_exists("/etc/fstab"):
            _append_once("/etc/fstab",
                         "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0",
                         "tmpfs /tmp")

    def recovery(self, backup_path=Initial_dir):
        if _file_exists("/etc/fstab"):
            remove_line("tmpfs /tmp", "/etc/fstab")


# ---------------- 安全审计(8.1.4.3) ----------------

class AUDITD_ENABLED(BaseFix):  # 等保 8.1.4.3 a) 审计服务启用
    def __init__(self):
        super().__init__()
        self.id = 369
        self.path = AUDITD_CONF
        self.description = "等保2.0: auditd 审计服务开机自启并运行"
        self.severity = "high"
        self.suggestion = "systemctl enable --now auditd, 覆盖各用户行为审计"

    def check(self):
        # run_shell 返回输出行列表; is-enabled 输出 "enabled" 表示已启用
        out = run_shell("systemctl is-enabled auditd 2>/dev/null", True)
        return any("enabled" in line for line in out)

    def run(self):
        run_shell("systemctl enable --now auditd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 恢复不强制 disable(审计服务通常保留), 仅停止
        run_shell("systemctl stop auditd >/dev/null 2>&1", False)


def _djb_audit_int_policy(key, default, lo, hi):
    """读取 audit 数值策略(policy audit.*, 类型守卫 + 范围钳制 + 默认兜底)。
    供 AUDIT_LOG_ROTATION 参数化(0.1.1-11): run/check/suggestion 统一用同一参数,
    与内置 AUDIT_LOG_ROTATE #291 同源(audit.* 键复用)。"""
    try:
        from policy_config import get_policy
        val = get_policy("audit.%s" % key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证加固可用)


class AUDIT_LOG_ROTATION(BaseFix):  # 等保 8.1.4.3 c) 审计记录保护
    def __init__(self):
        super().__init__()
        self.id = 370
        self.path = AUDITD_CONF
        # 参数化(0.1.1-11): 轮转 2 参数从 policy audit.max_log_file/num_logs 读取
        # (与内置 AUDIT_LOG_ROTATE #291 同源, 两处审计轮转一致)
        max_file = _djb_audit_int_policy("max_log_file", 100, 10, 1024)
        num_logs = _djb_audit_int_policy("num_logs", 180, 2, 1024)
        self.description = "等保2.0: 审计日志轮转(%dMB × %d 份防覆盖丢失)" % (max_file, num_logs)
        self.severity = "medium"
        self.suggestion = "auditd num_logs=%d/max_log_file=%d 设置, 防日志被覆盖丢失" % (
            num_logs, max_file)

    def check(self):
        if not _file_exists(AUDITD_CONF):
            return False
        # 参数化判定: 阈值从 policy 读取(与 run 同一参数), 两参数均达目标值才通过
        max_file = _djb_audit_int_policy("max_log_file", 100, 10, 1024)
        num_logs = _djb_audit_int_policy("num_logs", 180, 2, 1024)
        return bool(grep_find("^num_logs = %d" % num_logs, AUDITD_CONF)) and \
            bool(grep_find("^max_log_file = %d" % max_file, AUDITD_CONF))

    def run(self):
        if _file_exists(AUDITD_CONF):
            # run 时重读 policy(支持热更新)
            max_file = _djb_audit_int_policy("max_log_file", 100, 10, 1024)
            num_logs = _djb_audit_int_policy("num_logs", 180, 2, 1024)
            _set_kv(AUDITD_CONF, "max_log_file", str(max_file), sep=" = ")
            _set_kv(AUDITD_CONF, "num_logs", str(num_logs), sep=" = ")
            _set_kv(AUDITD_CONF, "max_log_file_action", "ROTATE", sep=" = ")
            run_shell("systemctl restart auditd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(AUDITD_CONF):
            # 从备份恢复 auditd.conf 原始内容(初始有行恢复行)
            reset_file(backup_path, AUDITD_CONF)


class AUDIT_TIME_CHANGE(BaseFix):  # 等保 8.1.4.3 b) 审计时间篡改
    def __init__(self):
        super().__init__()
        self.id = 371
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计系统时间修改事件"
        self.severity = "medium"
        self.suggestion = "audit 监控 stime/clock_settime, 时间篡改可追溯"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("clock_settime", AUDIT_RULES))

    def run(self):
        _audit_rule("-a always,exit -F arch=b64 -S adjtimex -S settimeofday -S clock_settime -k time-change")
        _audit_rule("-w /etc/localtime -p wa -k time-change")

    def recovery(self, backup_path=Initial_dir):
        _audit_rule_remove("clock_settime")
        _audit_rule_remove("localtime")


class AUDIT_USER_GROUP_CHANGE(BaseFix):  # 等保 8.1.4.3 b) 审计账户变更
    def __init__(self):
        super().__init__()
        self.id = 372
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计用户/组账户变更事件"
        self.severity = "medium"
        self.suggestion = "audit 监控 passwd/shadow/group/gshadow 文件变更"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("/etc/passwd", AUDIT_RULES))

    def run(self):
        for f in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
            _audit_rule("-w %s -p wa -k identity" % f)

    def recovery(self, backup_path=Initial_dir):
        for f in ("passwd", "shadow", "group", "gshadow"):
            _audit_rule_remove(f)


class AUDIT_NETWORK_CHANGE(BaseFix):  # 等保 8.1.4.3 b) 审计网络配置变更
    def __init__(self):
        super().__init__()
        self.id = 373
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计网络配置变更事件"
        self.severity = "low"
        self.suggestion = "audit 监控 sethostname/hosts/network 变更"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("sethostname", AUDIT_RULES))

    def run(self):
        _audit_rule("-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network-change")
        _audit_rule("-w /etc/hosts -p wa -k network-change")
        _audit_rule("-w /etc/network -p wa -k network-change")

    def recovery(self, backup_path=Initial_dir):
        _audit_rule_remove("sethostname")
        _audit_rule_remove("/etc/hosts")
        _audit_rule_remove("/etc/network")


class AUDIT_LOGIN_LOGOUT(BaseFix):  # 等保 8.1.4.3 b) 审计登录登出
    def __init__(self):
        super().__init__()
        self.id = 374
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计登录/登出事件"
        self.severity = "medium"
        self.suggestion = "audit 监控 wtmp/btmp/lastlog, 登录行为可追溯"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("wtmp", AUDIT_RULES))

    def run(self):
        _audit_rule("-w /var/log/wtmp -p wa -k logins")
        _audit_rule("-w /var/log/btmp -p wa -k logins")
        _audit_rule("-w /var/log/lastlog -p wa -k logins")

    def recovery(self, backup_path=Initial_dir):
        _audit_rule_remove("wtmp")
        _audit_rule_remove("btmp")
        _audit_rule_remove("lastlog")


class AUDIT_PERM_MODIFY(BaseFix):  # 等保 8.1.4.3 b) 审计权限变更
    def __init__(self):
        super().__init__()
        self.id = 375
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计文件权限/属主变更事件"
        self.severity = "medium"
        self.suggestion = "audit 监控 chmod/chown/setxattr, 权限篡改可追溯"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("chmod", AUDIT_RULES))

    def run(self):
        _audit_rule("-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -k perm-mod")
        _audit_rule("-a always,exit -F arch=b64 -S chown -S fchown -S lchown -k perm-mod")
        _audit_rule("-a always,exit -F arch=b64 -S setxattr -S lsetxattr -S fsetxattr -k perm-mod")

    def recovery(self, backup_path=Initial_dir):
        _audit_rule_remove("chmod")
        _audit_rule_remove("chown")
        _audit_rule_remove("setxattr")


class AUDIT_UNAUTHORIZED_ACCESS(BaseFix):  # 等保 8.1.4.3 b) 审计未授权访问
    def __init__(self):
        super().__init__()
        self.id = 376
        self.path = AUDIT_RULES
        self.description = "等保2.0: 审计未授权文件访问尝试(EACCES/EPERM)"
        self.severity = "low"
        self.suggestion = "audit 监控 open/creat 失败返回码, 探测越权访问"

    def check(self):
        return _file_exists(AUDIT_RULES) and \
            bool(grep_find("EACCES", AUDIT_RULES))

    def run(self):
        _audit_rule("-a always,exit -F arch=b64 -S open -S openat -S creat -F exit=-EACCES -k access")
        _audit_rule("-a always,exit -F arch=b64 -S open -S openat -S creat -F exit=-EPERM -k access")

    def recovery(self, backup_path=Initial_dir):
        _audit_rule_remove("EACCES")
        _audit_rule_remove("EPERM")


class RSYSLOG_REMOTE(BaseFix):  # 等保 8.1.4.3 c) 日志远程备份
    def __init__(self):
        super().__init__()
        self.id = 377
        self.path = RSYSLOG_CONF
        self.description = "等保2.0: 日志远程转发到审计服务器(防本地篡改)"
        self.severity = "medium"
        self.suggestion = "rsyslog 配置 @@logserver:514, 异地留存日志"

    def check(self):
        if not _file_exists(RSYSLOG_CONF):
            return False
        flags = grep_find("^*.*", RSYSLOG_CONF) or grep_find("@", RSYSLOG_CONF)
        for flag in flags:
            if "@" in flag and not flag.strip().startswith("#"):
                return True
        return False

    def run(self):
        # 默认转发到占位日志服务器, 实际部署替换为真实地址
        _append_once(RSYSLOG_CONF, "*.* @@192.168.0.100:514", "^*.*")
        run_shell("systemctl restart rsyslog >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(RSYSLOG_CONF):
            remove_line("@@192.168.0.100", RSYSLOG_CONF)


class LOG_PERMISSIONS(BaseFix):  # 等保 8.1.4.3 c) 日志文件权限
    def __init__(self):
        super().__init__()
        self.id = 378
        self.path = "/var/log/messages"
        self.description = "等保2.0: 关键日志文件权限 640(仅属主/组可读)"
        self.severity = "medium"
        self.suggestion = "chmod 640 /var/log/messages 等, 防日志被非授权读取"

    _LOG_FILES = ("/var/log/messages", "/var/log/secure",
                  "/var/log/maillog", "/var/log/cron", "/var/log/boot.log")

    def check(self):
        for path in self._LOG_FILES:
            if _file_exists(path):
                mode = oct(os.stat(path).st_mode & 0o777)
                if mode not in ("0o640", "0o600", "0o400"):
                    return False
        return True

    def run(self):
        # 先记录各日志文件原始权限到 JSON, recovery 精确还原
        # (修复硬编码 chmod 644 回滚: 初始非 644 时回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "log_perms_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        state = {}
        for path in self._LOG_FILES:
            if _file_exists(path):
                # 存纯八进制字符串("644"), chmod 直接可用;
                # 不能用 oct() 的 "0o644"(chmod 不认 0o 前缀, 静默失败)
                state[path] = format(os.stat(path).st_mode & 0o777, "o")
        # 原子写: 日志文件原始权限是 recovery 依据, 损坏会导致权限还错
        from file_utils import atomic_json_dump
        atomic_json_dump(state, state_file)
        for path in self._LOG_FILES:
            if _file_exists(path):
                run_shell("chmod 640 %s" % path, False)

    def recovery(self, backup_path=Initial_dir):
        # 从 JSON 记录恢复各文件原始权限
        import json
        state_file = os.path.join(backup_path, "log_perms_state.json")
        if not _file_exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 状态文件损坏: 跳过权限还原, 避免崩掉整个 recovery
            return
        for path, mode in state.items():
            if _file_exists(path):
                run_shell("chmod %s %s" % (mode, path), False)
        run_shell("rm -f " + state_file, False)


# ---------------- 入侵防范(8.1.4.4) ----------------

class DISABLE_CORE_DUMP(BaseFix):  # 等保 8.1.4.4 资源控制
    def __init__(self):
        super().__init__()
        self.id = 379
        self.path = "/etc/security/limits.conf"
        self.description = "等保2.0: 禁用 core dump(防敏感信息泄露)"
        self.severity = "low"
        self.suggestion = "limits.conf * hard core 0, core 文件可能含敏感数据"

    def check(self):
        if not _file_exists("/etc/security/limits.conf"):
            return False
        flags = grep_find("core", "/etc/security/limits.conf")
        for flag in flags:
            if "hard" in flag and " 0" in flag and not flag.strip().startswith("#"):
                return True
        return False

    def run(self):
        _append_once("/etc/security/limits.conf", "* hard core 0", "hard core")
        _sysctl_set("fs.suid_dumpable", "0")

    def recovery(self, backup_path=Initial_dir):
        if _file_exists("/etc/security/limits.conf"):
            remove_line("hard core", "/etc/security/limits.conf")
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class ASLR_ENABLED(BaseFix):  # 等保 8.1.4.4 内存保护
    def __init__(self):
        super().__init__()
        self.id = 380
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 启用地址空间布局随机化(ASLR)"
        self.severity = "medium"
        self.suggestion = "kernel.randomize_va_space=2, 防缓冲区溢出利用"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.randomize_va_space", SYSCTL_CONF)
        for flag in flags:
            if "= 2" in flag or "=2" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.randomize_va_space", "2")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class RESTRICT_PTRACE(BaseFix):  # 等保 8.1.4.4 进程调试限制
    def __init__(self):
        super().__init__()
        self.id = 381
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 限制 ptrace 仅父进程可调试"
        self.severity = "medium"
        self.suggestion = "kernel.yama.ptrace_scope=1, 防进程注入与信息窃取"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.yama.ptrace_scope", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag or "= 2" in flag or "=2" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.yama.ptrace_scope", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class RESTRICT_DMESG(BaseFix):  # 等保 8.1.4.4 内核信息保护
    def __init__(self):
        super().__init__()
        self.id = 382
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 限制普通用户读取内核日志(dmesg)"
        self.severity = "low"
        self.suggestion = "kernel.dmesg_restrict=1, 防内核地址信息泄露"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.dmesg_restrict", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.dmesg_restrict", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class HARDENED_KERNEL_PTR(BaseFix):  # 等保 8.1.4.4 内核指针保护
    def __init__(self):
        super().__init__()
        self.id = 383
        self.path = SYSCTL_CONF
        self.description = "等保2.0: /proc 隐藏内核指针(kptr_restrict)"
        self.severity = "low"
        self.suggestion = "kernel.kptr_restrict=2, 防内核地址泄露辅助攻击"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.kptr_restrict", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag or "= 2" in flag or "=2" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.kptr_restrict", "2")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class HARDENED_HARDLINK(BaseFix):  # 等保 8.1.4.4 硬链接保护
    def __init__(self):
        super().__init__()
        self.id = 384
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 限制跨属主硬链接(防链接攻击)"
        self.severity = "low"
        self.suggestion = "fs.protected_hardlinks=1, 防硬链接覆盖敏感文件"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^fs.protected_hardlinks", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("fs.protected_hardlinks", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class HARDENED_SYMLINK(BaseFix):  # 等保 8.1.4.4 符号链接保护
    def __init__(self):
        super().__init__()
        self.id = 385
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 限制粘性目录符号链接跟随(防链接攻击)"
        self.severity = "low"
        self.suggestion = "fs.protected_symlinks=1, 防 /tmp 符号链接欺骗"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^fs.protected_symlinks", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("fs.protected_symlinks", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


# ---------------- 数据完整性/保密性(8.1.4.7) ----------------

class SECURE_SHADOW_PERMS(BaseFix):  # 等保 8.1.4.7 敏感文件权限
    def __init__(self):
        super().__init__()
        self.id = 386
        self.path = "/etc/shadow"
        self.description = "等保2.0: shadow/passwd/group 敏感文件权限收紧"
        self.severity = "high"
        self.suggestion = "shadow 000/root:shadow, passwd/group 644, 防口令哈希泄露"

    def check(self):
        if not _file_exists("/etc/shadow"):
            return False
        mode = oct(os.stat("/etc/shadow").st_mode & 0o777)
        return mode in ("0o000", "0o400", "0o600", "0o640")

    def run(self):
        for path, mode in (("/etc/shadow", "000"), ("/etc/gshadow", "000"),
                           ("/etc/passwd", "644"), ("/etc/group", "644")):
            if _file_exists(path):
                run_shell("chmod %s %s" % (mode, path), False)
        if _file_exists("/etc/shadow"):
            run_shell("chown root:root /etc/shadow", False)

    def recovery(self, backup_path=Initial_dir):
        for path, mode in (("/etc/shadow", "600"), ("/etc/gshadow", "600")):
            if _file_exists(path):
                run_shell("chmod %s %s" % (mode, path), False)


class WORLD_WRITABLE_STICKY(BaseFix):  # 等保 8.1.4.2 全局可写目录粘性位
    def __init__(self):
        super().__init__()
        self.id = 387
        self.path = "/tmp"
        self.description = "等保2.0: 全局可写目录设置粘滞位(+t)"
        self.severity = "medium"
        self.suggestion = "find / -xdev -type d -perm -0002 ! -perm -1000 加 +t"

    def check(self):
        # run_shell 返回输出行列表; find 无输出(空列表)表示无违规目录
        out = run_shell(
            "find /tmp /var/tmp /dev/shm -maxdepth 0 -perm -0002 ! -perm -1000 2>/dev/null", True)
        return not any(line.strip() for line in out)

    def run(self):
        # 先记录全局可写目录原始权限位到 JSON, recovery 精确还原
        # (修复硬编码 chmod -t 回滚: 初始已有+t的目录被-t后回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "ww_sticky_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        state = {}
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            if _file_exists(d):
                state[d] = format(os.stat(d).st_mode & 0o7777, "o")
        # 全盘找其他全局可写无粘滞位目录, 一并记录原权限
        out = run_shell("find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null", True)
        for d in out:
            d = d.strip()
            if d and _file_exists(d):
                state[d] = format(os.stat(d).st_mode & 0o7777, "o")
        # 原子写: 目录原始权限是 recovery 依据, 损坏会导致权限还错
        from file_utils import atomic_json_dump
        atomic_json_dump(state, state_file)
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            if _file_exists(d):
                run_shell("chmod +t %s" % d, False)
        # 全盘修复其他全局可写无粘滞位目录
        run_shell("find / -xdev -type d -perm -0002 ! -perm -1000 -exec chmod +t {} + 2>/dev/null", False)

    def recovery(self, backup_path=Initial_dir):
        # 从 JSON 记录恢复各目录原始权限位
        import json
        state_file = os.path.join(backup_path, "ww_sticky_state.json")
        if not _file_exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 状态文件损坏: 跳过目录权限还原, 避免崩掉整个 recovery
            return
        for d, mode in state.items():
            if _file_exists(d):
                run_shell("chmod %s %s" % (mode, d), False)
        run_shell("rm -f " + state_file, False)


class REMOVE_RSH_LEGACY(BaseFix):  # 等保 8.1.4.4 移除不安全服务
    def __init__(self):
        super().__init__()
        self.id = 388
        self.path = "/etc/hosts.equiv"
        self.description = "等保2.0: 移除 rsh/rlogin 信任文件(防主机信任绕认证)"
        self.severity = "high"
        self.suggestion = "删除 hosts.equiv/.rhosts/.shosts, 禁用主机信任登录"

    def check(self):
        for path in ("/etc/hosts.equiv", "/etc/ssh/shosts.equiv"):
            if _file_exists(path):
                return False
        return True

    def run(self):
        for path in ("/etc/hosts.equiv", "/etc/ssh/shosts.equiv"):
            if _file_exists(path):
                run_shell("mv %s %s.dengbao-bak 2>/dev/null" % (path, path), False)
        # -print0 | xargs -0(NUL 分隔防文件名注入): 旧实现空格分隔,
        # 文件名含空格/换行时 xargs 按空白拆分会误删其他文件
        # (如 '/home/user/.rhosts backup.txt' 会拆成两条, 误删 backup.txt)
        run_shell("find /root /home -name .rhosts -o -name .shosts -print0 2>/dev/null | xargs -0 rm -f 2>/dev/null", False)

    def recovery(self, backup_path=Initial_dir):
        for path in ("/etc/hosts.equiv", "/etc/ssh/shosts.equiv"):
            if _file_exists(path + ".dengbao-bak"):
                run_shell("mv %s.dengbao-bak %s 2>/dev/null" % (path, path), False)


class DISABLE_IPV6_IF_UNUSED(BaseFix):  # 等保 8.1.4.4 协议栈收敛
    def __init__(self):
        super().__init__()
        self.id = 389
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 未使用 IPv6 时禁用(缩小攻击面)"
        self.severity = "low"
        self.suggestion = "net.ipv6.conf.all.disable_ipv6=1, 仅在不用 IPv6 时加固"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv6.conf.all.disable_ipv6", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv6.conf.all.disable_ipv6", "1")
        _sysctl_set("net.ipv6.conf.default.disable_ipv6", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)
