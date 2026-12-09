"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 服务与进程安全扩展加固项(ID 240~259)。
# 参考 Linux 安全加固标准(CIS/STIG), 全部支持可回退。
import os
from base_function import (
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    cp_file,
    backup_file,
    backup_file_once,
    reset_file,
    BaseFix,
)
from do_shell import run_shell
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir
SSHD_CONF = "/etc/ssh/sshd_config"

# 进程级已备份文件集合: 同一文件在一次流程中只备份第一次,
# 保留"真正初始状态"; 修复多个 SSH 项连续修改同一 sshd_config 时,
# 后续备份把"已含首次修改"的内容覆盖为新 _initialbak,
# 导致 recovery reset_file 恢复到非初始状态(408 rp_filter 同坑)
def _backup_sshd_once():
    """sshd_config 进程级去重备份(多 SSH 项共享同一文件时保留初始态)。"""
    backup_file_once(Initial_dir, SSHD_CONF)


def _sshd_set(key, value):
    """设置 sshd_config 配置项(幂等), 修改前去重备份供 recovery 恢复。"""
    _backup_sshd_once()
    line = "%s %s" % (key, value)
    flags = grep_find("^" + key, SSHD_CONF)
    if flags:
        for flag in flags:
            if not flag.startswith("#"):
                sed_replace(flag, line, SSHD_CONF)
    else:
        append_line(line, SSHD_CONF)
    run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)


def _sshd_unset(key):
    """删除 sshd_config 配置项(恢复默认)。"""
    remove_line("^" + key, SSHD_CONF)
    run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)


def _sshd_get(key):
    """获取 sshd_config 生效值(含默认值推断)。"""
    flags = grep_find("^" + key, SSHD_CONF)
    for flag in flags:
        if not flag.startswith("#"):
            return flag.split(None, 1)[-1] if " " in flag else flag.split()[-1]
    return None


class SSH_PROTOCOL_2(BaseFix):  # 强制 SSH 协议版本 2
    def __init__(self):
        super().__init__()
        self.id = 240
        self.path = SSHD_CONF
        self.description = "强制 SSH 协议版本 2(禁用不安全的 v1)"
        self.severity = "high"
        self.suggestion = "Protocol 2, 禁用已知存在漏洞的 SSHv1"

    def run(self):
        _sshd_set("Protocol", "2")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("Protocol") == "2"

    def current_config(self):
        v = _sshd_get("Protocol")
        return "Protocol %s" % (v if v else "(默认 2)")


def _ssh_int_policy(key, default, lo, hi):
    """读取 SSH 数值策略(policy ssh.*, 类型守卫 + 范围钳制 + 默认兜底)。
    供 SSH_MAX_AUTH_TRIES/SSH_IDLE_TIMEOUT 参数化(0.1.1-11): run/check/suggestion
    统一用同一参数(配置不一致时按配置执行与判定)。"""
    try:
        from policy_config import get_policy
        val = get_policy("ssh.%s" % key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证加固可用)


def _ssh_int_policy_grace():
    """读取 SSH 登录宽限秒数(policy session.login_grace_time, 默认 30, 范围 10~120)。
    供 SSH_LOGIN_GRACE_TIME 参数化: run/check/suggestion 统一用同一参数。
    与 _ssh_int_policy 分离因该键在 session 段而非 ssh 段(策略分组语义)。"""
    try:
        from policy_config import get_policy
        val = get_policy("session.login_grace_time", 30)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return 30
        return max(10, min(int(val), 120))
    except Exception:
        return 30  # policy 读取失败回退默认(保证加固可用)


class SSH_MAX_AUTH_TRIES(BaseFix):  # SSH 最大认证尝试次数
    def __init__(self):
        super().__init__()
        self.id = 241
        self.path = SSHD_CONF
        # 参数化(0.1.1-11): 认证尝试次数从 policy ssh.max_auth_tries 读取(默认 4,
        # 与原硬编码 3 对齐为 policy 默认值, 消除代码/policy 两方不一致)
        tries = _ssh_int_policy("max_auth_tries", 4, 2, 10)
        self.description = "SSH 最大认证尝试次数(%d 次)" % tries
        self.severity = "medium"
        self.suggestion = "MaxAuthTries %d, 限制认证尝试防暴力破解" % tries

    def run(self):
        _sshd_set("MaxAuthTries", str(_ssh_int_policy("max_auth_tries", 4, 2, 10)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("MaxAuthTries") == str(_ssh_int_policy("max_auth_tries", 4, 2, 10))

    def current_config(self):
        v = _sshd_get("MaxAuthTries")
        return "MaxAuthTries %s" % (v if v else "(默认 6)")


class SSH_MAX_SESSIONS(BaseFix):  # SSH 最大会话数
    def __init__(self):
        super().__init__()
        self.id = 242
        self.path = SSHD_CONF
        # 参数化(0.1.1-11): 最大会话数从 policy ssh.max_sessions 读取(默认 4),
        # run/check/suggestion 统一用同一参数(配置不一致时按配置执行与判定)
        sessions = _ssh_int_policy("max_sessions", 4, 1, 10)
        self.description = "SSH 单连接最大会话数(%d 个)" % sessions
        self.severity = "medium"
        self.suggestion = "MaxSessions %d, 限制单连接会话数防资源耗尽" % sessions

    def run(self):
        _sshd_set("MaxSessions", str(_ssh_int_policy("max_sessions", 4, 1, 10)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("MaxSessions") == str(_ssh_int_policy("max_sessions", 4, 1, 10))

    def current_config(self):
        v = _sshd_get("MaxSessions")
        return "MaxSessions %s" % (v if v else "(默认 10)")


class SSH_IDLE_TIMEOUT(BaseFix):  # SSH 空闲超时断开
    def __init__(self):
        super().__init__()
        self.id = 243
        self.path = SSHD_CONF
        # 参数化(0.1.1-11): 空闲超时 2 参数从 policy ssh.idle_interval/idle_count_max
        # 读取(默认 300s/0 次), run/check/suggestion 统一用同一组参数
        interval = _ssh_int_policy("idle_interval", 300, 60, 3600)
        count_max = _ssh_int_policy("idle_count_max", 0, 0, 10)
        self.description = "SSH 空闲超时断开(%d 秒)" % interval
        self.severity = "medium"
        self.suggestion = ("ClientAliveInterval %d + ClientAliveCountMax %d, 空闲 %ds 断开"
                           % (interval, count_max, interval))

    def run(self):
        _sshd_set("ClientAliveInterval", str(_ssh_int_policy("idle_interval", 300, 60, 3600)))
        _sshd_set("ClientAliveCountMax", str(_ssh_int_policy("idle_count_max", 0, 0, 10)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return (_sshd_get("ClientAliveInterval") == str(_ssh_int_policy("idle_interval", 300, 60, 3600))
                and _sshd_get("ClientAliveCountMax") == str(_ssh_int_policy("idle_count_max", 0, 0, 10)))

    def current_config(self):
        interval = _sshd_get("ClientAliveInterval") or "默认"
        count = _sshd_get("ClientAliveCountMax") or "默认"
        return "ClientAliveInterval=%s, ClientAliveCountMax=%s" % (interval, count)


class SSH_DISABLE_EMPTY_PASSWORD(BaseFix):  # SSH 禁用空密码登录
    def __init__(self):
        super().__init__()
        self.id = 244
        self.path = SSHD_CONF
        self.description = "SSH 禁用空密码登录"
        self.severity = "high"
        self.suggestion = "PermitEmptyPasswords no, 禁止空密码账户 SSH 登录"

    def run(self):
        _sshd_set("PermitEmptyPasswords", "no")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("PermitEmptyPasswords") == "no"

    def current_config(self):
        v = _sshd_get("PermitEmptyPasswords")
        return "PermitEmptyPasswords %s" % (v if v else "(默认 no)")


class SSH_DISABLE_USER_ENV(BaseFix):  # SSH 禁用用户环境变量
    def __init__(self):
        super().__init__()
        self.id = 245
        self.path = SSHD_CONF
        self.description = "SSH 禁用用户自定义环境变量"
        self.severity = "medium"
        self.suggestion = "PermitUserEnvironment no, 防止用户注入恶意环境变量"

    def run(self):
        _sshd_set("PermitUserEnvironment", "no")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("PermitUserEnvironment") == "no"

    def current_config(self):
        v = _sshd_get("PermitUserEnvironment")
        return "PermitUserEnvironment %s" % (v if v else "(默认 no)")


class SSH_CIPHERS_STRONG(BaseFix):  # SSH 强制加密算法
    def __init__(self):
        super().__init__()
        self.id = 246
        self.path = SSHD_CONF
        self.description = "SSH 强制加密算法(禁用弱加密)"
        self.severity = "high"
        self.suggestion = "Ciphers 限定 aes256-gcm/aes128-gcm/chacha20-poly1305, 禁用弱加密"

    def run(self):
        _sshd_set("Ciphers", "aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        v = _sshd_get("Ciphers")
        return v is not None and "gcm" in v

    def current_config(self):
        v = _sshd_get("Ciphers")
        return "Ciphers %s" % (v[:40] + "..." if v and len(v) > 40 else (v or "(默认)"))


class SSH_MAC_STRONG(BaseFix):  # SSH 强制 MAC 算法
    def __init__(self):
        super().__init__()
        self.id = 247
        self.path = SSHD_CONF
        self.description = "SSH 强制 MAC 算法(禁用弱哈希)"
        self.severity = "medium"
        self.suggestion = "MACs 限定 hmac-sha2-512/hmac-sha2-256, 禁用 MD5/SHA1 弱哈希"

    def run(self):
        _sshd_set("MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        v = _sshd_get("MACs")
        return v is not None and "sha2" in v

    def current_config(self):
        v = _sshd_get("MACs")
        return "MACs %s" % (v[:40] + "..." if v and len(v) > 40 else (v or "(默认)"))


class SSH_LOGIN_GRACE_TIME(BaseFix):  # SSH 登录宽限时间
    def __init__(self):
        super().__init__()
        self.id = 248
        self.path = SSHD_CONF
        # 参数化(0.1.1-11): 宽限秒数从 policy session.login_grace_time 读取(默认 30,
        # 与 policy 默认对齐), run/check/suggestion 统一用同一参数
        grace = _ssh_int_policy_grace()
        self.description = "SSH 登录宽限时间(%d 秒)" % grace
        self.severity = "low"
        self.suggestion = "LoginGraceTime %d, 限制登录宽限时间防资源占用" % grace

    def run(self):
        _sshd_set("LoginGraceTime", str(_ssh_int_policy_grace()))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sshd_config 原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONF)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        return _sshd_get("LoginGraceTime") == str(_ssh_int_policy_grace())

    def current_config(self):
        v = _sshd_get("LoginGraceTime")
        return "LoginGraceTime %s" % (v if v else "(默认 120)")


class DISABLE_RPCBIND(BaseFix):  # 禁用 rpcbind 服务
    def __init__(self):
        super().__init__()
        self.id = 249
        self.path = "/etc/systemd/system/rpcbind.service"
        self.description = "禁用 rpcbind 服务(非 NFS 环境)"
        self.severity = "medium"
        self.suggestion = "非 NFS 环境禁用 rpcbind, 减少 RPC 攻击面"

    def run(self):
        run_shell("systemctl stop rpcbind rpcbind.socket >/dev/null 2>&1", False)
        run_shell("systemctl disable rpcbind rpcbind.socket >/dev/null 2>&1", False)
        run_shell("systemctl mask rpcbind rpcbind.socket >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl unmask rpcbind rpcbind.socket >/dev/null 2>&1", False)
        run_shell("systemctl enable rpcbind rpcbind.socket >/dev/null 2>&1", False)

    def check(self):
        out = run_shell("systemctl is-enabled rpcbind 2>/dev/null", False)
        return out and out[0] in ("masked", "disabled")

    def current_config(self):
        out = run_shell("systemctl is-active rpcbind 2>/dev/null", False)
        status = out[0] if out else "unknown"
        out2 = run_shell("systemctl is-enabled rpcbind 2>/dev/null", False)
        enabled = out2[0] if out2 else "unknown"
        return "active=%s, enabled=%s" % (status, enabled)


class DISABLE_AVahi(BaseFix):  # 禁用 avahi 服务(mDNS)
    def __init__(self):
        super().__init__()
        self.id = 250
        self.path = "/etc/avahi/avahi-daemon.conf"
        self.description = "禁用 avahi 服务(mDNS/Zeroconf)"
        self.severity = "medium"
        self.suggestion = "非必要禁用 avahi mDNS, 减少局域网信息泄漏"

    def run(self):
        run_shell("systemctl stop avahi-daemon avahi-daemon.socket >/dev/null 2>&1", False)
        run_shell("systemctl disable avahi-daemon avahi-daemon.socket >/dev/null 2>&1", False)
        run_shell("systemctl mask avahi-daemon avahi-daemon.socket >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl unmask avahi-daemon avahi-daemon.socket >/dev/null 2>&1", False)
        run_shell("systemctl enable avahi-daemon avahi-daemon.socket >/dev/null 2>&1", False)

    def check(self):
        out = run_shell("systemctl is-enabled avahi-daemon 2>/dev/null", False)
        return out and out[0] in ("masked", "disabled")

    def current_config(self):
        out = run_shell("systemctl is-enabled avahi-daemon 2>/dev/null", False)
        enabled = out[0] if out else "unknown"
        return "enabled=%s" % enabled


class DISABLE_CUPS(BaseFix):  # 禁用 cups 打印服务
    def __init__(self):
        super().__init__()
        self.id = 251
        self.path = "/etc/cups/cupsd.conf"
        self.description = "禁用 cups 打印服务(无打印需求)"
        self.severity = "medium"
        self.suggestion = "无打印需求禁用 cups, 减少服务攻击面"

    def run(self):
        run_shell("systemctl stop cups >/dev/null 2>&1", False)
        run_shell("systemctl disable cups >/dev/null 2>&1", False)
        run_shell("systemctl mask cups >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl unmask cups >/dev/null 2>&1", False)
        run_shell("systemctl enable cups >/dev/null 2>&1", False)

    def check(self):
        out = run_shell("systemctl is-enabled cups 2>/dev/null", False)
        return out and out[0] in ("masked", "disabled")

    def current_config(self):
        out = run_shell("systemctl is-enabled cups 2>/dev/null", False)
        enabled = out[0] if out else "unknown"
        return "enabled=%s" % enabled
