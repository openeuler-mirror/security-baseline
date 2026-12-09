"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 等保2.0(GB/T 22239-2019)三级 —— 安全计算环境: 身份鉴别扩展加固项(ID 340~359)。
# 覆盖控制点: 身份标识唯一性/口令复杂度/口令定期更换/登录失败处理/
#             远程管理加密/双因素认证准备/会话超时与锁定。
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
from policy_config import get_policy

config = fixed_config()
Initial_dir = config.Initial_dir

# 进程级已备份文件集合: 同一文件在一次加固流程中只备份第一次,
# 保留"真正初始状态"; 修复单次 run() 多次 _set_kv/_sysctl_set 时,
# 后续备份把"已含首次修改"的内容覆盖为新 _initialbak,
# 导致 recovery reset_file 恢复到非初始状态(408 rp_filter 踩此坑)
def _create_marker_path(path):
    """初始不存在标记文件路径(记录"fix 前该文件不存在")。"""
    import hashlib
    h = hashlib.md5(path.encode()).hexdigest()[:12]
    return os.path.join(Initial_dir, ".created_%s" % h)


def _write_file_tracked(path, content):
    """写入文件内容, 初始不存在时打标记(供 recovery 删除还原)。

    - 初始不存在: 打 .created_ 标记后直接写(recovery 应删文件回到不存在)
    - 初始存在: backup_file 备份后写(recovery reset_file 恢复原内容)
    修复横幅类项(420/421/422)缺陷: 初始不存在的文件, reset_file 会从
    历史遗留 _initialbak 错误"复活"旧内容, 导致回滚后文件仍存在。
    """
    if not _file_exists(path):
        os.makedirs(Initial_dir, exist_ok=True)
        with open(_create_marker_path(path), "w") as f:
            f.write(path)
    else:
        backup_file(Initial_dir, path)
    # 原子写(横幅/配置文件, 中断留半个配置会导致登录提示异常或服务报错)
    from file_utils import atomic_write_text
    atomic_write_text(path, content)


def _remove_or_restore(path, backup_path=Initial_dir):
    """recovery 还原: 有初始不存在标记则删文件, 否则 reset_file 恢复。"""
    marker = _create_marker_path(path)
    if os.path.exists(marker):
        run_shell("rm -f " + path, False)
        run_shell("rm -f " + marker, False)
    else:
        reset_file(backup_path, path)


LOGIN_DEFS = "/etc/login.defs"
PAM_PASSWD = "/etc/pam.d/system-auth"
PAM_PASSWORD = "/etc/pam.d/password-auth"
PAM_LOGIN = "/etc/pam.d/login"
PAM_SSHD = "/etc/pam.d/sshd"
SSHD_CONFIG = "/etc/ssh/sshd_config"
PROFILE = "/etc/profile"
FAILLOCK_CONF = "/etc/security/faillock.conf"
PWQUALITY_CONF = "/etc/security/pwquality.conf"
LIMITS_CONF = "/etc/security/limits.conf"
ISSUE = "/etc/issue"
MOTD = "/etc/motd"


def _file_exists(path):
    return os.path.exists(path)


def _set_kv(path, key, value, sep=" "):
    """在配置文件中设置 key value(幂等): 存在则替换, 不存在则追加。

    自动备份: 首次修改前备份到 Initial_dir(幂等, 内容未变不重复滚动),
    配合 recovery 用 reset_file 恢复原始内容(修复删行式回滚不一致)。
    """
    backup_file_once(Initial_dir, path)
    line = "%s%s%s" % (key, sep, value)
    flags = grep_find("^" + key, path)
    if flags:
        for flag in flags:
            sed_replace(flag, line, path)
    else:
        append_line(line, path)


def _unset_key(path, key):
    """删除配置文件中以 key 开头的行(恢复)。

    注意: 仅在确认初始无该行时用; 初始已有该行应改用 reset_file 恢复。
    """
    remove_line("^" + key, path)


def _pam_line_exists(path, module_line_pattern):
    """检查 PAM 文件中是否存在匹配的配置行。"""
    return bool(grep_find(module_line_pattern, path))


def _pam_append(path, line):
    """向 PAM 文件追加配置行(幂等, 已存在则不追加)。"""
    if not _pam_line_exists(path, line.split()[1] if len(line.split()) > 1 else line):
        append_line(line, path)


def _pam_remove(path, pattern):
    """删除 PAM 文件中匹配的行(恢复)。"""
    remove_line(pattern, path)


class PASSWORD_MIN_LEN(BaseFix):  # 等保 8.1.4.1 a) 口令最小长度
    def __init__(self):
        super().__init__()
        self.id = 340
        self.path = LOGIN_DEFS
        self.description = "等保2.0: 口令最小长度不少于8位"
        self.severity = "high"
        self.suggestion = "PASS_MIN_LEN >= 8, 配合 pam_pwquality minlen=8"

    def check(self):
        if not _file_exists(LOGIN_DEFS):
            return False
        flags = grep_find("^PASS_MIN_LEN", LOGIN_DEFS)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].isdigit() and \
                    int(parts[-1]) >= int(get_policy("password.min_length", 8)):
                return True
        return False

    def run(self):
        _set_kv(LOGIN_DEFS, "PASS_MIN_LEN", str(get_policy("password.min_length", 8)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, LOGIN_DEFS)


class PASSWORD_COMPLEXITY(BaseFix):  # 等保 8.1.4.1 a) 口令复杂度
    def __init__(self):
        super().__init__()
        self.id = 341
        self.path = PWQUALITY_CONF
        self.description = "等保2.0: 口令复杂度(含大小写/数字/特殊字符至少3类)"
        self.severity = "high"
        self.suggestion = "pwquality.conf 设置 minclass=3 或 dcredit/ucredit/lcredit/ocredit"

    def check(self):
        # check 与 run 路径一致: pwquality.conf 优先, 老系统查 system-auth cracklib
        if _file_exists(PWQUALITY_CONF):
            return bool(grep_find("^minclass", PWQUALITY_CONF)) or \
                bool(grep_find("^dcredit", PWQUALITY_CONF))
        if _file_exists(PAM_PASSWD):
            return bool(grep_find("pam_cracklib.so", PAM_PASSWD)) or \
                bool(grep_find("pam_pwquality.so", PAM_PASSWD))
        return False

    def run(self):
        if _file_exists(PWQUALITY_CONF):
            _set_kv(PWQUALITY_CONF, "minlen", "8", sep=" = ")
            _set_kv(PWQUALITY_CONF, "minclass", "3", sep=" = ")
        else:
            # 老系统无 pwquality.conf, 在 system-auth 配置 cracklib
            _pam_append(PAM_PASSWD,
                        "password requisite pam_cracklib.so minlen=8 minclass=3")

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(PWQUALITY_CONF):
            # 从备份恢复 pwquality.conf 原始内容
            reset_file(backup_path, PWQUALITY_CONF)
        else:
            _pam_remove(PAM_PASSWD, "pam_cracklib.so")


class PASSWORD_MAX_DAYS(BaseFix):  # 等保 8.1.4.1 b) 口令定期更换
    def __init__(self):
        super().__init__()
        self.id = 342
        self.path = LOGIN_DEFS
        self.description = "等保2.0: 口令最长使用期限不超过90天"
        self.severity = "medium"
        self.suggestion = "PASS_MAX_DAYS <= 90, 强制定期更换口令"

    def check(self):
        if not _file_exists(LOGIN_DEFS):
            return False
        flags = grep_find("^PASS_MAX_DAYS", LOGIN_DEFS)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].isdigit() and \
                    0 < int(parts[-1]) <= int(get_policy("password.max_days", 90)):
                return True
        return False

    def run(self):
        _set_kv(LOGIN_DEFS, "PASS_MAX_DAYS", str(get_policy("password.max_days", 90)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, LOGIN_DEFS)


class PASSWORD_MIN_DAYS(BaseFix):  # 等保 8.1.4.1 b) 口令最短使用期
    def __init__(self):
        super().__init__()
        self.id = 343
        self.path = LOGIN_DEFS
        self.description = "等保2.0: 口令最短使用期限(防频繁改密绕过历史)"
        self.severity = "low"
        self.suggestion = "PASS_MIN_DAYS >= 1, 防止立即改回原口令"

    def check(self):
        if not _file_exists(LOGIN_DEFS):
            return False
        flags = grep_find("^PASS_MIN_DAYS", LOGIN_DEFS)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].isdigit() and \
                    int(parts[-1]) >= int(get_policy("password.min_days", 1)):
                return True
        return False

    def run(self):
        _set_kv(LOGIN_DEFS, "PASS_MIN_DAYS", str(get_policy("password.min_days", 1)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, LOGIN_DEFS)


class PASSWORD_WARN_AGE(BaseFix):  # 等保 8.1.4.1 b) 口令到期提醒
    def __init__(self):
        super().__init__()
        self.id = 344
        self.path = LOGIN_DEFS
        self.description = "等保2.0: 口令到期前提醒天数不少于7天"
        self.severity = "low"
        self.suggestion = "PASS_WARN_AGE >= 7, 提前提醒用户更换口令"

    def check(self):
        if not _file_exists(LOGIN_DEFS):
            return False
        flags = grep_find("^PASS_WARN_AGE", LOGIN_DEFS)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].isdigit() and \
                    int(parts[-1]) >= int(get_policy("password.warn_age", 7)):
                return True
        return False

    def run(self):
        _set_kv(LOGIN_DEFS, "PASS_WARN_AGE", str(get_policy("password.warn_age", 7)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, LOGIN_DEFS)


def _djb_int_policy(key, default, lo, hi):
    """读取等保加固项数值策略(policy *, 类型守卫 + 范围钳制 + 默认兜底)。
    供 dengbao_*_ext 加固项参数化(0.1.1-11): run/check/suggestion 统一用同一参数。
    key 为完整点路径(如 password.history)。"""
    try:
        val = get_policy(key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证加固可用)


class PASSWORD_HISTORY(BaseFix):  # 等保 8.1.4.1 a) 口令历史不重复
    def __init__(self):
        super().__init__()
        self.id = 345
        self.path = PAM_PASSWD
        # 参数化(0.1.1-11): remember N 从 policy password.history 读取(默认 5,
        # 与内置 PASSWORD_HISTORY #201 同源, 两处历史次数一致), run/check/suggestion 统一
        history = _djb_int_policy("password.history", 5, 0, 24)
        self.description = "等保2.0: 禁止使用最近%d次内的旧口令" % history
        self.severity = "medium"
        self.suggestion = "pam_pwhistory remember=%d, 防止口令循环使用" % history

    def check(self):
        if not _file_exists(PAM_PASSWD):
            return False
        # 参数化判定: 目标 remember 值从 policy 读取(与 run 同一参数), 配置不一致时按配置判定
        history = _djb_int_policy("password.history", 5, 0, 24)
        return bool(grep_find("remember=%d" % history, PAM_PASSWD))

    def run(self):
        # run 时重读 policy(支持热更新)
        history = _djb_int_policy("password.history", 5, 0, 24)
        done = False
        for pam in (PAM_PASSWD, PAM_PASSWORD):
            if _file_exists(pam):
                _pam_append(pam, "password required pam_pwhistory.so remember=%d" % history)
                done = True
        if not done and _file_exists(PAM_PASSWD):
            _pam_append(PAM_PASSWD, "password required pam_unix.so remember=%d" % history)

    def recovery(self, backup_path=Initial_dir):
        # 恢复: 按当前 policy 值删除(与 run 同一参数源, 保证清理目标一致)
        history = _djb_int_policy("password.history", 5, 0, 24)
        for pam in (PAM_PASSWD, PAM_PASSWORD):
            if _file_exists(pam):
                _pam_remove(pam, "pam_pwhistory.so")
                _pam_remove(pam, "remember=%d" % history)


class LOGIN_FAIL_LOCK(BaseFix):  # 等保 8.1.4.1 c) 登录失败锁定
    def __init__(self):
        super().__init__()
        self.id = 346
        self.path = FAILLOCK_CONF
        # 参数化(0.1.1-11): deny/unlock_time 复用 policy login_lock.* 键(与
        # LOGIN_USER_FALSE #6/ACCOUNT_LOCK_TIME #204 同源, 三处锁定阈值一致),
        # run/check/suggestion 统一用同一参数
        deny = _djb_int_policy("login_lock.deny", 5, 3, 10)
        unlock = _djb_int_policy("login_lock.unlock_time", 600, 60, 3600)
        self.description = "等保2.0: 连续失败%d次锁定账户%d秒" % (deny, unlock)
        self.severity = "high"
        self.suggestion = "faillock deny=%d unlock_time=%d, 防暴力破解" % (deny, unlock)

    def check(self):
        # 参数化判定: 目标 deny/unlock_time 从 policy 读取(与 run 同一参数)
        deny = _djb_int_policy("login_lock.deny", 5, 3, 10)
        unlock = _djb_int_policy("login_lock.unlock_time", 600, 60, 3600)
        if _file_exists(FAILLOCK_CONF):
            # 校验 deny 与 unlock_time 均达目标值(原 check 只查 ^deny 存在, 判定不完整)
            return bool(grep_find("^deny = %d" % deny, FAILLOCK_CONF)) and \
                bool(grep_find("^unlock_time = %d" % unlock, FAILLOCK_CONF))
        return bool(grep_find("pam_faillock", PAM_PASSWD)) or \
            bool(grep_find("pam_tally", PAM_PASSWD))

    def run(self):
        # run 时重读 policy(支持热更新), deny/unlock_time 从 policy login_lock.* 读取
        deny = _djb_int_policy("login_lock.deny", 5, 3, 10)
        unlock = _djb_int_policy("login_lock.unlock_time", 600, 60, 3600)
        if _file_exists(FAILLOCK_CONF):
            _set_kv(FAILLOCK_CONF, "deny", str(deny), sep=" = ")
            _set_kv(FAILLOCK_CONF, "unlock_time", str(unlock), sep=" = ")
        else:
            _pam_append(PAM_PASSWD,
                        "auth required pam_faillock.so deny=%d unlock_time=%d" % (deny, unlock))

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(FAILLOCK_CONF):
            # 从备份恢复 faillock.conf 原始内容
            reset_file(backup_path, FAILLOCK_CONF)
        else:
            _pam_remove(PAM_PASSWD, "pam_faillock.so")


class LOGIN_FAIL_LOCK_ROOT(BaseFix):  # 等保 8.1.4.1 c) root 也受锁定约束
    def __init__(self):
        super().__init__()
        self.id = 347
        self.path = FAILLOCK_CONF
        self.description = "等保2.0: root 账户同样受登录失败锁定约束"
        self.severity = "medium"
        self.suggestion = "faillock even_deny_root, root 不豁免失败锁定"

    def check(self):
        # check 与 run 路径一致: faillock.conf 优先, 老系统查 PAM even_deny_root
        if _file_exists(FAILLOCK_CONF):
            return bool(grep_find("^even_deny_root", FAILLOCK_CONF))
        if _file_exists(PAM_PASSWD):
            return bool(grep_find("even_deny_root", PAM_PASSWD))
        return False

    def run(self):
        if _file_exists(FAILLOCK_CONF):
            _set_kv(FAILLOCK_CONF, "even_deny_root", "", sep="")
        else:
            _pam_append(PAM_PASSWD,
                        "auth required pam_faillock.so even_deny_root")

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(FAILLOCK_CONF):
            # 从备份恢复 faillock.conf 原始内容
            reset_file(backup_path, FAILLOCK_CONF)
        else:
            _pam_remove(PAM_PASSWD, "even_deny_root")


class SSH_PROTOCOL_V2(BaseFix):  # 等保 8.1.4.1 e) 远程管理加密
    def __init__(self):
        super().__init__()
        self.id = 348
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 仅使用协议版本2"
        self.severity = "high"
        self.suggestion = "Protocol 2, 禁用不安全的 SSHv1"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        return bool(grep_find("^Protocol 2", SSHD_CONFIG))

    def run(self):
        _set_kv(SSHD_CONFIG, "Protocol", "2")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SSH_STRONG_CIPHERS(BaseFix):  # 等保 8.1.4.1 e) 强加密算法
    def __init__(self):
        super().__init__()
        self.id = 349
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 禁用弱加密算法(3des/blowfish/arcfour)"
        self.severity = "medium"
        self.suggestion = "Ciphers 仅保留 aes128-ctr/aes192-ctr/aes256-ctr 等强算法"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        flags = grep_find("^Ciphers", SSHD_CONFIG)
        if not flags:
            return False
        weak = ("3des", "blowfish", "arcfour", "cast128", "cbc")
        for flag in flags:
            if not any(w in flag for w in weak):
                return True
        return False

    def run(self):
        _set_kv(SSHD_CONFIG, "Ciphers",
                "aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SSH_STRONG_MACS(BaseFix):  # 等保 8.1.4.1 e) 强消息认证码
    def __init__(self):
        super().__init__()
        self.id = 350
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 禁用弱 MAC 算法(md5/sha1 96位)"
        self.severity = "medium"
        self.suggestion = "MACs 仅保留 hmac-sha2-256/hmac-sha2-512 等"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        flags = grep_find("^MACs", SSHD_CONFIG)
        if not flags:
            return False
        weak = ("md5", "96", "ripemd")
        for flag in flags:
            if not any(w in flag for w in weak):
                return True
        return False

    def run(self):
        _set_kv(SSHD_CONFIG, "MACs",
                "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SSH_LOGIN_GRACE_TIME(BaseFix):  # 等保 8.1.4.1 c) 登录宽限期
    def __init__(self):
        super().__init__()
        self.id = 351
        self.path = SSHD_CONFIG
        # 参数化(0.1.1-11): 宽限秒数从 policy session.login_grace_time 读取(默认 30,
        # 与内置 SSH_LOGIN_GRACE_TIME #248 同源), run/check/suggestion 统一用同一参数
        grace = _djb_int_policy("session.login_grace_time", 30, 10, 120)
        self.description = "等保2.0: SSH 登录宽限期不超过%d秒" % grace
        self.severity = "low"
        self.suggestion = "LoginGraceTime %d, 缩短认证等待窗口防慢速攻击" % grace

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        # 参数化判定: 阈值从 policy 读取(与 run 同一参数); 语义保持"≤目标值即通过"
        grace = _djb_int_policy("session.login_grace_time", 30, 10, 120)
        flags = grep_find("^LoginGraceTime", SSHD_CONFIG)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].rstrip('sm').isdigit() and int(parts[-1].rstrip('sm')) <= grace:
                return True
        return False

    def run(self):
        # run 时重读 policy(支持热更新)
        _set_kv(SSHD_CONFIG, "LoginGraceTime", str(_djb_int_policy("session.login_grace_time", 30, 10, 120)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SSH_MAX_AUTH_TRIES(BaseFix):  # 等保 8.1.4.1 c) 认证尝试次数
    def __init__(self):
        super().__init__()
        self.id = 352
        self.path = SSHD_CONFIG
        # 参数化(0.1.1-11): 认证尝试次数从 policy ssh.max_auth_tries 读取(默认 4,
        # 与内置 SSH_MAX_AUTH_TRIES #241 同源), run/check/suggestion 统一用同一参数
        tries = _djb_int_policy("ssh.max_auth_tries", 4, 2, 10)
        self.description = "等保2.0: SSH 单次连接最大认证尝试不超过%d次" % tries
        self.severity = "medium"
        self.suggestion = "MaxAuthTries %d, 限制单连接暴力尝试" % tries

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        # 参数化判定: 阈值从 policy 读取(与 run 同一参数); 语义保持"≤目标值即通过"
        tries = _djb_int_policy("ssh.max_auth_tries", 4, 2, 10)
        flags = grep_find("^MaxAuthTries", SSHD_CONFIG)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and parts[-1].isdigit() and int(parts[-1]) <= tries:
                return True
        return False

    def run(self):
        # run 时重读 policy(支持热更新)
        _set_kv(SSHD_CONFIG, "MaxAuthTries", str(_djb_int_policy("ssh.max_auth_tries", 4, 2, 10)))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SSH_BANNER(BaseFix):  # 等保 8.1.4.1 登录警示
    def __init__(self):
        super().__init__()
        self.id = 353
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 登录前显示法律警示横幅"
        self.severity = "low"
        self.suggestion = "Banner /etc/issue.net, 登录前告知授权使用与审计"

    def check(self):
        # check 与 run 路径一致: sshd_config Banner 配置 + banner 文件都存在
        if not _file_exists(SSHD_CONFIG):
            return False
        flags = grep_find("^Banner", SSHD_CONFIG)
        if not flags:
            return False
        # Banner 指向的文件也应存在(否则登录时横幅为空)
        for flag in flags:
            parts = flag.split()
            if len(parts) >= 2 and _file_exists(parts[-1]):
                return True
        return False

    def run(self):
        banner_file = "/etc/issue.net"
        # banner 文件用 tracked 方案: 初始不存在打标记, recovery 删除还原
        # (修复只恢复 sshd_config 不删 banner 文件, 初始无文件回滚后仍存在的缺陷)
        _write_file_tracked(banner_file,
                            "Authorized access only. All activities may be monitored and reported.\n")
        _set_kv(SSHD_CONFIG, "Banner", banner_file)

    def recovery(self, backup_path=Initial_dir):
        # 1. banner 文件: 初始不存在则删除, 初始存在恢复原内容
        _remove_or_restore("/etc/issue.net", backup_path)
        # 2. sshd_config: 从备份恢复原始 Banner 配置
        reset_file(backup_path, SSHD_CONFIG)


class SSH_PERMIT_EMPTY_PASSWORDS(BaseFix):  # 等保 8.1.4.1 a) 禁空口令登录
    def __init__(self):
        super().__init__()
        self.id = 354
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 禁止空口令账户登录"
        self.severity = "high"
        self.suggestion = "PermitEmptyPasswords no, 空口令账户不允许 SSH 登录"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        return bool(grep_find("^PermitEmptyPasswords no", SSHD_CONFIG))

    def run(self):
        _set_kv(SSHD_CONFIG, "PermitEmptyPasswords", "no")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, SSHD_CONFIG)


class SESSION_TIMEOUT(BaseFix):  # 等保 8.1.4.1 会话超时
    def __init__(self):
        super().__init__()
        self.id = 355
        self.path = PROFILE
        # 参数化(0.1.1-11): 超时秒数从 policy session.tmout 读取(默认 300,
        # 与内置 LOGIN_TMOUT #10 同源, 两处会话超时一致), run/check/suggestion 统一
        tmout = _djb_int_policy("session.tmout", 300, 60, 3600)
        self.description = "等保2.0: 交互式会话空闲超时自动退出(%d秒)" % tmout
        self.severity = "medium"
        self.suggestion = "export TMOUT=%d readonly, 空闲会话自动断开" % tmout

    def check(self):
        if not _file_exists(PROFILE):
            return False
        # 参数化判定: 阈值从 policy 读取(与 run 同一参数); 语义保持"≤目标值即通过"
        # (比目标更严格也算过, 如目标 300 时 TMOUT=120 也算满足)
        tmout = _djb_int_policy("session.tmout", 300, 60, 3600)
        flags = grep_find("TMOUT", PROFILE)
        for flag in flags:
            if "=" in flag:
                val = flag.split("=")[-1].strip().strip(";").split()[0].rstrip(";")
                if val.isdigit() and 0 < int(val) <= tmout:
                    return True
        return False

    def run(self):
        # run 时重读 policy(支持热更新)
        tmout = _djb_int_policy("session.tmout", 300, 60, 3600)
        _pam_append(PROFILE, "TMOUT=%d; readonly TMOUT; export TMOUT" % tmout)

    def recovery(self, backup_path=Initial_dir):
        _pam_remove(PROFILE, "TMOUT")


def _djb_umask_policy():
    """读取 umask 值(policy session.umask, 默认 027)。
    格式校验: 3~4 位八进制数字字符串(如 022/027/077/0027), 非法回退 027。
    供 DEFAULT_UMASK_027 参数化(0.1.1-11): run/check/suggestion 统一用同一参数。
    与内置 REBUILD_UMASK #7 同源(session.umask 键复用)。"""
    try:
        val = get_policy("session.umask", "027")
        s = str(val).strip()
        if s and all(c in "01234567" for c in s) and 3 <= len(s) <= 4:
            return s
        return "027"
    except Exception:
        return "027"  # policy 读取失败回退默认(保证加固可用)


def _umask_strict_enough(cur, target):
    """判断当前 umask 是否足够严格(每位权限掩码均 >= 目标位, 即更收紧)。
    例: target=027 时 cur=077 更严格(其他用户全禁)算通过; cur=022 更宽松不通过。
    逐位比较八进制数字(cur[i] >= target[i] 对所有位成立才算更严格)。"""
    try:
        cur_s = str(cur).strip()
        tgt_s = str(target).strip()
        if not cur_s or not tgt_s:
            return False
        if not all(c in "01234567" for c in cur_s + tgt_s):
            return False
        # 补齐到同长度(右侧对齐, 左侧补 0)
        n = max(len(cur_s), len(tgt_s))
        cur_s = cur_s.zfill(n)
        tgt_s = tgt_s.zfill(n)
        return all(int(cur_s[i]) >= int(tgt_s[i]) for i in range(n))
    except (ValueError, IndexError):
        return False


class DEFAULT_UMASK_027(BaseFix):  # 等保 8.1.4.3 默认权限
    def __init__(self):
        super().__init__()
        self.id = 356
        self.path = PROFILE
        # 参数化(0.1.1-11): umask 值从 policy session.umask 读取(默认 027,
        # 与内置 REBUILD_UMASK #7 同源), run/check/suggestion 统一用同一参数
        um = _djb_umask_policy()
        self.description = "等保2.0: 默认文件权限掩码%s(收紧其他用户权限)" % um
        self.severity = "medium"
        self.suggestion = "umask %s, 新建文件默认其他用户无任何权限" % um

    def check(self):
        if not _file_exists(PROFILE):
            return False
        # 参数化判定: 阈值从 policy 读取(与 run 同一参数); 语义保持"≥目标严格度即通过"
        # (比目标更严格也算过, 如目标 027 时 077 也算满足)
        target = _djb_umask_policy()
        flags = grep_find("umask", PROFILE)
        for flag in flags:
            # 提取 umask 后的数值(如 "umask 027" / "umask 077")
            parts = flag.replace("=", " ").split()
            for p in parts:
                if p.startswith("umask"):
                    continue
                if p and all(c in "01234567" for c in p) and _umask_strict_enough(p, target):
                    return True
        return False

    def run(self):
        # run 时重读 policy(支持热更新)
        _pam_append(PROFILE, "umask %s" % _djb_umask_policy())

    def recovery(self, backup_path=Initial_dir):
        # 恢复: 按当前 policy 值删除(与 run 同一参数源, 保证清理目标一致)
        _pam_remove(PROFILE, "umask %s" % _djb_umask_policy())


class SUDO_USE_PTY(BaseFix):  # 等保 8.1.4.4 sudo 审计强化
    def __init__(self):
        super().__init__()
        self.id = 357
        self.path = "/etc/sudoers"
        self.description = "等保2.0: sudo 强制使用伪终端并记录输入输出"
        self.severity = "low"
        self.suggestion = "Defaults use_pty log_input log_output, sudo 操作可回放审计"

    def check(self):
        if not _file_exists("/etc/sudoers"):
            return False
        return bool(grep_find("use_pty", "/etc/sudoers"))

    def run(self):
        sudoers = "/etc/sudoers"
        if _file_exists(sudoers):
            _pam_append(sudoers, "Defaults use_pty")
            _pam_append(sudoers, "Defaults log_input,log_output")
            _pam_append(sudoers, "Defaults iolog_dir=/var/log/sudo-io")

    def recovery(self, backup_path=Initial_dir):
        sudoers = "/etc/sudoers"
        if _file_exists(sudoers):
            _pam_remove(sudoers, "use_pty")
            _pam_remove(sudoers, "log_input")
            _pam_remove(sudoers, "iolog_dir")


class DISABLE_SYSTEM_ACCOUNTS_LOGIN(BaseFix):  # 等保 8.1.4.1 a) 系统账户禁登录
    def __init__(self):
        super().__init__()
        self.id = 358
        self.path = "/etc/passwd"
        self.description = "等保2.0: 系统服务账户禁止登录(shell 设为 nologin)"
        self.severity = "high"
        self.suggestion = "bin/daemon/adm/lp 等系统账户 shell 设为 /sbin/nologin"

    _SYS_ACCOUNTS = ("bin", "daemon", "adm", "lp", "sync", "shutdown",
                     "halt", "mail", "operator", "games", "ftp", "nobody")

    def check(self):
        if not _file_exists("/etc/passwd"):
            return False
        try:
            with open("/etc/passwd", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 7 and parts[0] in self._SYS_ACCOUNTS:
                        shell = parts[6]
                        if "nologin" not in shell and "false" not in shell:
                            return False
            return True
        except (IOError, OSError):
            return False

    def run(self):
        nologin = "/sbin/nologin"
        if not _file_exists(nologin):
            nologin = "/usr/sbin/nologin"
        for acct in self._SYS_ACCOUNTS:
            run_shell("usermod -s %s %s >/dev/null 2>&1" % (nologin, acct), False)

    def recovery(self, backup_path=Initial_dir):
        # 恢复为系统默认 shell(保守恢复为 /bin/sh, 实际环境按需调整)
        for acct in self._SYS_ACCOUNTS:
            run_shell("usermod -s /bin/sh %s >/dev/null 2>&1" % acct, False)


class RESTRICT_SU_WHEEL(BaseFix):  # 等保 8.1.4.1 限制 su 提权
    def __init__(self):
        super().__init__()
        self.id = 359
        self.path = "/etc/pam.d/su"
        self.description = "等保2.0: 仅 wheel 组成员可使用 su 提权"
        self.severity = "medium"
        self.suggestion = "pam_wheel.so use_uid, 非 wheel 组禁止 su"

    def check(self):
        su_pam = "/etc/pam.d/su"
        if not _file_exists(su_pam):
            return False
        flags = grep_find("pam_wheel", su_pam)
        for flag in flags:
            if not flag.strip().startswith("#"):
                return True
        return False

    def run(self):
        su_pam = "/etc/pam.d/su"
        if _file_exists(su_pam):
            # 备份供 recovery 恢复原状(初始有有效行恢复有效行,
            # 初始只有注释行或无行回到原状; 修复注释化回滚不一致)
            backup_file(Initial_dir, su_pam)
            # 取消注释或追加 pam_wheel 行
            flags = grep_find("pam_wheel", su_pam)
            if flags:
                for flag in flags:
                    if flag.strip().startswith("#"):
                        sed_replace(flag, flag.lstrip("#").strip(), su_pam)
            else:
                append_line("auth required pam_wheel.so use_uid", su_pam)

    def recovery(self, backup_path=Initial_dir):
        su_pam = "/etc/pam.d/su"
        if _file_exists(su_pam):
            # 从备份恢复原始 pam.d/su 内容(初始有有效行则恢复,
            # 初始只有注释行则回到注释态, 比注释化更精确)
            reset_file(backup_path, su_pam)


# ---------------- 登录界面提醒(等保 8.1.4.1 补充, ID 420~422) ----------------

_ISSUE_CONTENT = """=============================================================
                警  告  WARNING
  本系统仅限授权用户访问, 所有操作将被记录和审计。
  未授权访问将被追究法律责任。
  Authorized access only. All activities are logged.
=============================================================
"""


class LOGIN_ISSUE_BANNER(BaseFix):  # 等保 8.1.4.1 本地登录前横幅
    def __init__(self):
        super().__init__()
        self.id = 420
        self.path = ISSUE
        self.description = "等保2.0: 本地登录界面显示法律警示横幅(/etc/issue)"
        self.severity = "medium"
        self.suggestion = "/etc/issue 写入授权使用与审计警示, 登录前展示"

    def check(self):
        if not _file_exists(ISSUE):
            return False
        with open(ISSUE, encoding="utf-8", errors="replace") as f:
            content = f.read()
        return bool(content.strip()) and \
            ("授权" in content or "Authorized" in content or "WARNING" in content.upper())

    def run(self):
        _write_file_tracked(ISSUE, _ISSUE_CONTENT)

    def recovery(self, backup_path=Initial_dir):
        _remove_or_restore(ISSUE, backup_path)


class LOGIN_MOTD_NOTICE(BaseFix):  # 等保 8.1.4.1 登录后通知
    def __init__(self):
        super().__init__()
        self.id = 421
        self.path = MOTD
        self.description = "等保2.0: 登录后显示安全提示(/etc/motd)"
        self.severity = "low"
        self.suggestion = "/etc/motd 写入登录后安全提示信息"

    def check(self):
        if not _file_exists(MOTD):
            return False
        with open(MOTD, encoding="utf-8", errors="replace") as f:
            return bool(f.read().strip())

    def run(self):
        _write_file_tracked(MOTD, "提示: 您已通过身份验证登录本系统, 请遵守安全策略, 操作全程留痕。\n")

    def recovery(self, backup_path=Initial_dir):
        _remove_or_restore(MOTD, backup_path)


class LOGIN_ISSUE_NET(BaseFix):  # 等保 8.1.4.1 远程登录横幅
    def __init__(self):
        super().__init__()
        self.id = 422
        self.path = "/etc/issue.net"
        self.description = "等保2.0: 远程登录界面显示警示横幅(/etc/issue.net)"
        self.severity = "medium"
        self.suggestion = "/etc/issue.net 写入警示, SSH/telnet 登录前展示"

    def check(self):
        if not _file_exists("/etc/issue.net"):
            return False
        with open("/etc/issue.net", encoding="utf-8", errors="replace") as f:
            content = f.read()
        return bool(content.strip())

    def run(self):
        _write_file_tracked("/etc/issue.net", _ISSUE_CONTENT)

    def recovery(self, backup_path=Initial_dir):
        _remove_or_restore("/etc/issue.net", backup_path)
