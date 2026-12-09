"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 账户与认证安全扩展加固项(ID 200~219), 与现有内置项(1~28)隔离。
# 参考 Linux 安全加固标准(CIS/STIG/等保), 全部支持可回退。
import os
from base_function import (
    split_file_by_line,
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    cp_file,
    rm_file,
    backup_file,
    reset_file,
    BaseFix,
    comment_out_line,
    replace_line,
    check_file_permission,
)
from do_shell import run_shell, run_shell_first
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir


class SECURE_SU_ROOT(BaseFix):  # 限制 su 到 root 的权限(仅 wheel 组)
    def __init__(self):
        super().__init__()
        self.id = 200
        self.path = "/etc/pam.d/su"
        self.description = "限制 su 到 root 仅 wheel 组可用"
        self.severity = "high"
        self.suggestion = "配置 pam_wheel.so 限制 su 到 root 仅 wheel 组, 防止普通账户提权"

    def run(self):
        # 取消 pam_wheel.so 行的注释(启用 wheel 限制):
        # comment_out_line 只能注释掉行, 没有取消注释的反向操作,
        # 改用 sed_replace 把注释行替换为生效行
        backup_file(Initial_dir, self.path)
        flags = grep_find("^#.*pam_wheel.so", self.path)
        for flag in flags:
            # 去掉行首 # 与空格, 恢复为生效行
            uncommented = flag.lstrip("#").strip()
            if uncommented and "use_uid" not in uncommented:
                uncommented = uncommented + " use_uid"
            sed_replace(flag, uncommented, self.path)
        # 无注释行时追加生效行(幂等)
        run_shell("grep -q '^auth.*required.*pam_wheel.so' %s || echo 'auth required pam_wheel.so use_uid' >> %s" % (self.path, self.path), False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 pam.d/su 内容(初始有有效行恢复有效行,
        # 初始只有注释行回到注释态; 修复 comment_out_line 参数错乱的崩溃)
        reset_file(backup_path, self.path)
        run_shell("systemctl restart systemd-logind >/dev/null 2>&1 || true", False)

    def check(self):
        flags = grep_find("^auth.*required.*pam_wheel.so", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return True
        return False

    def current_config(self):
        flags = grep_find("pam_wheel.so", self.path)
        if not flags:
            return "(未配置 pam_wheel 限制)"
        return flags[-1]


def _acct_int_policy(key, default, lo, hi):
    """读取 account 相关数值策略(policy password.*, 类型守卫 + 范围钳制 + 默认兜底)。
    供 PASSWORD_HISTORY/PASSWORD_FAILEDDELAY 参数化(0.1.1-11):
    run/check/suggestion 统一用同一参数。"""
    try:
        from policy_config import get_policy
        val = get_policy(key, default)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return default
        return max(lo, min(int(val), hi))
    except Exception:
        return default  # policy 读取失败回退默认(保证加固可用)


class PASSWORD_HISTORY(BaseFix):  # 密码历史记录(禁止使用最近 N 次密码)
    def __init__(self):
        super().__init__()
        self.id = 201
        self.path = "/etc/pam.d/system-auth"
        # 参数化(0.1.1-11): remember N 从 policy password.history 读取(默认 5),
        # run/check/suggestion 统一用同一参数(配置不一致时按配置执行与判定)
        history = _acct_int_policy("password.history", 5, 0, 24)
        self.description = "密码历史记录(禁止使用最近 %d 次密码)" % history
        self.severity = "medium"
        self.suggestion = "配置 pam_pwhistory.so remember=%d, 防止密码重复使用" % history

    def run(self):
        # run 时重读 policy(支持热更新)
        history = _acct_int_policy("password.history", 5, 0, 24)
        line = "password required pam_pwhistory.so remember=%d" % history
        flags = grep_find("pam_pwhistory.so", self.path)
        if not flags:
            append_line(line, self.path)
        else:
            for flag in flags:
                if ("remember=%d" % history) not in flag:
                    sed_replace(flag, line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("pam_pwhistory.so", self.path)

    def check(self):
        # 参数化判定: 目标 remember 值从 policy 读取(与 run 同一参数),
        # 配置不一致时按配置判定
        history = _acct_int_policy("password.history", 5, 0, 24)
        flags = grep_find("pam_pwhistory.so.*remember=%d" % history, self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("pam_pwhistory.so", self.path)
        if not flags:
            return "(未配置密码历史)"
        return flags[-1]


class PASSWORD_FAILEDDELAY(BaseFix):  # 密码失败延迟(防暴力破解)
    def __init__(self):
        super().__init__()
        self.id = 202
        self.path = "/etc/pam.d/system-auth"
        # 参数化(0.1.1-11): delay 微秒数从 policy password.fail_delay_us 读取(默认
        # 4000000us=4秒), run/check/suggestion 统一用同一参数(配置不一致时按配置执行)
        delay = _acct_int_policy("password.fail_delay_us", 4000000, 1000000, 10000000)
        self.description = "密码失败延迟(失败后延迟 %.1f 秒)" % (delay / 1000000.0)
        self.severity = "medium"
        self.suggestion = "配置 pam_faildelay.so delay=%d, 失败后延迟 %.1f 秒防暴力破解" % (
            delay, delay / 1000000.0)

    def run(self):
        # run 时重读 policy(支持热更新)
        delay = _acct_int_policy("password.fail_delay_us", 4000000, 1000000, 10000000)
        line = "auth optional pam_faildelay.so delay=%d" % delay
        flags = grep_find("pam_faildelay.so", self.path)
        if not flags:
            append_line(line, self.path)
        else:
            for flag in flags:
                if ("delay=%d" % delay) not in flag:
                    sed_replace(flag, line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("pam_faildelay.so", self.path)

    def check(self):
        # 参数化判定: 目标 delay 值从 policy 读取(与 run 同一参数), 配置不一致时按配置判定
        delay = _acct_int_policy("password.fail_delay_us", 4000000, 1000000, 10000000)
        flags = grep_find("pam_faildelay.so.*delay=%d" % delay, self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("pam_faildelay.so", self.path)
        if not flags:
            return "(未配置失败延迟)"
        return flags[-1]


class SECURE_CONSOLE(BaseFix):  # 限制 root 仅在安全终端登录
    def __init__(self):
        super().__init__()
        self.id = 203
        self.path = "/etc/securetty"
        self.description = "限制 root 仅在安全终端(tty1)登录"
        self.severity = "high"
        self.suggestion = "/etc/securetty 只保留 tty1, 禁止 root 从网络终端直接登录"

    def run(self):
        # 备份后只保留 tty1
        cp_file(self.path, self.path + ".bak", False)
        # 原子写(securetty 配置, 中断留半个配置会导致 root 无法登录控制台;
        # 且替代 echo > path 走 shell(非原子 + 注入面))
        from file_utils import atomic_write_text
        atomic_write_text(self.path, "tty1\n")

    def recovery(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass
        else:
            # 恢复常见终端
            # 恢复常见终端
            # 原子写(recovery 恢复的配置文件, 中断留半个配置会导致 root 无法登录控制台;
            # 且替代 printf > path 走 shell(非原子 + 注入面))
            from file_utils import atomic_write_text
            atomic_write_text(self.path, "tty1\ntty2\ntty3\ntty4\ntty5\ntty6\n")

    def check(self):
        content = run_shell_first("cat %s | grep -v '^#' | grep -v '^$' | wc -l" % self.path, default="0")
        return content == "1"

    def current_config(self):
        content = run_shell("cat %s | grep -v '^#' | grep -v '^$'" % self.path, False)
        return ",".join(content) if content else "(空)"


class ACCOUNT_LOCK_TIME(BaseFix):  # 账户锁定时间(失败后锁定时长参数化)
    def __init__(self):
        super().__init__()
        self.id = 204
        self.path = "/etc/pam.d/system-auth"
        # 参数化(0.1.1-11): deny/unlock_time 复用 policy login_lock.* 键(与 LOGIN_USER_FALSE
        # 一致, 两处锁定时长同源, 避免改了一处另一处不一致), run/check/suggestion 统一
        deny = _acct_int_policy("login_lock.deny", 5, 3, 10)
        unlock = _acct_int_policy("login_lock.unlock_time", 600, 60, 3600)
        self.description = "账户锁定时间(失败后锁定 %d 秒)" % unlock
        self.severity = "medium"
        self.suggestion = "配置 pam_faillock.so deny=%d unlock_time=%d, 失败后锁定 %d 秒" % (
            deny, unlock, unlock)

    def run(self):
        # run 时重读 policy(支持热更新), deny/unlock_time 从 policy login_lock.* 读取
        deny = _acct_int_policy("login_lock.deny", 5, 3, 10)
        unlock = _acct_int_policy("login_lock.unlock_time", 600, 60, 3600)
        line = "auth required pam_faillock.so preauth silent deny=%d unlock_time=%d" % (deny, unlock)
        flags = grep_find("pam_faillock.so.*preauth", self.path)
        if not flags:
            append_line(line, self.path)
        else:
            for flag in flags:
                if ("unlock_time=%d" % unlock) not in flag:
                    sed_replace(flag, line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("pam_faillock.so", self.path)

    def check(self):
        # 参数化判定: 目标 unlock_time 从 policy 读取(与 run 同一参数), 配置不一致时按配置判定
        unlock = _acct_int_policy("login_lock.unlock_time", 600, 60, 3600)
        flags = grep_find("pam_faillock.so.*unlock_time=%d" % unlock, self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("pam_faillock.so", self.path)
        if not flags:
            return "(未配置账户锁定)"
        return flags[-1]


class DISABLE_GUEST(BaseFix):  # 禁用 guest 账户
    def __init__(self):
        super().__init__()
        self.id = 205
        self.path = "/etc/lightdm/lightdm.conf"
        self.description = "禁用 guest 访客账户"
        self.severity = "medium"
        self.suggestion = "禁用 lightdm guest 访客账户, 防止未授权访问"

    def run(self):
        if not os.path.exists(self.path):
            # 无 lightdm 视为已满足(无 guest 可禁)
            return
        line = "allow-guest=false"
        flags = grep_find("^allow-guest", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        if not os.path.exists(self.path):
            return
        remove_line("^allow-guest", self.path)

    def check(self):
        if not os.path.exists(self.path):
            return True  # 无 lightdm 视为满足
        flags = grep_find("^allow-guest=false", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 lightdm, guest 不可用)"
        flags = grep_find("^allow-guest", self.path)
        if not flags:
            return "(未禁用 guest)"
        return flags[-1]
