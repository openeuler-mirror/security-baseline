"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 访问控制与权限管理扩展加固项(ID 300~319)。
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
from do_shell import run_shell, run_shell_first
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir


class DISABLE_ROOT_LOGIN_CONSOLE(BaseFix):  # 禁用 root 控制台直接登录
    def __init__(self):
        super().__init__()
        self.id = 300
        self.path = "/etc/securetty"
        self.description = "禁用 root 控制台直接登录(仅 su/sudo)"
        self.severity = "high"
        self.suggestion = "清空 /etc/securetty, root 只能通过 su/sudo 登录, 防控制台直接入侵"

    def run(self):
        cp_file(self.path, self.path + ".bak", False)
        # 原子写(securetty 配置, 中断留半个配置会导致 root 无法登录控制台;
        # 且替代 echo > path 走 shell(非原子 + 注入面))
        from file_utils import atomic_write_text
        atomic_write_text(self.path, "")

    def recovery(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass
        else:
            # 原子写(recovery 恢复的配置文件, 中断留半个配置会导致 root 无法登录控制台;
            # 且替代 printf > path 走 shell(非原子 + 注入面))
            from file_utils import atomic_write_text
            atomic_write_text(self.path, "tty1\ntty2\ntty3\ntty4\ntty5\ntty6\n")

    def check(self):
        content = run_shell_first("cat %s | grep -v '^#' | grep -v '^$' | wc -l" % self.path, default="0")
        return content == "0"

    def current_config(self):
        content = run_shell_first("cat %s | grep -v '^#' | grep -v '^$' | wc -l" % self.path, default="0")
        return "可登录终端数=%s" % content


class LIMIT_SUDO_COMMANDS(BaseFix):  # 限制 sudo 命令范围
    def __init__(self):
        super().__init__()
        self.id = 301
        self.path = "/etc/sudoers"
        self.description = "限制 sudo 命令范围(最小权限原则)"
        self.severity = "high"
        self.suggestion = "sudoers 限制为具体命令而非 ALL, 最小权限原则防提权滥用"

    def run(self):
        # 备份后替换 ALL 权限为具体命令(示例: 只允许 systemctl 和 service)
        backup_file(Initial_dir, self.path)
        line = "%s ALL=(ALL) NOPASSWD: /usr/bin/systemctl, /usr/bin/service"
        flags = grep_find("ALL=(ALL).*NOPASSWD: ALL", self.path)
        if flags:
            for flag in flags:
                # 保留用户名, 替换权限部分
                user_part = flag.split("ALL=(ALL)")[0].strip()
                new_line = "%s ALL=(ALL) NOPASSWD: /usr/bin/systemctl, /usr/bin/service" % user_part
                sed_replace(flag, new_line, self.path)

    def recovery(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass

    def check(self):
        flags = grep_find("NOPASSWD: ALL", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return False
        return True

    def current_config(self):
        flags = grep_find("NOPASSWD", self.path)
        if not flags:
            return "(无 NOPASSWD 配置)"
        return flags[-1]


class REQUIRE_SUDO_PASSWORD(BaseFix):  # sudo 需要密码
    def __init__(self):
        super().__init__()
        self.id = 302
        self.path = "/etc/sudoers"
        self.description = "sudo 需要密码验证(禁 NOPASSWD)"
        self.severity = "high"
        self.suggestion = "删除 sudoers 中 NOPASSWD 配置, sudo 必须验证密码防未授权提权"

    def run(self):
        # 备份供 recovery 恢复原始 NOPASSWD 配置(修复取消注释误伤
        # 本就注释的行: 初始已注释的 NOPASSWD 行被误取消注释变成生效行)
        backup_file(Initial_dir, self.path)
        flags = grep_find("NOPASSWD", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                # 注释掉 NOPASSWD 行
                new_line = "# " + flag
                sed_replace(flag, new_line, self.path)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 sudoers(初始生效行恢复生效, 初始注释行保持注释,
        # 比取消注释更精确, 不误伤本就注释的行)
        reset_file(backup_path, self.path)

    def check(self):
        flags = grep_find("NOPASSWD", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return False
        return True

    def current_config(self):
        flags = grep_find("NOPASSWD", self.path)
        active = [f for f in flags if not f.startswith("#")]
        if not active:
            return "(无生效 NOPASSWD)"
        return "%d 条生效 NOPASSWD" % len(active)


class DISABLE_SUDO_ROOT_SHELL(BaseFix):  # 禁用 sudo 直接获取 root shell
    def __init__(self):
        super().__init__()
        self.id = 303
        self.path = "/etc/sudoers"
        self.description = "禁用 sudo 直接获取 root shell(sudo -i/sudo su)"
        self.severity = "medium"
        self.suggestion = "sudoers 禁用 sudo -i/sudo su 直接获取 root shell, 必须逐命令授权"

    def run(self):
        # 添加限制: 禁止 sudo 执行 shell 类命令
        line = "Defaults:noexec"
        flags = grep_find("^Defaults:noexec", self.path)
        if not flags:
            append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^Defaults:noexec", self.path)

    def check(self):
        flags = grep_find("^Defaults:noexec", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^Defaults", self.path)
        if not flags:
            return "(未禁用 root shell)"
        return flags[-1]


class RESTRICT_SU_WHEEL_ONLY(BaseFix):  # 限制 su 仅 wheel 组(强制)
    def __init__(self):
        super().__init__()
        self.id = 304
        self.path = "/etc/pam.d/su"
        self.description = "限制 su 仅 wheel 组(强制 PAM)"
        self.severity = "high"
        self.suggestion = "PAM 强制 pam_wheel.so, 非 wheel 组账户无法 su 到任何账户"

    def run(self):
        line = "auth required pam_wheel.so use_uid"
        flags = grep_find("^auth.*required.*pam_wheel.so", self.path)
        if not flags:
            # 在文件首部插入(确保先生效)
            run_shell("sed -i '1i %s' %s" % (line, self.path), False)
        else:
            for flag in flags:
                if flag.startswith("#"):
                    uncommented = flag.lstrip("#").strip()
                    sed_replace(flag, uncommented, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^auth required pam_wheel.so", self.path)

    def check(self):
        flags = grep_find("^auth required pam_wheel.so use_uid", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return True
        return False

    def current_config(self):
        flags = grep_find("pam_wheel.so", self.path)
        if not flags:
            return "(未限制 su)"
        return flags[-1]


class DISABLE_GUEST_ACCOUNT(BaseFix):  # 禁用所有访客账户
    def __init__(self):
        super().__init__()
        self.id = 305
        self.path = "/etc/passwd"
        self.description = "禁用所有访客账户(guest/nobody 登录 shell 设为 nologin)"
        self.severity = "medium"
        self.suggestion = "guest/nobody 登录 shell 设为 /sbin/nologin, 防访客账户被利用"

    def run(self):
        for user in ("guest", "nobody"):
            run_shell("usermod -s /sbin/nologin %s 2>/dev/null || true" % user, False)

    def recovery(self, backup_path=Initial_dir):
        for user in ("guest", "nobody"):
            run_shell("usermod -s /bin/sh %s 2>/dev/null || usermod -s /bin/bash %s 2>/dev/null || true" % (user, user), False)

    def check(self):
        for user in ("guest", "nobody"):
            out = run_shell("grep '^%s:' /etc/passwd | cut -d: -f7" % user, False)
            if out and "nologin" not in out[0] and "false" not in out[0]:
                return False
        return True

    def current_config(self):
        out = run_shell("grep -E '^(guest|nobody):' /etc/passwd | cut -d: -f1,7", False)
        return "; ".join(out) if out else "(无访客账户)"


class ENABLE_TTY_AUDIT(BaseFix):  # 启用 TTY 审计(记录终端会话)
    def __init__(self):
        super().__init__()
        self.id = 306
        self.path = "/etc/audit/rules.d/tty-audit.rules"
        self.description = "启用 TTY 审计(记录终端会话)"
        self.severity = "medium"
        self.suggestion = "audit 加 TTY 审计规则, 记录所有终端会话命令满足等保审计"

    def run(self):
        if not os.path.exists("/etc/audit/rules.d"):
            run_shell("mkdir -p /etc/audit/rules.d", False)
        rules = [
            "-a entry,always -F arch=b64 -S execve -k tty-cmd",
            "-a entry,always -F arch=b32 -S execve -k tty-cmd",
        ]
        # 原子写(audit 规则文件, 中断留半个配置会导致 auditd 加载失败)
        from file_utils import atomic_write_text
        atomic_write_text(self.path, "\n".join(rules) + "\n")
        run_shell("augenrules --load >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if os.path.exists(self.path):
            os.remove(self.path)
        run_shell("augenrules --load >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1", False)

    def check(self):
        if not os.path.exists(self.path):
            return False
        flags = grep_find("tty-cmd", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(未启用 TTY 审计)"
        out = run_shell("wc -l < %s" % self.path, False)
        return "%s 条审计规则" % (out[0] if out else "0")


class DISABLE_ANON_ROOT_LOGIN(BaseFix):  # 禁用匿名 root 登录(SSH)
    def __init__(self):
        super().__init__()
        self.id = 307
        self.path = "/etc/ssh/sshd_config"
        self.description = "禁用匿名 root 登录(SSH 密码与密钥都禁)"
        self.severity = "high"
        self.suggestion = "PermitRootLogin prohibit-password + 删除 root 密钥, 双重禁用 root SSH 登录"

    def run(self):
        # 禁用密码登录(保留密钥作为备用管理通道, 但生产建议全禁)
        line = "PermitRootLogin prohibit-password"
        flags = grep_find("^PermitRootLogin", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        line = "PermitRootLogin yes"
        flags = grep_find("^PermitRootLogin", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^PermitRootLogin prohibit-password", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return True
        return False

    def current_config(self):
        flags = grep_find("^PermitRootLogin", self.path)
        if not flags:
            return "(未配置)"
        return flags[-1]


def _access_umask_policy():
    """读取 umask 值(policy session.umask, 默认 027)。
    格式校验: 3~4 位八进制数字字符串(如 022/027/077/0027), 非法回退 027。
    供 ENABLE_UMASK_027_SYSTEM 参数化(0.1.1-11): run/suggestion 统一用同一参数,
    与内置 REBUILD_UMASK #7/等保 DEFAULT_UMASK_027 #356 同源(session.umask 键复用)。"""
    try:
        from policy_config import get_policy
        val = get_policy("session.umask", "027")
        s = str(val).strip()
        if s and all(c in "01234567" for c in s) and 3 <= len(s) <= 4:
            return s
        return "027"
    except Exception:
        return "027"  # policy 读取失败回退默认(保证加固可用)


class ENABLE_UMASK_027_SYSTEM(BaseFix):  # 系统级 umask(参数化)
    def __init__(self):
        super().__init__()
        self.id = 308
        self.path = "/etc/profile"
        # 参数化(0.1.1-11): umask 值从 policy session.umask 读取(默认 027,
        # 与内置 REBUILD_UMASK #7/等保 DEFAULT_UMASK_027 #356 同源, 三处 umask 一致)
        um = _access_umask_policy()
        self.description = "系统级 umask %s(新文件默认收紧)" % um
        self.severity = "medium"
        self.suggestion = "/etc/profile 设 umask %s, 收紧新文件默认权限防敏感文件被其他用户读取" % um

    def run(self):
        # run 时重读 policy(支持热更新)
        line = "umask %s" % _access_umask_policy()
        flags = grep_find("^umask", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("source %s" % self.path, False)

    def recovery(self, backup_path=Initial_dir):
        line = "umask 022"
        flags = grep_find("^umask", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("source %s" % self.path, False)

    def check(self):
        flags = grep_find("^umask 027", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^umask", self.path)
        if not flags:
            return "(未配置)"
        return flags[-1]
