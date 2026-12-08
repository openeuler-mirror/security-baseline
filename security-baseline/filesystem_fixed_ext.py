"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 文件系统与权限安全扩展加固项(ID 260~279)。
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


def _file_chmod(path, mode):
    """设置文件权限(幂等)。"""
    import stat
    target = int(str(mode), 8)
    if not os.path.exists(path):
        return False
    current = stat.S_IMODE(os.stat(path).st_mode)
    if current == target:
        return False
    run_shell("chmod %s %s" % (mode, path), False)
    return True


def _file_chown(path, owner):
    """设置文件属主(幂等)。"""
    if not os.path.exists(path):
        return False
    run_shell("chown %s %s" % (owner, path), False)
    return True


class SECURE_SHADOW_PERM(BaseFix):  # /etc/shadow 权限 000
    def __init__(self):
        super().__init__()
        self.id = 260
        self.path = "/etc/shadow"
        self.description = "/etc/shadow 权限设为 000(仅 root 可读写)"
        self.severity = "high"
        self.suggestion = "chmod 000 /etc/shadow, 防止非 root 读取密码哈希"

    def run(self):
        _file_chmod(self.path, "000")
        _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        _file_chmod(self.path, "600")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return False
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0

    def current_config(self):
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class SECURE_GSHADOW_PERM(BaseFix):  # /etc/gshadow 权限 000
    def __init__(self):
        super().__init__()
        self.id = 261
        self.path = "/etc/gshadow"
        self.description = "/etc/gshadow 权限设为 000"
        self.severity = "high"
        self.suggestion = "chmod 000 /etc/gshadow, 防止非 root 读取组密码哈希"

    def run(self):
        if os.path.exists(self.path):
            _file_chmod(self.path, "000")
            _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        if os.path.exists(self.path):
            _file_chmod(self.path, "600")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return True  # 无 gshadow 视为满足
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 /etc/gshadow)"
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class SECURE_PASSWD_PERM(BaseFix):  # /etc/passwd 权限 644
    def __init__(self):
        super().__init__()
        self.id = 262
        self.path = "/etc/passwd"
        self.description = "/etc/passwd 权限设为 644"
        self.severity = "medium"
        self.suggestion = "chmod 644 /etc/passwd, 防止非 root 修改账户信息"

    def run(self):
        _file_chmod(self.path, "644")
        _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        _file_chmod(self.path, "644")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return False
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o644

    def current_config(self):
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class SECURE_GROUP_PERM(BaseFix):  # /etc/group 权限 644
    def __init__(self):
        super().__init__()
        self.id = 263
        self.path = "/etc/group"
        self.description = "/etc/group 权限设为 644"
        self.severity = "medium"
        self.suggestion = "chmod 644 /etc/group, 防止非 root 修改组信息"

    def run(self):
        _file_chmod(self.path, "644")
        _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        _file_chmod(self.path, "644")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return False
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o644

    def current_config(self):
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class SECURE_SUDOERS_PERM(BaseFix):  # /etc/sudoers 权限 440
    def __init__(self):
        super().__init__()
        self.id = 264
        self.path = "/etc/sudoers"
        self.description = "/etc/sudoers 权限设为 440"
        self.severity = "high"
        self.suggestion = "chmod 440 /etc/sudoers, 防止非 root 读取/修改提权配置"

    def run(self):
        _file_chmod(self.path, "440")
        _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        _file_chmod(self.path, "440")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return False
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o440

    def current_config(self):
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class SECURE_SSH_CONFIG_PERM(BaseFix):  # /etc/ssh/sshd_config 权限 600
    def __init__(self):
        super().__init__()
        self.id = 265
        self.path = "/etc/ssh/sshd_config"
        self.description = "/etc/ssh/sshd_config 权限设为 600"
        self.severity = "high"
        self.suggestion = "chmod 600 /etc/ssh/sshd_config, 防止非 root 读取 SSH 配置"

    def run(self):
        _file_chmod(self.path, "600")
        _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        _file_chmod(self.path, "600")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return False
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o600

    def current_config(self):
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"


class DISABLE_COREDUMP(BaseFix):  # 禁用 core dump
    def __init__(self):
        super().__init__()
        self.id = 266
        self.path = "/etc/security/limits.conf"
        self.description = "禁用 core dump(防敏感信息泄漏)"
        self.severity = "medium"
        self.suggestion = "limits.conf 加 '* hard core 0', 禁用 core dump 防内存敏感信息泄漏"

    def run(self):
        line = "* hard core 0"
        backup_file(Initial_dir, self.path)
        flags = grep_find("core", self.path)
        found = False
        for flag in flags:
            if "hard core" in flag and not flag.startswith("#"):
                if "0" not in flag.split()[-1]:
                    sed_replace(flag, line, self.path)
                found = True
                break
        if not found:
            append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 limits.conf(初始有 hard core 行恢复该行,
        # 初始无则回到无行; 修复删行式回滚)
        reset_file(backup_path, self.path)

    def check(self):
        flags = grep_find("hard core 0", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return True
        return False

    def current_config(self):
        flags = grep_find("hard core", self.path)
        if not flags:
            return "(未禁用 core dump)"
        return flags[-1]


class SECURE_TMP_NOEXEC(BaseFix):  # /tmp 挂载 noexec
    def __init__(self):
        super().__init__()
        self.id = 267
        self.path = "/etc/fstab"
        self.description = "/tmp 挂载 noexec(防临时目录执行恶意程序)"
        self.severity = "medium"
        self.suggestion = "/tmp 挂载加 noexec/nosuid/nodev, 防止在临时目录执行恶意程序"

    def run(self):
        line = "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0"
        backup_file(Initial_dir, self.path)
        flags = grep_find("^tmpfs.*/tmp", self.path)
        if not flags:
            append_line(line, self.path)
        else:
            for flag in flags:
                if "noexec" not in flag:
                    sed_replace(flag, line, self.path)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 fstab(初始有 /tmp 行恢复该行,
        # 初始无则回到无行; 修复删行式回滚)
        reset_file(backup_path, self.path)

    def check(self):
        flags = grep_find("^tmpfs.*/tmp.*noexec", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("/tmp", self.path)
        if not flags:
            return "(未配置 /tmp noexec)"
        return flags[-1]


class DISABLE_USB_STORAGE(BaseFix):  # 禁用 USB 存储
    def __init__(self):
        super().__init__()
        self.id = 268
        self.path = "/etc/modprobe.d/usb-storage.conf"
        self.description = "禁用 USB 存储(防数据外泄)"
        self.severity = "medium"
        self.suggestion = "modprobe.d 加 'install usb-storage /bin/true', 禁用 USB 存储设备"

    def run(self):
        line = "install usb-storage /bin/true"
        if not os.path.exists(self.path):
            # 初始不存在: 打标记供 recovery 删除还原(而非 reset_file 从历史遗留恢复)
            import hashlib
            os.makedirs(Initial_dir, exist_ok=True)
            marker = os.path.join(Initial_dir, ".created_%s" % hashlib.md5(self.path.encode()).hexdigest()[:12])
            with open(marker, "w") as f:
                f.write(self.path)
            # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常;
            # 且替代 echo > path 走 shell(非原子 + 注入面))
            from file_utils import atomic_write_text
            os.makedirs("/etc/modprobe.d", exist_ok=True)
            atomic_write_text(self.path, line + "\n")
        else:
            backup_file(Initial_dir, self.path)
            flags = grep_find("usb-storage", self.path)
            if not flags:
                append_line(line, self.path)

    def recovery(self, backup_path=Initial_dir):
        # 初始不存在打标记则删除还原, 初始存在恢复原内容
        # (修复 rm_file 未导入崩溃 + 初始不存在时 reset_file 从历史遗留恢复出文件)
        import hashlib
        marker = os.path.join(backup_path, ".created_%s" % hashlib.md5(self.path.encode()).hexdigest()[:12])
        if os.path.exists(marker):
            run_shell("rm -f " + self.path, False)
            run_shell("rm -f " + marker, False)
        elif os.path.exists(self.path):
            reset_file(backup_path, self.path)

    def check(self):
        if not os.path.exists(self.path):
            return False
        flags = grep_find("install usb-storage /bin/true", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(未禁用 USB 存储)"
        flags = grep_find("usb-storage", self.path)
        return flags[-1] if flags else "(未禁用)"


class SECURE_BOOT_CONFIG_PERM(BaseFix):  # GRUB 配置权限 600
    def __init__(self):
        super().__init__()
        self.id = 269
        self.path = "/boot/grub2/grub.cfg"
        self.description = "GRUB 配置权限设为 600(防篡改启动项)"
        self.severity = "medium"
        self.suggestion = "chmod 600 /boot/grub2/grub.cfg, 防止非 root 篡改启动配置"

    def run(self):
        if os.path.exists(self.path):
            _file_chmod(self.path, "600")
            _file_chown(self.path, "root:root")

    def recovery(self, backup_path=Initial_dir):
        if os.path.exists(self.path):
            _file_chmod(self.path, "600")

    def check(self):
        import stat
        if not os.path.exists(self.path):
            return True  # 无 GRUB 视为满足
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        return mode == 0o600

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 GRUB 配置)"
        out = run_shell("stat -c '%a %U:%G' %s 2>/dev/null" % self.path, False)
        return out[0] if out else "(未知)"
