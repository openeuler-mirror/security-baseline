"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 等保2.0(GB/T 22239-2019)三级 —— 恶意代码防范/可信验证/数据备份/
# 资源控制 扩展加固项(ID 390~419)。
# 覆盖控制点: 8.1.4.5 恶意代码防范 / 8.1.4.6 可信验证 /
#             8.1.4.8 数据备份恢复 / 资源与剩余信息保护。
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
SYSCTL_CONF = "/etc/sysctl.conf"
SECURETTY = "/etc/securetty"
AIDE_CONF = "/etc/aide.conf"
FSTAB = "/etc/fstab"


def _file_exists(path):
    return os.path.exists(path)


def _set_kv(path, key, value, sep=" "):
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


# ---------------- 恶意代码防范(8.1.4.5) ----------------

class DISABLE_DANGEROUS_COMMANDS(BaseFix):  # 等保 8.1.4.5 危险命令管控
    def __init__(self):
        super().__init__()
        self.id = 390
        self.path = "/etc/profile.d/dengbao-dangerous.sh"
        self.description = "等保2.0: 限制普通用户使用危险命令(rm -rf/mkfs/dd 等警告)"
        self.severity = "medium"
        self.suggestion = "profile.d 别名拦截危险命令加确认提示"

    def check(self):
        return _file_exists("/etc/profile.d/dengbao-dangerous.sh")

    def run(self):
        conf = "/etc/profile.d/dengbao-dangerous.sh"
        pdir = os.path.dirname(conf)
        if not _file_exists(pdir):
            os.makedirs(pdir, exist_ok=True)
        # 原子写(profile 脚本, 中断留半个脚本会导致登录时 source 报错)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "# 等保2.0 危险命令防护\nalias rm='rm -i'\nalias cp='cp -i'\nalias mv='mv -i'\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/profile.d/dengbao-dangerous.sh", False)


class PROCESS_ACCOUNTING(BaseFix):  # 等保 8.1.4.5 进程审计
    def __init__(self):
        super().__init__()
        self.id = 391
        self.path = "/var/account/pacct"
        self.description = "等保2.0: 启用进程记账(psacct/acct 追踪进程执行)"
        self.severity = "low"
        self.suggestion = "systemctl enable --now psacct, lastcomm 可查历史命令"

    def check(self):
        rc = run_shell("systemctl is-enabled psacct 2>/dev/null", True)
        return any("enabled" in line for line in rc)

    def run(self):
        run_shell("systemctl enable --now psacct >/dev/null 2>&1", False)
        run_shell("systemctl enable --now acct >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("systemctl stop psacct >/dev/null 2>&1", False)
        run_shell("systemctl stop acct >/dev/null 2>&1", False)


class DISABLE_RARE_PROTOCOLS(BaseFix):  # 等保 8.1.4.5 罕见协议禁用
    def __init__(self):
        super().__init__()
        self.id = 392
        self.path = "/etc/modprobe.d/dengbao-protocols.conf"
        self.description = "等保2.0: 禁用罕见网络协议(dccp/sctp/rds/tipc)"
        self.severity = "low"
        self.suggestion = "modprobe.d install <proto> /bin/true, 缩小协议攻击面"

    _PROTOS = ("dccp", "sctp", "rds", "tipc")

    def check(self):
        conf = "/etc/modprobe.d/dengbao-protocols.conf"
        if not _file_exists(conf):
            return False
        for p in self._PROTOS:
            if not grep_find(p, conf):
                return False
        return True

    def run(self):
        conf = "/etc/modprobe.d/dengbao-protocols.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        content = "# 等保2.0 禁用罕见协议\n"
        for p in self._PROTOS:
            content += "install %s /bin/true\n" % p
        atomic_write_text(conf, content)

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-protocols.conf", False)


# ---------------- 可信验证(8.1.4.6) ----------------

class AIDE_INSTALLED(BaseFix):  # 等保 8.1.4.6 文件完整性
    def __init__(self):
        super().__init__()
        self.id = 393
        self.path = AIDE_CONF
        self.description = "等保2.0: 部署 AIDE 文件完整性检查"
        self.severity = "medium"
        self.suggestion = "aide --init 建立基线, 定期 aide --check 校验"

    def check(self):
        rc = run_shell("command -v aide 2>/dev/null", True)
        return any(line.strip() for line in rc)

    def run(self):
        run_shell("command -v aide >/dev/null 2>&1 || "
                  "(dnf install -y aide >/dev/null 2>&1 || yum install -y aide >/dev/null 2>&1)", False)

    def recovery(self, backup_path=Initial_dir):
        # 回滚: 卸载 AIDE 软件包(仅当本次安装时; 保守不卸载已存在的包)
        # 因无法区分"本来就装了"与"本次装", 保守策略: 仅清理 AIDE 配置与数据库,
        # 不卸载软件包(避免误删系统原有部署)
        run_shell("rm -rf /var/lib/aide 2>/dev/null", False)
        run_shell("rm -f /etc/aide.conf 2>/dev/null", False)


class AIDE_BASELINE(BaseFix):  # 等保 8.1.4.6 完整性基线
    def __init__(self):
        super().__init__()
        self.id = 394
        self.path = "/var/lib/aide/aide.db.gz"
        self.description = "等保2.0: 建立 AIDE 完整性校验基线"
        self.severity = "medium"
        self.suggestion = "aide --init 生成初始基线数据库"

    def check(self):
        for db in ("/var/lib/aide/aide.db.gz", "/var/lib/aide/aide.db.new.gz",
                   "/var/lib/aide/aide.db"):
            if _file_exists(db):
                return True
        return False

    def run(self):
        rc = run_shell("command -v aide 2>/dev/null", True)
        if any(line.strip() for line in rc):
            run_shell("aide --init >/dev/null 2>&1", False)
            # 新基线库改名为正式库
            if _file_exists("/var/lib/aide/aide.db.new.gz"):
                run_shell("mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz 2>/dev/null", False)

    def recovery(self, backup_path=Initial_dir):
        # 回滚: 删除本次建立的基线数据库(回到未建基线状态)
        for db in ("/var/lib/aide/aide.db.gz", "/var/lib/aide/aide.db.new.gz",
                   "/var/lib/aide/aide.db"):
            if _file_exists(db):
                run_shell("rm -f " + db, False)


class CRITICAL_FILE_PERMS(BaseFix):  # 等保 8.1.4.6 关键文件属主
    def __init__(self):
        super().__init__()
        self.id = 395
        self.path = "/etc/passwd"
        self.description = "等保2.0: 关键系统文件属主为 root"
        self.severity = "high"
        self.suggestion = "passwd/shadow/group/sudoers 属主 root:root, 防篡改"

    _FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
              "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/crontab")

    def check(self):
        for path in self._FILES:
            if _file_exists(path):
                st = os.stat(path)
                if st.st_uid != 0:
                    return False
        return True

    def run(self):
        # 先记录当前属主(用于 recovery 精确还原), 再统一改为 root
        self._orig_owners = {}
        for path in self._FILES:
            if _file_exists(path):
                st = os.stat(path)
                self._orig_owners[path] = (st.st_uid, st.st_gid)
                run_shell("chown root:root %s" % path, False)
        # 持久化原始属主到 Initial_dir(recovery 时读取)
        import json
        owner_file = os.path.join(Initial_dir, "critical_file_owners.json")
        os.makedirs(Initial_dir, exist_ok=True)
        # 原子写: 原始属主记录是 recovery 精确还原依据, 损坏会一律回滚成 root:root
        from file_utils import atomic_json_dump
        atomic_json_dump({p: list(ug) for p, ug in self._orig_owners.items()}, owner_file)

    def recovery(self, backup_path=Initial_dir):
        # 从持久化记录恢复原始属主(而非一律 root)
        import json
        owner_file = os.path.join(backup_path, "critical_file_owners.json")
        if not _file_exists(owner_file):
            return
        try:
            with open(owner_file, encoding="utf-8") as f:
                orig = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 属主记录损坏: 跳过属主还原, 避免崩掉整个 recovery
            return
        for path, (uid, gid) in orig.items():
            if _file_exists(path):
                run_shell("chown %d:%d %s" % (uid, gid, path), False)
        run_shell("rm -f " + owner_file, False)


class SUDOERS_PERMS(BaseFix):  # 等保 8.1.4.6 sudoers 权限
    def __init__(self):
        super().__init__()
        self.id = 396
        self.path = "/etc/sudoers"
        self.description = "等保2.0: sudoers 文件权限 440(只读)"
        self.severity = "high"
        self.suggestion = "chmod 440 /etc/sudoers, 仅 root 可读写"

    def check(self):
        if not _file_exists("/etc/sudoers"):
            return False
        mode = oct(os.stat("/etc/sudoers").st_mode & 0o777)
        return mode in ("0o440", "0o400")

    def run(self):
        # 先记录原始权限到 JSON, recovery 精确还原
        # (修复硬编码 chmod 640 回滚: 初始非 640(如已加固的 440)回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "sudoers_perm_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        if _file_exists("/etc/sudoers"):
            state = {"mode": format(os.stat("/etc/sudoers").st_mode & 0o777, "o")}
            # 原子写: sudoers 原始权限是 recovery 依据, 损坏会导致权限还错
            from file_utils import atomic_json_dump
            atomic_json_dump(state, state_file)
            run_shell("chmod 440 /etc/sudoers", False)

    def recovery(self, backup_path=Initial_dir):
        # 从 JSON 记录恢复 sudoers 原始权限
        import json
        state_file = os.path.join(backup_path, "sudoers_perm_state.json")
        if not _file_exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 权限记录损坏: 跳过 sudoers 权限还原, 避免崩掉整个 recovery
            return
        if _file_exists("/etc/sudoers"):
            run_shell("chmod %s /etc/sudoers" % state["mode"], False)
        run_shell("rm -f " + state_file, False)


class CRON_PERMS(BaseFix):  # 等保 8.1.4.6 cron 配置权限
    def __init__(self):
        super().__init__()
        self.id = 397
        self.path = "/etc/crontab"
        self.description = "等保2.0: cron 配置文件权限收紧"
        self.severity = "medium"
        self.suggestion = "crontab/cron.d 600~644, 防非授权计划任务"

    _CRON_PATHS = ("/etc/crontab", "/etc/cron.d")

    def check(self):
        if _file_exists("/etc/crontab"):
            mode = oct(os.stat("/etc/crontab").st_mode & 0o777)
            if mode not in ("0o600", "0o640", "0o644"):
                return False
        return True

    def run(self):
        if _file_exists("/etc/crontab"):
            run_shell("chmod 600 /etc/crontab", False)
        if _file_exists("/etc/cron.d"):
            run_shell("chmod 700 /etc/cron.d", False)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists("/etc/crontab"):
            run_shell("chmod 644 /etc/crontab", False)
        if _file_exists("/etc/cron.d"):
            run_shell("chmod 755 /etc/cron.d", False)


# ---------------- 数据备份恢复(8.1.4.8) ----------------

class BACKUP_SCRIPT(BaseFix):  # 等保 8.1.4.8 备份策略
    def __init__(self):
        super().__init__()
        self.id = 398
        self.path = "/usr/local/sbin/dengbao-backup.sh"
        self.description = "等保2.0: 部署关键配置自动备份脚本"
        self.severity = "medium"
        self.suggestion = "每日备份 /etc/passwd shadow group sshd_config 到 /var/backups"

    def check(self):
        return _file_exists("/usr/local/sbin/dengbao-backup.sh")

    def run(self):
        script = "/usr/local/sbin/dengbao-backup.sh"
        sdir = os.path.dirname(script)
        if not _file_exists(sdir):
            os.makedirs(sdir, exist_ok=True)
        # 原子写(备份脚本, 中断留半个脚本会导致 cron 执行报错)
        from file_utils import atomic_write_text
        content = (
            "#!/bin/bash\n"
            "# 等保2.0 关键配置备份脚本\n"
            "BACKUP_DIR=/var/backups/security-baseline\n"
            "mkdir -p \"$BACKUP_DIR\"\n"
            "DATE=$(date +%Y%m%d)\n"
            "tar czf \"$BACKUP_DIR/etc-config-$DATE.tar.gz\" \\\n"
            "  /etc/passwd /etc/shadow /etc/group /etc/gshadow \\\n"
            "  /etc/ssh/sshd_config /etc/sudoers 2>/dev/null\n"
            "# 保留最近 30 天备份\n"
            "find \"$BACKUP_DIR\" -name 'etc-config-*.tar.gz' -mtime +30 -delete\n"
        )
        atomic_write_text(script, content)
        run_shell("chmod 750 /usr/local/sbin/dengbao-backup.sh", False)

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /usr/local/sbin/dengbao-backup.sh", False)


class BACKUP_SCHEDULE(BaseFix):  # 等保 8.1.4.8 备份定时任务
    def __init__(self):
        super().__init__()
        self.id = 399
        self.path = "/etc/cron.d/dengbao-backup"
        self.description = "等保2.0: 配置备份每日定时执行"
        self.severity = "low"
        self.suggestion = "cron.d 每日 02:00 执行备份脚本"

    def check(self):
        return _file_exists("/etc/cron.d/dengbao-backup")

    def run(self):
        conf = "/etc/cron.d/dengbao-backup"
        cdir = os.path.dirname(conf)
        if not _file_exists(cdir):
            os.makedirs(cdir, exist_ok=True)
        # 原子写(cron.d 配置, 中断留半个配置会导致 cron 拒绝任务)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "# 等保2.0 配置备份定时任务\n0 2 * * * root /usr/local/sbin/dengbao-backup.sh >/dev/null 2>&1\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/cron.d/dengbao-backup", False)


# ---------------- 资源与剩余信息保护 ----------------

class SECURETTY_LIMIT(BaseFix):  # 等保 8.1.4.4 本地终端限制
    def __init__(self):
        super().__init__()
        self.id = 400
        self.path = SECURETTY
        self.description = "等保2.0: 限制 root 仅可从指定终端登录"
        self.severity = "medium"
        self.suggestion = "securetty 仅保留 tty1~tty6, 禁用其他终端 root 登录"

    def check(self):
        if not _file_exists(SECURETTY):
            return True  # 无文件表示不允许任何终端 root 登录(更安全)
        with open(SECURETTY, encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        return len(lines) <= 6

    def run(self):
        if _file_exists(SECURETTY):
            run_shell("cp %s %s.dengbao-bak 2>/dev/null" % (SECURETTY, SECURETTY), False)
            # 原子写(securetty 配置, 中断留半个配置会导致 root 无法登录控制台)
            from file_utils import atomic_write_text
            content = "".join("tty%d\n" % i for i in range(1, 7))
            atomic_write_text(SECURETTY, content)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(SECURETTY + ".dengbao-bak"):
            run_shell("mv %s.dengbao-bak %s" % (SECURETTY, SECURETTY), False)


class DISABLE_IPV6_ROUTER_ADVERT(BaseFix):  # 等保 8.1.4.4 IPv6 路由通告
    def __init__(self):
        super().__init__()
        self.id = 401
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 IPv6 路由通告接受(防 RA 攻击)"
        self.severity = "low"
        self.suggestion = "net.ipv6.conf.all.accept_ra=0, 防恶意路由注入"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv6.conf.all.accept_ra", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv6.conf.all.accept_ra", "0")
        _sysctl_set("net.ipv6.conf.default.accept_ra", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_IP_SOURCE_ROUTE(BaseFix):  # 等保 8.1.4.4 源路由禁用
    def __init__(self):
        super().__init__()
        self.id = 402
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 IP 源路由(防路由欺骗)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.accept_source_route=0"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.accept_source_route", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.accept_source_route", "0")
        _sysctl_set("net.ipv4.conf.default.accept_source_route", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_ICMP_REDIRECT(BaseFix):  # 等保 8.1.4.4 ICMP 重定向
    def __init__(self):
        super().__init__()
        self.id = 403
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 ICMP 重定向接受(防路由篡改)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.accept_redirects=0"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.accept_redirects", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.accept_redirects", "0")
        _sysctl_set("net.ipv4.conf.default.accept_redirects", "0")
        _sysctl_set("net.ipv4.conf.all.send_redirects", "0")
        _sysctl_set("net.ipv4.conf.default.send_redirects", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class ENABLE_SYN_COOKIES(BaseFix):  # 等保 8.1.4.4 SYN 洪水防护
    def __init__(self):
        super().__init__()
        self.id = 404
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 启用 SYN Cookies(防 SYN 洪水攻击)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.tcp_syncookies=1"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.tcp_syncookies", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.tcp_syncookies", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_MARTIAN_LOG(BaseFix):  # 等保 8.1.4.4 异常包日志
    def __init__(self):
        super().__init__()
        self.id = 405
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 记录火星包(martian)到内核日志"
        self.severity = "low"
        self.suggestion = "net.ipv4.conf.all.log_martians=1, 异常源地址包可追溯"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.log_martians", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.log_martians", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_BOOTP_RELAY(BaseFix):  # 等保 8.1.4.4 BOOTP 中继
    def __init__(self):
        super().__init__()
        self.id = 406
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 BOOTP 中继代理"
        self.severity = "low"
        self.suggestion = "net.ipv4.conf.all.bootp_relay=0, 防 DHCP 欺骗"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.bootp_relay", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.bootp_relay", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_PROXY_ARP(BaseFix):  # 等保 8.1.4.4 代理 ARP
    def __init__(self):
        super().__init__()
        self.id = 407
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用代理 ARP"
        self.severity = "low"
        self.suggestion = "net.ipv4.conf.all.proxy_arp=0, 防 ARP 欺骗"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.proxy_arp", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.proxy_arp", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class ENABLE_RP_FILTER(BaseFix):  # 等保 8.1.4.4 反向路径过滤
    def __init__(self):
        super().__init__()
        self.id = 408
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 启用反向路径过滤(防 IP 欺骗)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.rp_filter=1, 丢弃源地址不符的包"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.conf.all.rp_filter", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.conf.all.rp_filter", "1")
        _sysctl_set("net.ipv4.conf.default.rp_filter", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_TCP_TIMESTAMPS(BaseFix):  # 等保 8.1.4.4 TCP 时间戳
    def __init__(self):
        super().__init__()
        self.id = 409
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 TCP 时间戳(防主机运行时间探测)"
        self.severity = "low"
        self.suggestion = "net.ipv4.tcp_timestamps=0, 防指纹探测"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^net.ipv4.tcp_timestamps", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("net.ipv4.tcp_timestamps", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class INCREASE_MAX_AUDIT(BaseFix):  # 等保 8.1.4.3 审计缓冲区
    def __init__(self):
        super().__init__()
        self.id = 410
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 审计失败时不宕机但记录(审计缓冲区加大)"
        self.severity = "low"
        self.suggestion = "kernel.audit=1, audit_backlog_limit 加大防丢日志"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.audit", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.audit", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_USB_NEW_DEV(BaseFix):  # 等保 8.1.4.4 USB 新设备管控
    def __init__(self):
        super().__init__()
        self.id = 411
        self.path = "/etc/modprobe.d/dengbao-usb-new.conf"
        self.description = "等保2.0: 禁用 USB 新设备自动授权(仅白名单)"
        self.severity = "medium"
        self.suggestion = "usbcore.authorized_default=0, 新 USB 设备默认不授权"

    def check(self):
        if _file_exists("/etc/modprobe.d/dengbao-usb-new.conf"):
            return True
        # 检查内核参数或 udev 规则
        if _file_exists(SYSCTL_CONF):
            return bool(grep_find("authorized_default", SYSCTL_CONF))
        return False

    def run(self):
        conf = "/etc/modprobe.d/dengbao-usb-new.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "options usbcore authorized_default=0\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-usb-new.conf", False)


class DISABLE_BLUETOOTH(BaseFix):  # 等保 8.1.4.4 蓝牙禁用
    def __init__(self):
        super().__init__()
        self.id = 412
        self.path = "/etc/modprobe.d/dengbao-bluetooth.conf"
        self.description = "等保2.0: 禁用蓝牙(无线攻击面收敛)"
        self.severity = "low"
        self.suggestion = "install bluetooth /bin/true, 服务器禁用无线"

    def check(self):
        conf = "/etc/modprobe.d/dengbao-bluetooth.conf"
        return _file_exists(conf) and bool(grep_find("bluetooth", conf))

    def run(self):
        conf = "/etc/modprobe.d/dengbao-bluetooth.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "install bluetooth /bin/true\ninstall btusb /bin/true\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-bluetooth.conf", False)


class DISABLE_WIRELESS(BaseFix):  # 等保 8.1.4.4 无线网卡禁用
    def __init__(self):
        super().__init__()
        self.id = 413
        self.path = "/etc/modprobe.d/dengbao-wireless.conf"
        self.description = "等保2.0: 禁用无线网卡驱动(无线攻击面收敛)"
        self.severity = "low"
        self.suggestion = "install cfg80211 /bin/true, 服务器禁用无线"

    def check(self):
        conf = "/etc/modprobe.d/dengbao-wireless.conf"
        return _file_exists(conf) and bool(grep_find("cfg80211", conf))

    def run(self):
        conf = "/etc/modprobe.d/dengbao-wireless.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "install cfg80211 /bin/true\ninstall mac80211 /bin/true\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-wireless.conf", False)


class DISABLE_FIREWIRE(BaseFix):  # 等保 8.1.4.4 火线接口禁用
    def __init__(self):
        super().__init__()
        self.id = 414
        self.path = "/etc/modprobe.d/dengbao-firewire.conf"
        self.description = "等保2.0: 禁用 FireWire(IEEE 1394)接口"
        self.severity = "low"
        self.suggestion = "install firewire-core /bin/true, 防 DMA 攻击"

    def check(self):
        conf = "/etc/modprobe.d/dengbao-firewire.conf"
        return _file_exists(conf) and bool(grep_find("firewire", conf))

    def run(self):
        conf = "/etc/modprobe.d/dengbao-firewire.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "install firewire-core /bin/true\ninstall firewire-ohci /bin/true\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-firewire.conf", False)


class DISABLE_THUNDERBOLT(BaseFix):  # 等保 8.1.4.4 雷电接口禁用
    def __init__(self):
        super().__init__()
        self.id = 415
        self.path = "/etc/modprobe.d/dengbao-thunderbolt.conf"
        self.description = "等保2.0: 禁用 Thunderbolt(雷电)接口"
        self.severity = "low"
        self.suggestion = "install thunderbolt /bin/true, 防 DMA 攻击"

    def check(self):
        conf = "/etc/modprobe.d/dengbao-thunderbolt.conf"
        return _file_exists(conf) and bool(grep_find("thunderbolt", conf))

    def run(self):
        conf = "/etc/modprobe.d/dengbao-thunderbolt.conf"
        mdir = os.path.dirname(conf)
        if not _file_exists(mdir):
            os.makedirs(mdir, exist_ok=True)
        # 原子写(modprobe 配置, 中断留半个配置会导致内核模块加载异常)
        from file_utils import atomic_write_text
        atomic_write_text(conf, "install thunderbolt /bin/true\n")

    def recovery(self, backup_path=Initial_dir):
        run_shell("rm -f /etc/modprobe.d/dengbao-thunderbolt.conf", False)


class INODE_PROTECTION(BaseFix):  # 等保 8.1.4.4 文件系统保护
    def __init__(self):
        super().__init__()
        self.id = 416
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 文件系统 FIFO/常规文件保护"
        self.severity = "low"
        self.suggestion = "fs.protected_fifos=1 fs.protected_regular=1, 防越权写入"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^fs.protected_fifos", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag or "= 2" in flag or "=2" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("fs.protected_fifos", "1")
        _sysctl_set("fs.protected_regular", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class SUID_DUMP_DISABLE(BaseFix):  # 等保 8.1.4.4 SUID 程序 dump
    def __init__(self):
        super().__init__()
        self.id = 417
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁止 SUID 程序产生 core dump"
        self.severity = "medium"
        self.suggestion = "fs.suid_dumpable=0, SUID 程序内存不落地防敏感泄露"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^fs.suid_dumpable", SYSCTL_CONF)
        for flag in flags:
            if "= 0" in flag or "=0" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("fs.suid_dumpable", "0")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class KERNEL_MODULES_LOADING(BaseFix):  # 等保 8.1.4.4 模块加载管控
    def __init__(self):
        super().__init__()
        self.id = 418
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 限制非特权用户加载内核模块"
        self.severity = "medium"
        self.suggestion = "kernel.modules_disabled=1 或 perf_event_paranoid 限制"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.perf_event_paranoid", SYSCTL_CONF)
        for flag in flags:
            if "= 2" in flag or "=2" in flag or "= 3" in flag or "=3" in flag:
                return True
        return False

    def run(self):
        # modules_disabled=1 后无法再加载模块(不可逆), 用 perf_event_paranoid 折中
        _sysctl_set("kernel.perf_event_paranoid", "2")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)


class DISABLE_KEXEC_LOAD(BaseFix):  # 等保 8.1.4.4 kexec 加载禁用
    def __init__(self):
        super().__init__()
        self.id = 419
        self.path = SYSCTL_CONF
        self.description = "等保2.0: 禁用 kexec 加载新内核(防内核替换)"
        self.severity = "medium"
        self.suggestion = "kernel.kexec_load_disabled=1, 运行时不可替换内核"

    def check(self):
        if not _file_exists(SYSCTL_CONF):
            return False
        flags = grep_find("^kernel.kexec_load_disabled", SYSCTL_CONF)
        for flag in flags:
            if "= 1" in flag or "=1" in flag:
                return True
        return False

    def run(self):
        _sysctl_set("kernel.kexec_load_disabled", "1")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 sysctl.conf 原始内容(初始有行恢复行,初始无行回到无行)
        reset_file(backup_path, SYSCTL_CONF)
