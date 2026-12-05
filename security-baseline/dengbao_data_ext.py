"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 等保2.0(GB/T 22239-2019)三级 —— 安全计算环境: 数据完整性与保密性
# 补充加固项(ID 423~428)。
# 覆盖控制点: 8.1.4.7 数据完整性/数据保密性(鉴别信息/重要业务数据/
#             审计记录的存储与传输保护)。
# 全部支持可回退(recovery 还原到加固前状态)。
import os
from base_function import (
    grep_find,
    sed_replace,
    append_line,
    remove_line,
    backup_file,
    reset_file,
    BaseFix,
)
from do_shell import run_shell
from config import fixed_config
from policy_config import get_policy

config = fixed_config()
Initial_dir = config.Initial_dir

SSHD_CONFIG = "/etc/ssh/sshd_config"
VSFTPD_CONF = "/etc/vsftpd/vsftpd.conf"
RSYSLOG_CONF = "/etc/rsyslog.conf"
PROFILE = "/etc/profile"


def _file_exists(path):
    return os.path.exists(path)


def _set_kv(path, key, value, sep=" "):
    """在配置文件中设置 key value(幂等), 修改前自动备份。"""
    backup_file(Initial_dir, path)
    line = "%s%s%s" % (key, sep, value)
    flags = grep_find("^" + key, path)
    if flags:
        for flag in flags:
            sed_replace(flag, line, path)
    else:
        append_line(line, path)


class SSH_KEX_STRONG(BaseFix):  # 等保 8.1.4.7 传输保密性(密钥交换算法)
    def __init__(self):
        super().__init__()
        self.id = 423
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 强制安全密钥交换算法(禁用 dh-group1/group14-sha1)"
        self.severity = "medium"
        self.suggestion = "KexAlgorithms 仅保留 curve25519-sha256/ecdh-sha2-nistp256 等, 防中间人降级攻击"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        flags = grep_find("^KexAlgorithms", SSHD_CONFIG)
        if not flags:
            return False
        weak = ("group1", "group14-sha1", "sha1-", "gex-sha1")
        for flag in flags:
            if not any(w in flag for w in weak):
                return True
        return False

    def run(self):
        _set_kv(SSHD_CONFIG, "KexAlgorithms",
                "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256")
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        reset_file(backup_path, SSHD_CONFIG)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)


class SSH_HOSTKEY_STRONG(BaseFix):  # 等保 8.1.4.7 传输保密性(主机密钥算法)
    def __init__(self):
        super().__init__()
        self.id = 424
        self.path = SSHD_CONFIG
        self.description = "等保2.0: SSH 禁用弱主机密钥算法(ssh-dss/ssh-rsa 1024)"
        self.severity = "medium"
        self.suggestion = "HostKeyAlgorithms 禁用 ssh-dss(DSA), 仅保留 ed25519/rsa-sha2/ecdsa"

    def check(self):
        if not _file_exists(SSHD_CONFIG):
            return False
        flags = grep_find("^HostKeyAlgorithms", SSHD_CONFIG)
        if not flags:
            return False
        for flag in flags:
            if "ssh-dss" not in flag and "-sha1" not in flag:
                return True
        return False

    def run(self):
        _set_kv(SSHD_CONFIG, "HostKeyAlgorithms",
                "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512")
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        reset_file(backup_path, SSHD_CONFIG)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)


class VSFTPD_SSL(BaseFix):  # 等保 8.1.4.7 传输保密性(FTP 加密)
    def __init__(self):
        super().__init__()
        self.id = 425
        self.path = VSFTPD_CONF
        self.description = "等保2.0: FTP 传输启用 SSL/TLS 加密(或禁用 FTP 用 SFTP)"
        self.severity = "medium"
        self.suggestion = "vsftpd ssl_enable=YES force_local_data_ssl=YES, 防明文传输凭据"

    def check(self):
        # 未安装 vsftpd 视为满足(无 FTP 明文风险)
        if not _file_exists(VSFTPD_CONF):
            return True
        return bool(grep_find("^ssl_enable=YES", VSFTPD_CONF))

    def run(self):
        if _file_exists(VSFTPD_CONF):
            _set_kv(VSFTPD_CONF, "ssl_enable", "YES", sep="=")
            _set_kv(VSFTPD_CONF, "force_local_data_ssl", "YES", sep="=")
            _set_kv(VSFTPD_CONF, "force_local_logins_ssl", "YES", sep="=")
            run_shell("systemctl restart vsftpd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(VSFTPD_CONF):
            reset_file(backup_path, VSFTPD_CONF)
            run_shell("systemctl restart vsftpd >/dev/null 2>&1", False)


class RSYSLOG_FILE_PERMS(BaseFix):  # 等保 8.1.4.7 审计记录保密性
    def __init__(self):
        super().__init__()
        self.id = 426
        self.path = RSYSLOG_CONF
        self.description = "等保2.0: rsyslog 新建日志默认权限 600(防非授权读取)"
        self.severity = "medium"
        self.suggestion = "$FileCreateMode 0600, 审计日志默认仅属主可读写"

    def check(self):
        if not _file_exists(RSYSLOG_CONF):
            return False
        flags = grep_find("^$FileCreateMode", RSYSLOG_CONF)
        for flag in flags:
            if "0600" in flag or "600" in flag:
                return True
        return False

    def run(self):
        if _file_exists(RSYSLOG_CONF):
            _set_kv(RSYSLOG_CONF, "$FileCreateMode", "0600")
            run_shell("systemctl restart rsyslog >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if _file_exists(RSYSLOG_CONF):
            reset_file(backup_path, RSYSLOG_CONF)
            run_shell("systemctl restart rsyslog >/dev/null 2>&1", False)


class SHADOW_ALGO_STRONG(BaseFix):  # 等保 8.1.4.7 鉴别信息存储保密性
    def __init__(self):
        super().__init__()
        self.id = 427
        self.path = "/etc/login.defs"
        self.description = "等保2.0: 口令哈希算法 SHA512(禁 MD5/DES)"
        self.severity = "high"
        self.suggestion = "ENCRYPT_METHOD SHA512, 口令哈希用强算法防彩虹表破解"

    def check(self):
        path = "/etc/login.defs"
        if not _file_exists(path):
            return False
        flags = grep_find("^ENCRYPT_METHOD", path)
        for flag in flags:
            if "SHA512" in flag.upper() or "YESCRYPT" in flag.upper():
                return True
        return False

    def run(self):
        path = "/etc/login.defs"
        _set_kv(path, "ENCRYPT_METHOD", "SHA512")

    def recovery(self, backup_path=Initial_dir):
        reset_file(backup_path, "/etc/login.defs")


class SENSITIVE_FILE_SEARCH(BaseFix):  # 等保 8.1.4.7 鉴别信息泄露排查
    def __init__(self):
        super().__init__()
        self.id = 428
        self.path = "/etc/shadow"
        self.description = "等保2.0: 排查配置文件中明文口令(password=/passwd= 明文)"
        self.severity = "medium"
        self.suggestion = "扫描 /etc 下含明文口令的配置文件, 提示改为引用或加密"

    def check(self):
        # 扫描常见配置文件的明文口令行(排除注释与示例)
        out = run_shell(
            "grep -rIlE '^\\s*(password|passwd|pwd)\\s*=\\s*[^#\\$\\{]' /etc 2>/dev/null | "
            "grep -vE 'shadow|passwd$|[.]bak|_initialbak' | head -1", False)
        return not any(line.strip() for line in out)

    def run(self):
        # 该项是排查提示类: 打印发现的明文口令文件并警告(不自动改, 防误改业务配置)
        out = run_shell(
            "grep -rIlE '^\\s*(password|passwd|pwd)\\s*=\\s*[^#\\$\\{]' /etc 2>/dev/null | "
            "grep -vE 'shadow|passwd$|[.]bak|_initialbak' | head -10", False)
        if any(line.strip() for line in out):
            print("[等保2.0 警告] 发现以下配置文件可能含明文口令, 请人工核查改为引用/加密:")
            for line in out:
                if line.strip():
                    print("  " + line.strip())

    def recovery(self, backup_path=Initial_dir):
        # 排查类操作无系统改动, 无需回滚
        pass
