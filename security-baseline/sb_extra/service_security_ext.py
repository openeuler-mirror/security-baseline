"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 服务安全扩展加固项(ID 320~339), 按服务分组。
# 参考 Linux 安全加固标准(CIS/STIG), 全部支持可回退。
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


# ============ SSH 服务扩展(320~329) ============

class SSH_DISABLE_X11_FORWARD(BaseFix):  # SSH 禁用 X11 转发
    def __init__(self):
        super().__init__()
        self.id = 320
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 禁用 X11 转发(防图形界面隧道)"
        self.severity = "medium"
        self.suggestion = "X11Forwarding no, 防 X11 隧道被用于绕过网络策略"

    def run(self):
        line = "X11Forwarding no"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^X11Forwarding", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^X11Forwarding no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^X11Forwarding", self.path)
        if not flags:
            return "(未禁用 X11 转发)"
        return flags[-1]


class SSH_DISABLE_AGENT_FORWARD(BaseFix):  # SSH 禁用代理转发
    def __init__(self):
        super().__init__()
        self.id = 321
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 禁用代理转发(防凭据滥用)"
        self.severity = "medium"
        self.suggestion = "AllowAgentForwarding no, 防 SSH 代理凭据被滥用跳板攻击"

    def run(self):
        line = "AllowAgentForwarding no"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^AllowAgentForwarding", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^AllowAgentForwarding no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^AllowAgentForwarding", self.path)
        if not flags:
            return "(未禁用代理转发)"
        return flags[-1]


class SSH_DISABLE_TCP_FORWARD(BaseFix):  # SSH 禁用 TCP 转发
    def __init__(self):
        super().__init__()
        self.id = 322
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 禁用 TCP 转发(防隧道绕过防火墙)"
        self.severity = "medium"
        self.suggestion = "AllowTcpForwarding no, 防 TCP 隧道绕过防火墙策略"

    def run(self):
        line = "AllowTcpForwarding no"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^AllowTcpForwarding", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^AllowTcpForwarding no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^AllowTcpForwarding", self.path)
        if not flags:
            return "(未禁用 TCP 转发)"
        return flags[-1]


class SSH_PERMIT_LISTEN_ADDRESS(BaseFix):  # SSH 限制监听地址
    def __init__(self):
        super().__init__()
        self.id = 323
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 限制监听地址(仅内网)"
        self.severity = "high"
        self.suggestion = "ListenAddress 限定内网 IP, 防 SSH 暴露到公网被扫描攻击"

    def run(self):
        # 获取第一个非 127.0.0.1 的内网 IP
        out = run_shell("ip -4 addr show | grep -oP '(?<=inet\\s)\\d+(\\.\\d+){3}' | grep -v '^127\\.' | head -1", False)
        listen_ip = out[0] if out else "0.0.0.0"
        line = "ListenAddress %s" % listen_ip
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^ListenAddress", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^ListenAddress", self.path)
        for flag in flags:
            if not flag.startswith("#"):
                return True
        return False

    def current_config(self):
        flags = grep_find("^ListenAddress", self.path)
        if not flags:
            return "(监听所有地址)"
        return flags[-1]


class SSH_MAX_STARTUPS(BaseFix):  # SSH 限制并发连接数
    def __init__(self):
        super().__init__()
        self.id = 324
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 限制并发连接数(防资源耗尽)"
        self.severity = "medium"
        self.suggestion = "MaxStartups 10:30:60, 限制并发连接防资源耗尽"

    def run(self):
        line = "MaxStartups 10:30:60"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^MaxStartups", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^MaxStartups", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^MaxStartups", self.path)
        if not flags:
            return "(未限制并发连接)"
        return flags[-1]


class SSH_DISABLE_HOST_AUTH(BaseFix):  # SSH 禁用主机认证
    def __init__(self):
        super().__init__()
        self.id = 325
        self.path = "/etc/ssh/sshd_config"
        self.description = "SSH 禁用主机认证(仅用户密钥)"
        self.severity = "medium"
        self.suggestion = "HostbasedAuthentication no, 禁用主机认证防主机凭据滥用"

    def run(self):
        line = "HostbasedAuthentication no"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("^HostbasedAuthentication", self.path)
        if flags:
            for flag in flags:
                sed_replace(flag, line, self.path)
        else:
            append_line(line, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload sshd >/dev/null 2>&1", False)

    def check(self):
        flags = grep_find("^HostbasedAuthentication no", self.path)
        return flags != []

    def current_config(self):
        flags = grep_find("^HostbasedAuthentication", self.path)
        if not flags:
            return "(未禁用主机认证)"
        return flags[-1]


# ============ Nginx/Httpd 服务扩展(330~334) ============

class NGINX_HIDE_VERSION(BaseFix):  # Nginx 隐藏版本号
    def __init__(self):
        super().__init__()
        self.id = 330
        self.path = "/etc/nginx/nginx.conf"
        self.description = "Nginx 隐藏版本号(防指纹收集)"
        self.severity = "low"
        self.suggestion = "nginx.conf 加 server_tokens off, 隐藏版本号防针对性漏洞利用"

    def run(self):
        if not os.path.exists(self.path):
            return
        line = "    server_tokens off;"
        # 修改前备份供 recovery 恢复
        backup_file(Initial_dir, self.path)
        flags = grep_find("server_tokens", self.path)
        if not flags:
            # 在 http 块内追加
            run_shell("sed -i '/http {/a\\    server_tokens off;' %s" % self.path, False)
        else:
            for flag in flags:
                sed_replace(flag, line, self.path)
        run_shell("nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
        # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
        reset_file(backup_path, self.path)
        run_shell("systemctl reload nginx >/dev/null 2>&1", False)

    def check(self):
        if not os.path.exists(self.path):
            return True
        flags = grep_find("server_tokens off", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 Nginx)"
        flags = grep_find("server_tokens", self.path)
        if not flags:
            return "(未隐藏版本号)"
        return flags[-1]


class HTTPD_HIDE_VERSION(BaseFix):  # Apache 隐藏版本号
    def __init__(self):
        super().__init__()
        self.id = 331
        self.path = "/etc/httpd/conf/httpd.conf"
        self.description = "Apache 隐藏版本号(防指纹收集)"
        self.severity = "low"
        self.suggestion = "httpd.conf 加 ServerTokens Prod + ServerSignature Off, 隐藏版本与签名"

    def run(self):
        if not os.path.exists(self.path):
            return
        for key, value in (("ServerTokens", "Prod"), ("ServerSignature", "Off")):
            line = "%s %s" % (key, value)
            # 修改前备份供 recovery 恢复
            backup_file(Initial_dir, self.path)
            flags = grep_find("^" + key, self.path)
            if flags:
                for flag in flags:
                    sed_replace(flag, line, self.path)
            else:
                append_line(line, self.path)
        run_shell("apachectl configtest >/dev/null 2>&1 && systemctl reload httpd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass
        run_shell("systemctl reload httpd >/dev/null 2>&1", False)

    def check(self):
        if not os.path.exists(self.path):
            return True
        flags = grep_find("^ServerTokens Prod", self.path)
        return flags != []

    def current_config(self):
        if not os.path.exists(self.path):
            return "(无 Apache)"
        out = run_shell("grep -E '^(ServerTokens|ServerSignature)' %s" % self.path, False)
        return "; ".join(out) if out else "(未隐藏版本号)"


class DISABLE_WEBDAV(BaseFix):  # 禁用 WebDAV
    def __init__(self):
        super().__init__()
        self.id = 332
        self.path = "/etc/httpd/conf.d/webdav.conf"
        self.description = "禁用 WebDAV(防文件上传滥用)"
        self.severity = "medium"
        self.suggestion = "禁用 WebDAV 模块, 防未经授权文件上传/修改"

    def run(self):
        # 禁用 WebDAV 相关配置(注释或删除)
        for conf_file in ("/etc/httpd/conf.d/webdav.conf", "/etc/httpd/conf.d/dav.conf"):
            if os.path.exists(conf_file):
                run_shell("mv %s %s.disabled 2>/dev/null || true" % (conf_file, conf_file), False)
        run_shell("systemctl reload httpd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/httpd/conf.d/webdav.conf", "/etc/httpd/conf.d/dav.conf"):
            disabled = conf_file + ".disabled"
            if os.path.exists(disabled):
                run_shell("mv %s %s 2>/dev/null || true" % (disabled, conf_file), False)
        run_shell("systemctl reload httpd >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/httpd/conf.d/webdav.conf", "/etc/httpd/conf.d/dav.conf"):
            if os.path.exists(conf_file):
                return False
        return True

    def current_config(self):
        for conf_file in ("/etc/httpd/conf.d/webdav.conf", "/etc/httpd/conf.d/dav.conf"):
            if os.path.exists(conf_file):
                return "WebDAV 已启用: %s" % conf_file
        return "(WebDAV 已禁用)"


class DISABLE_SERVER_INFO(BaseFix):  # 禁用服务信息页面
    def __init__(self):
        super().__init__()
        self.id = 333
        self.path = "/etc/httpd/conf.d/info.conf"
        self.description = "禁用服务信息页面(/server-info /server-status)"
        self.severity = "low"
        self.suggestion = "禁用 /server-info 与 /server-status 页面, 防服务配置信息泄漏"

    def run(self):
        for conf_file in ("/etc/httpd/conf.d/info.conf", "/etc/httpd/conf.d/status.conf"):
            if os.path.exists(conf_file):
                # 注释掉 Location 块
                run_shell("sed -i 's/^<Location/#<Location/g; s/^<\\/Location/#<\\/Location/g' %s" % conf_file, False)
        run_shell("systemctl reload httpd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/httpd/conf.d/info.conf", "/etc/httpd/conf.d/status.conf"):
            if os.path.exists(conf_file):
                run_shell("sed -i 's/^#<Location/<Location/g; s/^#<\\/Location/<\\/Location/g' %s" % conf_file, False)
        run_shell("systemctl reload httpd >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/httpd/conf.d/info.conf", "/etc/httpd/conf.d/status.conf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^<Location", conf_file)
            for flag in flags:
                if not flag.startswith("#"):
                    return False
        return True

    def current_config(self):
        out = run_shell("grep -h '^<Location' /etc/httpd/conf.d/info.conf /etc/httpd/conf.d/status.conf 2>/dev/null | head -2", False)
        return "; ".join(out) if out else "(未禁用信息页面)"


# ============ 数据库服务扩展(334~339) ============

class MYSQL_BIND_LOCALHOST(BaseFix):  # MySQL 绑定本地地址
    def __init__(self):
        super().__init__()
        self.id = 334
        self.path = "/etc/my.cnf"
        self.description = "MySQL 绑定本地地址(仅 127.0.0.1)"
        self.severity = "medium"
        self.suggestion = "my.cnf 设 bind-address=127.0.0.1, 防 MySQL 暴露到网络被远程攻击"

    def run(self):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            line = "bind-address = 127.0.0.1"
            # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
            backup_file(Initial_dir, conf_file)
            flags = grep_find("^bind-address", conf_file)
            if flags:
                for flag in flags:
                                        sed_replace(flag, line, conf_file)
            else:
                                append_line(line, conf_file)
        run_shell("systemctl restart mysqld >/dev/null 2>&1 || systemctl restart mariadb >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart mysqld >/dev/null 2>&1 || systemctl restart mariadb >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^bind-address = 127.0.0.1", conf_file)
            if flags:
                return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^bind-address' /etc/my.cnf /etc/mysql/my.cnf /etc/my.cnf.d/server.cnf 2>/dev/null | head -1", False)
        return out[0] if out else "(未绑定本地地址)"


class MYSQL_DISABLE_LOCAL_INFILE(BaseFix):  # MySQL 禁用 LOCAL INFILE
    def __init__(self):
        super().__init__()
        self.id = 335
        self.path = "/etc/my.cnf"
        self.description = "MySQL 禁用 LOCAL INFILE(防文件读取注入)"
        self.severity = "medium"
        self.suggestion = "my.cnf 设 local-infile=0, 防 LOAD DATA LOCAL INFILE 读取服务器文件"

    def run(self):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            line = "local-infile = 0"
            # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
            backup_file(Initial_dir, conf_file)
            flags = grep_find("^local-infile", conf_file)
            if flags:
                for flag in flags:
                                        sed_replace(flag, line, conf_file)
            else:
                                append_line(line, conf_file)
        run_shell("systemctl restart mysqld >/dev/null 2>&1 || systemctl restart mariadb >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart mysqld >/dev/null 2>&1 || systemctl restart mariadb >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/server.cnf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^local-infile = 0", conf_file)
            if flags:
                return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^local-infile' /etc/my.cnf /etc/mysql/my.cnf /etc/my.cnf.d/server.cnf 2>/dev/null | head -1", False)
        return out[0] if out else "(未禁用 LOCAL INFILE)"


class REDIS_BIND_LOCALHOST(BaseFix):  # Redis 绑定本地地址
    def __init__(self):
        super().__init__()
        self.id = 336
        self.path = "/etc/redis.conf"
        self.description = "Redis 绑定本地地址(仅 127.0.0.1)"
        self.severity = "high"
        self.suggestion = "redis.conf 设 bind 127.0.0.1, 防 Redis 暴露到网络被未授权访问"

    def run(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            line = "bind 127.0.0.1"
            # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
            backup_file(Initial_dir, conf_file)
            flags = grep_find("^bind", conf_file)
            if flags:
                for flag in flags:
                                        sed_replace(flag, line, conf_file)
            else:
                                append_line(line, conf_file)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^bind 127.0.0.1", conf_file)
            if flags:
                return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^bind' /etc/redis.conf /etc/redis/redis.conf 2>/dev/null | head -1", False)
        return out[0] if out else "(未绑定本地地址)"


class REDIS_REQUIRE_PASS(BaseFix):  # Redis 启用密码认证
    def __init__(self):
        super().__init__()
        self.id = 337
        self.path = "/etc/redis.conf"
        self.description = "Redis 启用密码认证(requirepass)"
        self.severity = "high"
        self.suggestion = "redis.conf 设 requirepass, 启用密码认证防未授权访问"

    def run(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            # 生成随机密码
            import secrets
            password = secrets.token_hex(16)
            line = "requirepass %s" % password
            # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
            backup_file(Initial_dir, conf_file)
            flags = grep_find("^requirepass", conf_file)
            if flags:
                for flag in flags:
                                        sed_replace(flag, line, conf_file)
            else:
                                append_line(line, conf_file)
            print("Redis 密码已设置: %s (请记录并更新应用配置)" % password)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^requirepass", conf_file)
            for flag in flags:
                if not flag.startswith("#"):
                    return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^requirepass' /etc/redis.conf /etc/redis/redis.conf 2>/dev/null | head -1", False)
        if out and not out[0].startswith("#"):
            return "requirepass=********(已设置)"
        return "(未启用密码认证)"


class REDIS_DISABLE_DANGEROUS_COMMANDS(BaseFix):  # Redis 禁用危险命令
    def __init__(self):
        super().__init__()
        self.id = 338
        self.path = "/etc/redis.conf"
        self.description = "Redis 禁用危险命令(FLUSHALL/CONFIG/KEYS)"
        self.severity = "medium"
        self.suggestion = "redis.conf 用 rename-command 禁用 FLUSHALL/CONFIG/KEYS/DEBUG, 防数据破坏与信息泄漏"

    def run(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            for cmd in ("FLUSHALL", "CONFIG", "KEYS", "DEBUG", "SHUTDOWN"):
                line = "rename-command %s \"\"" % cmd
                # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
                backup_file(Initial_dir, conf_file)
                flags = grep_find("^rename-command %s" % cmd, conf_file)
                if not flags:
                                        append_line(line, conf_file)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart redis >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/etc/redis.conf", "/etc/redis/redis.conf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^rename-command", conf_file)
            if len(flags) >= 3:  # 至少禁用 3 个危险命令
                return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^rename-command' /etc/redis.conf /etc/redis/redis.conf 2>/dev/null | wc -l", False)
        return "%s 条 rename-command 规则" % (out[0] if out else "0")


class POSTGRES_BIND_LOCALHOST(BaseFix):  # PostgreSQL 绑定本地地址
    def __init__(self):
        super().__init__()
        self.id = 339
        self.path = "/var/lib/pgsql/data/postgresql.conf"
        self.description = "PostgreSQL 绑定本地地址(仅 127.0.0.1)"
        self.severity = "medium"
        self.suggestion = "postgresql.conf 设 listen_addresses='localhost', 防暴露到网络被远程攻击"

    def run(self):
        for conf_file in ("/var/lib/pgsql/data/postgresql.conf", "/etc/postgresql/postgresql.conf"):
            if not os.path.exists(conf_file):
                continue
            line = "listen_addresses = 'localhost'"
            # 修改前备份 conf_file 供 recovery 恢复(每个候选文件独立备份)
            backup_file(Initial_dir, conf_file)
            flags = grep_find("^listen_addresses", conf_file)
            if flags:
                for flag in flags:
                                        sed_replace(flag, line, conf_file)
            else:
                                append_line(line, conf_file)
        run_shell("systemctl restart postgresql >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for conf_file in ("/var/lib/pgsql/data/postgresql.conf", "/etc/postgresql/postgresql.conf"):
            if not os.path.exists(conf_file):
                continue
            # 从备份恢复原始内容(初始有行恢复行,初始无行回到无行;
            # 修复删行式回滚: 初始已有配置时删行导致状态不一致)
            reset_file(backup_path, conf_file)
        run_shell("systemctl restart postgresql >/dev/null 2>&1", False)

    def check(self):
        for conf_file in ("/var/lib/pgsql/data/postgresql.conf", "/etc/postgresql/postgresql.conf"):
            if not os.path.exists(conf_file):
                continue
            flags = grep_find("^listen_addresses = 'localhost'", conf_file)
            if flags:
                return True
        return False

    def current_config(self):
        out = run_shell("grep -h '^listen_addresses' /var/lib/pgsql/data/postgresql.conf /etc/postgresql/postgresql.conf 2>/dev/null | head -1", False)
        return out[0] if out else "(未绑定本地地址)"
