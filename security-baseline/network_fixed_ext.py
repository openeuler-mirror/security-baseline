"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 网络与协议安全扩展加固项(ID 220~239)。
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
SYSCTL_CONF = "/etc/sysctl.conf"


def _sysctl_set(key, value):
    """设置 sysctl 配置项(幂等)。"""
    line = "%s = %s" % (key, value)
    flags = grep_find("^" + key, SYSCTL_CONF)
    if flags:
        for flag in flags:
            sed_replace(flag, line, SYSCTL_CONF)
    else:
        append_line(line, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


def _sysctl_unset(key):
    """删除 sysctl 配置项(恢复)。"""
    remove_line("^" + key, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


class DISABLE_IP_FORWARD(BaseFix):  # 禁用 IP 转发(非路由器)
    def __init__(self):
        super().__init__()
        self.id = 220
        self.path = SYSCTL_CONF
        self.description = "禁用 IP 转发(非路由器主机)"
        self.severity = "high"
        self.suggestion = "net.ipv4.ip_forward=0, 防止主机被用作跳板转发流量"

    def run(self):
        _sysctl_set("net.ipv4.ip_forward", "0")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.ip_forward")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.ip_forward 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.ip_forward 2>/dev/null", False)
        return "ip_forward=%s" % (out[0] if out else "?")


class DISABLE_IPV6_ROUTER_ADVERT(BaseFix):  # 禁用 IPv6 路由通告
    def __init__(self):
        super().__init__()
        self.id = 221
        self.path = SYSCTL_CONF
        self.description = "禁用 IPv6 路由通告接受"
        self.severity = "medium"
        self.suggestion = "net.ipv6.conf.all.accept_ra=0, 防止接收伪造路由通告"

    def run(self):
        _sysctl_set("net.ipv6.conf.all.accept_ra", "0")
        _sysctl_set("net.ipv6.conf.default.accept_ra", "0")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv6.conf.all.accept_ra")
        _sysctl_unset("net.ipv6.conf.default.accept_ra")

    def check(self):
        out = run_shell("sysctl -n net.ipv6.conf.all.accept_ra 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv6.conf.all.accept_ra 2>/dev/null", False)
        return "accept_ra=%s" % (out[0] if out else "?")


class ENABLE_SYN_COOKIES(BaseFix):  # 启用 SYN Cookies(防 SYN 洪泛)
    def __init__(self):
        super().__init__()
        self.id = 222
        self.path = SYSCTL_CONF
        self.description = "启用 SYN Cookies(防 SYN 洪泛攻击)"
        self.severity = "high"
        self.suggestion = "net.ipv4.tcp_syncookies=1, 防 SYN 洪泛耗尽连接队列"

    def run(self):
        _sysctl_set("net.ipv4.tcp_syncookies", "1")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.tcp_syncookies")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.tcp_syncookies 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.tcp_syncookies 2>/dev/null", False)
        return "tcp_syncookies=%s" % (out[0] if out else "?")


class DISABLE_ICMP_REDIRECT(BaseFix):  # 禁用 ICMP 重定向
    def __init__(self):
        super().__init__()
        self.id = 223
        self.path = SYSCTL_CONF
        self.description = "禁用 ICMP 重定向(防路由劫持)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.accept_redirects=0, 防 ICMP 重定向劫持路由"

    def run(self):
        _sysctl_set("net.ipv4.conf.all.accept_redirects", "0")
        _sysctl_set("net.ipv4.conf.default.accept_redirects", "0")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.conf.all.accept_redirects")
        _sysctl_unset("net.ipv4.conf.default.accept_redirects")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null", False)
        return "accept_redirects=%s" % (out[0] if out else "?")


class ENABLE_RP_FILTER(BaseFix):  # 启用反向路径过滤(防 IP 欺骗)
    def __init__(self):
        super().__init__()
        self.id = 224
        self.path = SYSCTL_CONF
        self.description = "启用反向路径过滤(防 IP 欺骗)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.rp_filter=1, 丢弃源地址伪造的数据包"

    def run(self):
        _sysctl_set("net.ipv4.conf.all.rp_filter", "1")
        _sysctl_set("net.ipv4.conf.default.rp_filter", "1")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.conf.all.rp_filter")
        _sysctl_unset("net.ipv4.conf.default.rp_filter")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null", False)
        return "rp_filter=%s" % (out[0] if out else "?")


class DISABLE_SOURCE_ROUTING(BaseFix):  # 禁用源路由
    def __init__(self):
        super().__init__()
        self.id = 225
        self.path = SYSCTL_CONF
        self.description = "禁用源路由(防路由绕过)"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.accept_source_route=0, 防源路由绕过网络策略"

    def run(self):
        _sysctl_set("net.ipv4.conf.all.accept_source_route", "0")
        _sysctl_set("net.ipv4.conf.default.accept_source_route", "0")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.conf.all.accept_source_route")
        _sysctl_unset("net.ipv4.conf.default.accept_source_route")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.accept_source_route 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.accept_source_route 2>/dev/null", False)
        return "accept_source_route=%s" % (out[0] if out else "?")


class ENABLE_LOG_MARTIANS(BaseFix):  # 记录火星包(异常源地址)
    def __init__(self):
        super().__init__()
        self.id = 226
        self.path = SYSCTL_CONF
        self.description = "记录火星包(异常源地址日志)"
        self.severity = "low"
        self.suggestion = "net.ipv4.conf.all.log_martians=1, 记录异常源地址便于审计"

    def run(self):
        _sysctl_set("net.ipv4.conf.all.log_martians", "1")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.conf.all.log_martians")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.log_martians 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.log_martians 2>/dev/null", False)
        return "log_martians=%s" % (out[0] if out else "?")


class DISABLE_BOOTP_RELAY(BaseFix):  # 禁用 BOOTP 中继
    def __init__(self):
        super().__init__()
        self.id = 227
        self.path = SYSCTL_CONF
        self.description = "禁用 BOOTP/DHCP 中继代理"
        self.severity = "medium"
        self.suggestion = "net.ipv4.conf.all.bootp_relay=0, 非 DHCP 中继主机禁用 BOOTP 转发"

    def run(self):
        _sysctl_set("net.ipv4.conf.all.bootp_relay", "0")

    def recovery(self, backup_path=Initial_dir):
        _sysctl_unset("net.ipv4.conf.all.bootp_relay")

    def check(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.bootp_relay 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n net.ipv4.conf.all.bootp_relay 2>/dev/null", False)
        return "bootp_relay=%s" % (out[0] if out else "?")
