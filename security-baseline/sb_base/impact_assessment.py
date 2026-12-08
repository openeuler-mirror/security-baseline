"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 加固项执行前影响评估: 分析加固会影响什么服务/进程, 提前告知用户。
#
# 评估维度:
#   1. 服务影响: 加固项会重启/启用/禁用哪些服务(按 path 与 action 推断)
#   2. 进程影响: 加固项会影响哪些运行中进程(按服务名匹配)
#   3. 风险评估: 高风险操作(重启 SSH/禁用服务/改网络配置)特别标注
#
# 用途: fix 前展示"这个加固会影响什么", 让用户确认后再执行。
import os

# 配置文件路径 -> 受影响的服务映射
_PATH_TO_SERVICES = {
    "/etc/ssh/sshd_config": ["sshd"],
    "/etc/rsyslog.conf": ["rsyslog"],
    "/etc/sysctl.conf": ["(内核参数, sysctl -p 生效, 无服务重启)"],
    "/etc/pam.d/system-auth": ["(PAM 认证, 无服务重启, 下次登录生效)"],
    "/etc/pam.d/su": ["(PAM 认证, 无服务重启, 下次 su 生效)"],
    "/etc/login.defs": ["(登录策略, 无服务重启, 下次登录生效)"],
    "/etc/profile": ["(环境变量, source 生效, 无服务重启)"],
    "/etc/fstab": ["(挂载配置, 需 remount 或重启生效)"],
    "/etc/nginx/nginx.conf": ["nginx"],
    "/etc/httpd/conf/httpd.conf": ["httpd"],
    "/etc/my.cnf": ["mysqld", "mariadb"],
    "/etc/redis.conf": ["redis"],
    "/var/lib/pgsql/data/postgresql.conf": ["postgresql"],
}

# 高风险操作关键词(在 detail/command 中出现时标注高风险)
_HIGH_RISK_KEYWORDS = (
    "restart sshd", "PermitRootLogin no", "Port 22222",
    "setenforce 0", "SELINUX=disabled", "iptables -F",
    "systemctl mask", "systemctl stop sshd",
)

# 服务名 -> 进程名映射(用于检查进程是否在运行)
_SERVICE_TO_PROCESS = {
    "sshd": "sshd",
    "rsyslog": "rsyslogd",
    "nginx": "nginx",
    "httpd": "httpd",
    "mysqld": "mysqld",
    "mariadb": "mysqld",
    "redis": "redis-server",
    "postgresql": "postgres",
}


def _services_of_path(path):
    """按配置文件路径推断受影响的服务。"""
    if not path:
        return []
    for prefix, services in _PATH_TO_SERVICES.items():
        if path.startswith(prefix):
            return services
    return []


def _running_processes(service_names):
    """检查哪些服务进程正在运行。"""
    from do_shell import run_shell
    running = []
    for svc in service_names:
        proc = _SERVICE_TO_PROCESS.get(svc)
        if not proc:
            continue
        out = run_shell("pgrep -x %s >/dev/null 2>&1 && echo running || echo stopped" % proc, False)
        if out and out[0] == "running":
            running.append(svc)
    return running


def _is_high_risk(item, plan):
    """判断加固项是否高风险操作。"""
    # 危险项护栏里的项(22/23)天然高风险
    if item.id in (22, 23):
        return True
    # 检查 plan 的 detail 是否含高风险关键词
    for p in plan:
        detail = p.get("detail", "")
        for kw in _HIGH_RISK_KEYWORDS:
            if kw in detail:
                return True
    # 检查 suggestion 是否含高风险关键词
    sug = getattr(item, "suggestion", "")
    for kw in _HIGH_RISK_KEYWORDS:
        if kw in sug:
            return True
    return False


def assess_item(item):
    """评估单个加固项的影响。

    返回 dict: {
        "services": 受影响的服务列表,
        "running": 正在运行的受影响服务列表,
        "high_risk": 是否高风险操作,
        "restart_hint": 服务重启提示(哪些服务会重启),
        "warnings": 警告信息列表,
    }
    """
    services = _services_of_path(getattr(item, "path", ""))
    running = _running_processes(services)
    high_risk = _is_high_risk(item, getattr(item, "change_plan", lambda: [])())
    restart_hint = [s for s in services if s not in ("(内核参数, sysctl -p 生效, 无服务重启)",
                                                     "(PAM 认证, 无服务重启, 下次登录生效)",
                                                     "(PAM 认证, 无服务重启, 下次 su 生效)",
                                                     "(登录策略, 无服务重启, 下次登录生效)",
                                                     "(环境变量, source 生效, 无服务重启)",
                                                     "(挂载配置, 需 remount 或重启生效)")]

    warnings = []
    if high_risk:
        warnings.append("高风险操作: 可能导致服务中断或管理通道断开")
    if running:
        warnings.append("受影响服务正在运行: %s" % ", ".join(running))
    if restart_hint:
        warnings.append("将重启/重载服务: %s" % ", ".join(restart_hint))

    return {
        "services": services,
        "running": running,
        "high_risk": high_risk,
        "restart_hint": restart_hint,
        "warnings": warnings,
    }


def assess_items(items, item_ids=None):
    """批量评估加固项影响。

    返回 {item_id: assess_item 结果}。
    """
    result = {}
    targets = item_ids if item_ids else sorted(items.keys())
    for fid in targets:
        if fid not in items:
            continue
        result[fid] = assess_item(items[fid][0])
    return result
