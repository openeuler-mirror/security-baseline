"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 风险标记与确认集中管理: 给"有风险"的加固项标记风险原因,
# 执行前统一提醒并要求确认一次(而非逐项确认), 防脚本误伤。
#
# 风险来源(三层, 优先级从高到低):
#   1. 硬编码危险项 DANGEROUS_ITEMS(main.py, 22/23 管理通道级)
#   2. 风险规则库 RISK_RULES(按路径/关键词匹配的高风险操作)
#   3. impact_assessment 的 high_risk/restart_hint(服务重启/运行中服务)
#
# 确认语义: 非 TTY 环境(脚本/pipe)默认拒绝执行风险项, 需 --yes 显式确认;
# TTY 交互环境列出风险项后等待用户输入确认(一次确认覆盖全部风险项)。
import os
import sys

# 风险规则库: 按配置文件路径/操作特征匹配的高风险加固项原因。
# 结构: {风险类别: {"paths": [路径前缀], "keywords": [命令关键词], "reason": 风险说明}}
RISK_RULES = {
    "ssh_access": {
        "paths": ["/etc/ssh/sshd_config"],
        "keywords": ["PermitRootLogin", "Port ", "ListenAddress", "systemctl restart sshd",
                     "systemctl reload sshd", "systemctl stop sshd"],
        "reason": "改动 SSH 访问配置, 可能导致管理通道断开(锁死当前会话)",
    },
    "selinux_disable": {
        "paths": ["/etc/selinux/config"],
        "keywords": ["setenforce 0", "SELINUX=disabled", "SELINUX=permissive"],
        "reason": "禁用/降级 SELinux, 降低系统强制访问控制, 安全策略失效",
    },
    "firewall_flush": {
        "paths": [],
        "keywords": ["iptables -F", "iptables --flush", "firewall-cmd --complete-reload"],
        "reason": "清空/重载防火墙规则, 可能瞬间暴露端口或断开现有连接",
    },
    "service_stop_mask": {
        "paths": [],
        "keywords": ["systemctl stop", "systemctl mask", "systemctl disable"],
        "reason": "停止/禁用系统服务, 依赖该服务的业务可能中断",
    },
    "password_lockout": {
        "paths": ["/etc/pam.d/system-auth", "/etc/pam.d/password-auth",
                  "/etc/security/faillock.conf", "/etc/login.defs"],
        "keywords": ["pam_faillock", "pam_tally", "deny=", "even_deny_root"],
        "reason": "改动登录失败锁定策略, 可能误锁合法用户/root(含 even_deny_root)",
    },
    "kernel_critical": {
        "paths": ["/etc/sysctl.conf"],
        "keywords": ["kernel.modules_disabled", "kernel.kexec_load_disabled",
                     "net.ipv4.ip_forward = 0", "fs.suid_dumpable"],
        "reason": "改动关键内核参数, 可能影响模块加载/kexec/网络转发, 需重启或不可逆",
    },
    "mount_change": {
        "paths": ["/etc/fstab"],
        "keywords": ["tmpfs", "noexec", "remount", "umount"],
        "reason": "改动挂载配置, 可能影响正在使用的文件系统(需 remount 或重启生效)",
    },
    "device_disable": {
        "paths": ["/etc/modprobe.d/"],
        "keywords": ["install usb-storage", "install bluetooth", "install cfg80211",
                     "install firewire", "install thunderbolt"],
        "reason": "禁用硬件设备驱动(USB/蓝牙/无线/火线/雷电), 物理设备立即不可用",
    },
    "auth_pam_change": {
        "paths": ["/etc/pam.d/"],
        "keywords": ["pam_wheel", "pam_pwquality", "pam_pwhistory", "pam_cracklib"],
        "reason": "改动 PAM 认证配置, 可能影响所有用户登录/su/sudo 提权",
    },
    "grub_boot": {
        "paths": ["/boot/grub2/", "/boot/grub/"],
        "keywords": ["grub2-setpassword", "grub2-mkpasswd", "sulogin"],
        "reason": "改动引导加载器配置, 错误配置可能导致系统无法启动",
    },
}

# 风险等级(用于提醒排序与样式):
#   critical  管理通道级(SSH 断开/锁死会话/SELinux 失效), 必须显式确认
#   high      服务中断级(重启关键服务/停服务/防火墙清空), 强烈建议确认
#   medium    配置生效级(PAM/内核/挂载/设备), 建议确认
RISK_LEVELS = {
    "ssh_access": "critical",
    "selinux_disable": "critical",
    "firewall_flush": "high",
    "service_stop_mask": "high",
    "grub_boot": "high",
    "password_lockout": "medium",
    "kernel_critical": "medium",
    "mount_change": "medium",
    "device_disable": "medium",
    "auth_pam_change": "medium",
}


def _match_rules(item):
    """按风险规则库匹配加固项的风险类别。

    返回 (risk_type, reason) 或 (None, None)。
    匹配依据: 项的 path 前缀 或 change_plan/run 源码里的关键词。
    """
    path = getattr(item, "path", "") or ""
    # 收集项的命令/操作文本(用于关键词匹配)
    text = ""
    try:
        plan = getattr(item, "change_plan", lambda: [])()
        text = " ".join(str(p.get("detail", "")) for p in plan if isinstance(p, dict))
    except Exception:
        text = ""
    try:
        import inspect
        run_fn = getattr(item, "run", None)
        if run_fn is not None:
            text += " " + inspect.getsource(run_fn)
    except Exception:
        # Mock 项/动态加载项可能无 run 源码, 防御性捕获所有异常
        # (AttributeError/TypeError/OSError 等), 仅用 change_plan 文本匹配
        pass

    for risk_type, rule in RISK_RULES.items():
        # 路径前缀匹配
        for prefix in rule["paths"]:
            if prefix and path.startswith(prefix):
                return risk_type, rule["reason"]
        # 关键词匹配(命令/操作文本)
        for kw in rule["keywords"]:
            if kw in text:
                return risk_type, rule["reason"]
    return None, None


def assess_risk(item, dangerous_items=None):
    """评估单个加固项的执行风险。

    返回 dict: {
        "risky": 是否有风险,
        "level": 风险等级(critical/high/medium/None),
        "reason": 风险原因说明,
        "source": 风险来源(dangerous/rule/impact),
    }
    硬编码危险项(DANGEROUS_ITEMS)优先, 其次风险规则库, 默认无风险。
    """
    fid = getattr(item, "id", 0)
    # 1. 硬编码危险项(管理通道级, 最高优先)
    if dangerous_items and fid in dangerous_items:
        return {
            "risky": True,
            "level": "critical",
            "reason": dangerous_items[fid],
            "source": "dangerous",
        }
    # 2. 风险规则库匹配
    risk_type, reason = _match_rules(item)
    if risk_type:
        return {
            "risky": True,
            "level": RISK_LEVELS.get(risk_type, "medium"),
            "reason": reason,
            "source": "rule",
        }
    return {"risky": False, "level": None, "reason": "", "source": ""}


def collect_risky_items(items, item_ids, dangerous_items=None):
    """收集指定加固项中有风险的项及其风险信息。

    返回 list[dict]: [{"id", "description", "level", "reason", "source"}],
    按风险等级排序(critical > high > medium)。
    """
    level_order = {"critical": 0, "high": 1, "medium": 2}
    risky = []
    for fid in item_ids:
        if fid not in items:
            continue
        item = items[fid][0]
        risk = assess_risk(item, dangerous_items)
        if risk["risky"]:
            risky.append({
                "id": fid,
                "description": getattr(item, "description", ""),
                "level": risk["level"],
                "reason": risk["reason"],
                "source": risk["source"],
            })
    risky.sort(key=lambda r: (level_order.get(r["level"], 3), r["id"]))
    return risky


def is_tty_interactive():
    """判断是否 TTY 交互环境(可等待用户输入确认)。

    非 TTY(脚本/pipe/cron/daemon)返回 False。
    """
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def confirm_risky_items(risky_items, assume_yes=False, item_count=0):
    """对有风险项统一提醒并要求确认一次。

    参数:
      risky_items  collect_risky_items 返回的风险项列表
      assume_yes   True 时跳过确认(--yes/--allow-dangerous 显式确认)
      item_count   本次总加固项数(提示风险占比)

    返回:
      True  用户确认执行
      False 用户拒绝/非交互未确认(应中止)
    """
    if not risky_items:
        return True
    if assume_yes:
        return True

    from base_function import cprint, print_line
    print_line()
    cprint("⚠️  本次加固含 %d 个有风险项(共 %d 项), 可能导致服务中断/管理通道断开:" % (
        len(risky_items), item_count), "yellow")
    level_colors = {"critical": "red", "high": "yellow", "medium": "blue"}
    level_names = {"critical": "严重", "high": "高", "medium": "中"}
    for rec in risky_items:
        cprint("  [%d] %s" % (rec["id"], rec["description"]), level_colors.get(rec["level"], "yellow"))
        cprint("      风险(%s): %s" % (level_names.get(rec["level"], rec["level"]), rec["reason"]), level_colors.get(rec["level"], "yellow"))

    if not is_tty_interactive():
        cprint("错误: 非交互环境(脚本/pipe)检测到风险项, 默认拒绝执行", "red")
        cprint("如确认要执行, 请显式添加 --yes 或 --allow-dangerous 参数", "yellow")
        return False

    # TTY 交互: 一次确认覆盖全部风险项
    cprint("确认要继续执行以上有风险加固项吗? 输入 yes 确认(其他任意键取消): ", "yellow")
    try:
        answer = input().strip().lower()
    except (EOFError, KeyboardInterrupt):
        cprint("已取消", "yellow")
        return False
    if answer in ("yes", "y"):
        cprint("已确认, 继续执行", "green")
        return True
    cprint("已取消执行", "yellow")
    return False
