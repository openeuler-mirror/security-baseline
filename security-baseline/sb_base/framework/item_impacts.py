# -*- coding: utf-8 -*-
"""加固项负面影响提示库(0.1.1-12 功能拓展)。

为每个加固项提供"修改可能造成的负面影响"说明, 供前端详情弹窗的
"⚠️ 潜在影响"折叠区展示, 让运维加固前知晓风险(避免盲目加固导致
服务中断/管理通道断开/功能受限)。

设计:
- 高危项(SSH/内核/PAM/网络/账户)手工维护精确的负面影响(改什么会影响什么);
- 其余内置/声明式项缺省生成通用提示(配置变更类 + 服务重启类);
- 与 change_plan 分离: impact 是"改了之后的影响", change_plan 是"具体改什么"。
"""

# 内置高危项的精确负面影响(手工维护, 运维必须知晓的风险)
# key: 加固项 ID; value: 负面影响说明(支持多行)
BUILTIN_IMPACTS = {
    # SSH 相关(管理通道风险最高)
    22: "禁止 root 直接 SSH 登录。\n"
        "⚠️ 影响: 必须用普通账户登录后 su/sudo 提权; 若未先建好普通管理员账户,\n"
        "可能完全无法远程登录(需带外/IPMI/控制台救回); 已有 root 密钥登录也会失效。",
    23: "修改 SSH 监听端口(默认改非 22 端口)。\n"
        "⚠️ 影响: 现有 SSH 连接不断开但新连接必须用新端口; 防火墙/SELinux 未放行\n"
        "新端口会无法连接(需先确认放行); 自动化脚本/监控系统写死 22 端口的会失败。",
    220: "禁用 IP 转发(net.ipv4.ip_forward=0)。\n"
        "⚠️ 影响: 若本机用作路由器/网关/容器宿主机/Docker 网桥, 转发功能失效,\n"
        "依赖它的网络会断; 普通服务器无影响。",
    222: "启用 SYN Cookies(net.ipv4.tcp_syncookies=1)。\n"
        "⚠️ 影响: 几乎无负面影响(内核级防 SYN 洪水); 极高并发场景下可能有微小\n"
        "性能开销(可忽略), 但防止连接队列耗尽更安全。",
    # 账户/认证相关
    1: "为空口令账户设置随机密码。\n"
        "⚠️ 影响: 这些账户将无法用空密码登录(若有人依赖空密码登录会失败);\n"
        "随机密码无法获知, 等于间接禁用这些账户的密码登录(密钥登录不受影响)。",
    3: "删除 UID=0 的非 root 账户。\n"
        "⚠️ 影响: 这些账户被彻底删除(家目录/邮件/定时任务可能残留); 若有业务\n"
        "依赖这些账户运行会中断; 删除前请确认这些 UID=0 账户确实不该存在。",
    13: "创建 safe_account 安全账户并授权 sudo。\n"
        "⚠️ 影响: 新增一个具有 sudo 权限的账户(攻击面增加, 但该账户是受限的);\n"
        "密码随机生成(仅本次运行有效), 需用 --mode set-password 设置固定密码。",
    14: "限制 su 仅 wheel 组成员可用(pam_wheel.so)。\n"
        "⚠️ 影响: 非 wheel 组用户无法 su 切换(即使知道密码); 若运维账户不在\n"
        "wheel 组会被锁住, 需先把运维账户加入 wheel 组。",
    # 密码策略相关
    4: "设置密码有效期/最小长度策略(login.defs)。\n"
        "⚠️ 影响: 现有账户不受影响(策略只对新密码生效); 用户改密码时若新密码\n"
        "不满足复杂度会被拒绝(可能频繁求助); 到期强制改密码会影响自动化脚本。",
    5: "配置密码复杂度(pam_pwquality)。\n"
        "⚠️ 影响: 弱密码无法通过(用户改密码时若太简单会被拒); 过于严格的策略\n"
        "可能导致用户设置复杂但记不住的密码, 反而写纸上(安全反效果)。",
    6: "配置登录失败锁定(pam_faillock)。\n"
        "⚠️ 影响: 连续失败 N 次账户被锁定(含 root, 若 even_deny_root 启用);\n"
        "自动化脚本密码错误会锁死账户; 需用 faillock --user X --reset 解锁。",
    # 网络/服务相关
    21: "禁用 telnet, 安装 openssh。\n"
        "⚠️ 影响: telnet 服务彻底禁用(明文传输不安全); 若有遗留系统/设备只能\n"
        "telnet 连接会失联(需先迁移到 SSH); 新装 openssh 首次启动可能需配置。",
}

# 按加固项类型/动作推断的通用负面影响模板(缺省用)
_GENERIC_IMPACTS = {
    "config_change": "修改系统配置文件。\n"
        "⚠️ 通用影响: 配置错误可能导致相关服务/功能异常; 修改前已自动创建快照\n"
        "可回滚(--mode restore); 建议在变更窗口执行并验证服务状态。",
    "service_restart": "涉及服务重启/服务配置变更。\n"
        "⚠️ 通用影响: 服务重启期间该服务短暂不可用(秒级); 依赖它的功能会\n"
        "暂时中断; 请在变更窗口执行, 避免业务高峰期操作。",
    "permission_change": "收紧文件/目录权限。\n"
        "⚠️ 通用影响: 权限收紧后非授权用户/进程无法访问这些文件; 若业务\n"
        "进程依赖读取这些文件会失败(需调整业务属主或加入授权组)。",
    "kernel_param": "修改内核参数(sysctl)。\n"
        "⚠️ 通用影响: 内核参数影响全局网络/内存/安全行为; 不当的参数可能\n"
        "影响网络性能或应用兼容性; 建议逐项验证而非批量应用。",
}


def get_item_impact(item_id, item=None):
    """获取加固项的负面影响提示(供详情弹窗"⚠️ 潜在影响"折叠区)。

    参数 item_id: 加固项编号;
    参数 item: 加固项对象(可选, 用于按类型推断通用影响)。
    返回 str: 负面影响说明(多行文本); 无定制也无推断时返回通用提示。
    """
    # 优先: 内置高危项的精确定制影响
    if item_id in BUILTIN_IMPACTS:
        return BUILTIN_IMPACTS[item_id]
    # 其次: 按加固项对象的路径/动作推断通用影响
    if item is not None:
        path = getattr(item, "path", "") or ""
        desc = (getattr(item, "description", "") or "").lower()
        # SSH/sshd 相关
        if "ssh" in desc or "sshd" in path:
            return _GENERIC_IMPACTS["config_change"] + "\n(SSH 相关配置错误可能导致远程登录失败)"
        # 服务重启相关
        if any(k in desc for k in ("restart", "重启", "reload", "重载", "服务")):
            return _GENERIC_IMPACTS["service_restart"]
        # 权限相关
        if any(k in desc for k in ("权限", "chmod", "chown", "umask")) or "perm" in path:
            return _GENERIC_IMPACTS["permission_change"]
        # 内核参数相关
        if "sysctl" in path or "sysctl" in desc or "/proc/sys" in path:
            return _GENERIC_IMPACTS["kernel_param"]
        # 配置文件修改(最常见)
        if path:
            return _GENERIC_IMPACTS["config_change"]
    # 兜底: 通用配置变更提示
    return _GENERIC_IMPACTS["config_change"]
