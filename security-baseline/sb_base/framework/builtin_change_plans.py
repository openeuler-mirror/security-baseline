"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 内置加固项静态修改计划: 高频项提供精确的"会修改哪些配置、具体怎么改"。
#
# 结构: {item_id: [{"file": 路径, "action": 动作类型, "detail": 具体修改描述}]}
# 未列出的项由 BaseFix.change_plan() 提供通用描述。
#
# 动作类型说明:
#   set_line      有匹配行替换, 无匹配行追加
#   remove_lines  删除匹配行
#   append_line   追加整行
#   service       服务操作(start/stop/enable/disable/restart)
#   chmod/chown   权限/属主修改
#   shell         执行命令
#   delete_file   删除文件
BUILTIN_PLANS = {
    # 账户与认证(1~14)
    1: [{"file": "/etc/shadow", "action": "shell", "detail": "为空口令账户设置随机密码(chpasswd)"}],
    2: [{"file": "/etc/default/useradd", "action": "set_line", "detail": "INACTIVE 设为 0(新账户默认不过期)"}],
    3: [{"file": "/etc/passwd", "action": "shell", "detail": "删除 UID=0 的非 root 账户(userdel)"}],
    4: [{"file": "/etc/login.defs", "action": "set_line", "detail": "PASS_MAX_DAYS={password.max_days}, PASS_MIN_LEN={password.min_length}, PASS_MIN_DAYS={password.min_days}, PASS_WARN_AGE={password.warn_age}"}],
    5: [{"file": "/etc/pam.d/system-auth", "action": "set_line", "detail": "配置密码复杂度(pam_pwquality.so difok={password.difok} + minclass={password.min_class} 类组合)"}],
    6: [{"file": "/etc/pam.d/system-auth", "action": "set_line", "detail": "配置失败锁定(pam_faillock.so deny={login_lock.deny} unlock_time={login_lock.unlock_time})"}],
    7: [{"file": "/etc/profile", "action": "set_line", "detail": "umask {session.umask}(新文件默认权限收紧)"}],
    8: [{"file": "/etc/passwd /etc/shadow /etc/group", "action": "chmod", "detail": "权限收紧(passwd 644, shadow 000, group 644)"}],
    9: [{"file": "/root", "action": "chmod", "detail": "权限设为 700(仅 root 可访问)"}],
    10: [{"file": "/etc/profile", "action": "append_line", "detail": "export TMOUT={session.tmout}(空闲 {session.tmout}s 断开)"}],
    11: [{"file": "/etc/rsyslog.conf", "action": "set_line", "detail": "配置本地日志分级(messages/cron/secure)"}],
    12: [{"file": "/etc/rsyslog.conf", "action": "append_line", "detail": "*.* @192.168.0.1(远程日志服务器)"}],
    13: [{"file": "/etc/sudoers", "action": "append_line", "detail": "创建 safe_account 并授权 sudo"}],
    14: [{"file": "/etc/pam.d/su", "action": "set_line", "detail": "启用 pam_wheel.so 限制 su 仅 wheel 组"}],
    # 网络与服务(21~28)
    21: [{"file": "/etc/xinetd.d/telnet", "action": "service", "detail": "禁用 telnet.socket, 安装 openssh"}],
    22: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "PermitRootLogin no(禁 root SSH) + 重启 sshd"}],
    23: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "Port {ssh.port}(改 SSH 端口) + iptables 放行 + semanage 端口类型 + 重启 sshd"}],
    24: [{"file": "~/.netrc ~/.rhosts", "action": "delete_file", "detail": "删除明文凭据文件"}],
    25: [{"file": "/etc/sysctl.conf", "action": "set_line", "detail": "net.ipv4.icmp_echo_ignore_all = 1(禁 ping) + sysctl -p"}],
    26: [{"file": "/var/log/messages", "action": "remove_lines", "detail": "删除含敏感记录的日志行"}],
    27: [{"file": "/etc/issue /etc/issue.net /etc/motd", "action": "delete_file", "detail": "备份后删除登录 banner"}],
    28: [{"file": "/etc/vsftpd.conf /etc/ftpusers", "action": "set_line", "detail": "anonymous_enable=NO + root 加入 ftpusers"}],
    # 扩展项(200~251)
    220: [{"file": "/etc/sysctl.conf", "action": "set_line", "detail": "net.ipv4.ip_forward = 0(禁 IP 转发) + sysctl -p"}],
    222: [{"file": "/etc/sysctl.conf", "action": "set_line", "detail": "net.ipv4.tcp_syncookies = 1(SYN Cookies) + sysctl -p"}],
    240: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "Protocol 2(强制 SSH v2)"}],
    241: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "MaxAuthTries {ssh.max_auth_tries}(最大认证尝试)"}],
    244: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "PermitEmptyPasswords no(禁空密码登录)"}],
    246: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "Ciphers 限定强加密算法(aes256-gcm/chacha20-poly1305)"}],
    # 扩展项(260~299)
    260: [{"file": "/etc/shadow", "action": "chmod", "detail": "权限设为 000(仅 root 可读写)"}],
    266: [{"file": "/etc/security/limits.conf", "action": "append_line", "detail": "* hard core 0(禁用 core dump)"}],
    267: [{"file": "/etc/fstab", "action": "append_line", "detail": "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0"}],
    268: [{"file": "/etc/modprobe.d/usb-storage.conf", "action": "append_line", "detail": "install usb-storage /bin/true(禁用 USB 存储)"}],
    280: [{"file": "/etc/sysctl.conf", "action": "set_line", "detail": "kernel.kexec_load_disabled = 1(禁 kexec)"}],
    282: [{"file": "/etc/sysctl.conf", "action": "set_line", "detail": "kernel.randomize_va_space = 2(完整 ASLR)"}],
    290: [{"file": "/etc/audit/auditd.conf", "action": "service", "detail": "启用 auditd 审计服务(enable + start)"}],
    293: [{"file": "/etc/sudoers", "action": "append_line", "detail": "Defaults logfile=/var/log/sudo.log(记录 sudo 命令)"}],
    # 扩展项(300~339)
    300: [{"file": "/etc/securetty", "action": "shell", "detail": "清空文件(root 仅 su/sudo 登录)"}],
    320: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "X11Forwarding no(禁 X11 转发)"}],
    322: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "AllowTcpForwarding no(禁 TCP 转发)"}],
    323: [{"file": "/etc/ssh/sshd_config", "action": "set_line", "detail": "ListenAddress <内网IP>(限制监听地址)"}],
    330: [{"file": "/etc/nginx/nginx.conf", "action": "set_line", "detail": "server_tokens off(隐藏 Nginx 版本号)"}],
    334: [{"file": "/etc/my.cnf", "action": "set_line", "detail": "bind-address = 127.0.0.1(MySQL 仅本地)"}],
    336: [{"file": "/etc/redis.conf", "action": "set_line", "detail": "bind 127.0.0.1(Redis 仅本地)"}],
    337: [{"file": "/etc/redis.conf", "action": "set_line", "detail": "requirepass <随机密码>(Redis 启用密码认证)"}],
    338: [{"file": "/etc/redis.conf", "action": "append_line", "detail": "rename-command FLUSHALL/CONFIG/KEYS/DEBUG/SHUTDOWN(禁用危险命令)"}],
    339: [{"file": "/var/lib/pgsql/data/postgresql.conf", "action": "set_line", "detail": "listen_addresses = 'localhost'(PostgreSQL 仅本地)"}],
}


def get_builtin_plan(item_id):
    """获取内置加固项的修改计划; 未定义返回 None(走 BaseFix 通用描述)。

    参数化渲染(0.1.1-11): detail 中的 {policy键} 占位符在读取时替换为
    policy 当前值(配置不一致时展示按配置执行的内容, 避免静态文案误导);
    无占位符的项原样返回(零开销)。policy 读取失败时保留占位符原样。
    """
    plan = BUILTIN_PLANS.get(item_id)
    if plan is None:
        return None
    # 检查是否有占位符(无则快速返回, 避免每次 import policy_config 的开销)
    need_render = any("{" in (e.get("detail") or "") and "}" in (e.get("detail") or "")
                      for e in plan)
    if not need_render:
        return plan
    try:
        from policy_config import get_policy
    except ImportError:
        return plan  # policy 模块不可用, 返回原样

    def _render(text):
        if not isinstance(text, str):
            return text
        import re
        def _sub(m):
            key = m.group(1)
            val = get_policy(key, None)
            return str(val) if val is not None else m.group(0)
        return re.sub(r"\{([a-z_]+\.[a-z_]+)\}", _sub, text)

    # 深拷贝后渲染 detail(不污染模块级 BUILTIN_PLANS)
    rendered = []
    for entry in plan:
        e = dict(entry)
        if "detail" in e:
            e["detail"] = _render(e["detail"])
        rendered.append(e)
    return rendered
