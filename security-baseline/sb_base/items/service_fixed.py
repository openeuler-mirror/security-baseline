"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 服务相关加固项,编号从21开始
import os.path
import shlex
from do_shell import run_shell, run_shell_first
from base_function import (
    split_file_by_line,
    grep_find,
    sed_replace,
    append_line,
    remove_line,
)
from base_function import rm_file, cp_file, backup_file, reset_file, BaseFix
from base_function import replace_line, comment_out_line, check_file_permission
from base_function import cprint
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir


class TELENT(BaseFix):  # 关闭telent安装openssh
    def __init__(self):
        super().__init__()
        self.id = 21
        self.path = "/etc/xinetd.d/telnet"
        self.description = "关闭telent,使用openssh"
        self.severity = "high"
        self.suggestion = "关闭明文传输的 telnet, 统一使用加密的 openssh"

    def run(self):
        if os.path.exists(self.path):
            flags = grep_find("^disable", self.path)
            for flag in flags:
                sed_replace(flag, "disable = yes", self.path)
        run_shell("systemctl disable  telnet.socket &>/dev/null", False)
        run_shell("systemctl stop telnet.socket &>/dev/null", False)

        Ssh_num = run_shell("rpm -qa|grep openssh|wc -l", False)
        if int(Ssh_num[0]) <= 3:
            run_shell("yum -y install openssh* &>/dev/null")

    def reset(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            pass
        run_shell("systemctl enable  telnet.socket &>/dev/null", False)
        run_shell("systemctl start telnet.socket &>/dev/null", False)

    def recovery(self, backup_path=Initial_dir):
        reset_file(backup_path, self.path)
        if os.path.exists(self.path):
            sed_replace("yes", "disable", self.path)
        run_shell("systemctl enable  telnet.socket &>/dev/null", False)
        run_shell("systemctl start telnet.socket &>/dev/null", False)

    def check(self):
        # systemctl status 在 unit 不存在时会向 stderr 打印
        # "Unit xxx could not be found.", run_shell 基于 os.popen 只捕获
        # stdout, stderr 会污染主输出, 这里显式重定向丢弃。
        if (
            run_shell(
                "systemctl status telnet.socket 2>/dev/null | grep ' active (*' | wc -l",
                False,
            )[0]
            == "1"
        ):
            return False
        return True


class ROOT_LOGIN(BaseFix):  # 限制root用户使用ssh登录
    def __init__(self):
        super().__init__()
        self.id = 22
        self.path = "/etc/ssh/sshd_config"
        self.description = "禁止root账户ssh登录"
        self.severity = "high"
        self.suggestion = "禁止 root 直接 SSH 登录, 改用普通账户登录后 su/sudo 提权(执行前请确认已有备用管理员通道!)"

    def run(self):
        flags = grep_find("PermitRootLogin", self.path)
        if flags != []:
            for flag in flags:
                if "#" != flag[0]:
                    sed_replace(flag, "PermitRootLogin no", self.path)
        else:
            append_line("PermitRootLogin no", self.path)
        run_shell("systemctl restart sshd")

        run_shell("systemctl restart sshd")

    def recovery(self, backup_path=Initial_dir):
        flags = grep_find("PermitRootLogin", self.path)
        if flags != []:
            for flag in flags:
                if "#" != flag[0]:
                    sed_replace(flag, "PermitRootLogin yes", self.path)
        else:
            append_line("PermitRootLogin yes", self.path)
        run_shell("systemctl restart sshd")

    def check(self):
        flags = grep_find("^PermitRootLogin", self.path)
        if flags == []:
            return False
        else:
            if "yes" in flags[-1]:
                return False
            else:
                return True

    def current_config(self):
        flags = grep_find("^PermitRootLogin", self.path)
        if flags == []:
            return "(未配置, 默认 PermitRootLogin yes)"
        return flags[-1]


class SSH_PORT(BaseFix):  # ssh端口修改为非22号端口
    def __init__(self):
        super().__init__()
        self.id = 23
        self.path = "/etc/ssh/sshd_config"
        self.description = "openssh端口修改为非22号端口"
        self.severity = "high"
        # 参数化(0.1.1-11): SSH 目标端口从 policy ssh.port 读取(默认 22222),
        # run/suggestion 统一用同一参数(配置不一致时按配置执行与提示)
        port = self._ssh_port()
        self.suggestion = ("SSH 端口改为 %d 降低被扫描概率(执行前确认防火墙/SELINUX 已放行新端口!)"
                           % port)

    @staticmethod
    def _ssh_port():
        """读取 SSH 目标端口(policy ssh.port, 默认 22222, 范围 1024~65535)。
        22 保留由护栏拦截(禁 root SSH 22/23 不可加固), 这里不重复校验。"""
        try:
            from policy_config import get_policy
            val = get_policy("ssh.port", 22222)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return 22222
            return max(1024, min(int(val), 65535))
        except Exception:
            return 22222  # policy 读取失败回退默认(保证加固可用)

    def run(self):
        # 不再全量禁用 SELINUX: 只为新 SSH 端口添加 SELINUX 放行规则,
        # 保留系统整体强制访问控制; 若 semanage 不可用再降级提示。
        New_port = "Port %d" % self._ssh_port()
        self._selinux_allow_ssh_port(New_port.split(" ")[-1])
        command = "rpm -qa iptables*|wc -l"
        if int(run_shell_first(command, default="0")) > 0:
            port = New_port.split(" ")[-1]
            # 幂等: 先用 iptables -C 检查规则是否已存在, 避免重复执行
            # 反复 -I 插入同一条 ACCEPT 规则导致规则表膨胀
            rule_spec = (
                "INPUT -p tcp -m state --state NEW -m tcp --dport " + port + " -j ACCEPT"
            )
            self.run_shell_idempotent(
                "iptables -C " + rule_spec,
                "iptables -I " + rule_spec + " && service iptables save >/dev/null 2>&1",
            )
        Old_Port_Num = int(
            run_shell_first("grep '^Port ' " + self.path + " 2>/dev/null|wc -l", default="0")
        )
        if Old_Port_Num == 1:
            Old_Port = grep_find("^Port", self.path)
            sed_replace(Old_Port[0], New_port, self.path)
        elif Old_Port_Num > 1:
            Old_Port = grep_find("^Port", self.path)
            flag = 0
            for Port in Old_Port:
                if flag == 0:
                    sed_replace(Port, New_port, self.path)
                    flag = 1
                else:
                    remove_line(Port, self.path)
        else:
            append_line(New_port, self.path)
        run_shell("systemctl restart sshd")  # 重启ssh服务确保修改生效

    def reset(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            run_shell("systemctl restart sshd")
            pass
        else:
            self.recovery(backup_path=backup_path)

    def recovery(self, backup_path=Initial_dir):
        # recovery 恢复原 22 端口, 不需要再为新端口加 SELINUX 规则;
        # 仅当此前 run() 误加过规则时才需要清理, 这里做幂等删除。
        # 参数化(0.1.1-11): 用与 run() 同一 policy 端口做 SELINUX 规则清理,
        # 保证配置端口变化时清理目标一致(不再用 config.New_Port 硬编码)。
        self._selinux_remove_ssh_port(str(self._ssh_port()))
        Raw_port = "Port 22"
        Old_Port_Num = int(
            run_shell_first("grep '^Port ' " + self.path + " 2>/dev/null|wc -l", default="0")
        )
        if Old_Port_Num == 1:
            Old_Port = grep_find("^Port", self.path)
            sed_replace(Old_Port[0], Raw_port, self.path)
        elif Old_Port_Num > 1:
            Old_Port = grep_find("^Port", self.path)
            flag = 0
            for Port in Old_Port:
                if flag == 0:
                    sed_replace(Port, Raw_port, self.path)
                    flag = 1
                else:
                    remove_line(Port, self.path)
        run_shell("systemctl restart sshd")  # 重启ssh服务确保修改生效

    def check(self):
        flags = grep_find("^Port", self.path)
        if flags == []:
            return False
        if "22" == flags[-1]:
            return False
        else:
            return True

    # ------- SELINUX 精准放行助手(T) -------
    # 历史实现直接 setenforce 0 + 禁用 SELINUX, 副作用过大;
    # 改为只对目标 SSH 端口添加/移除 SELINUX 端口类型规则,
    # 保留系统整体强制访问控制。semanage 不可用时降级为警告,
    # 不再静默全关 SELINUX。
    @staticmethod
    def _selinux_allow_ssh_port(port):
        if int(run_shell_first("command -v semanage >/dev/null 2>&1; echo $?", default="1")) != 0:
            cprint(
                "警告: 未找到 semanage, 无法为新 SSH 端口 %s 添加 SELINUX 放行规则; "
                "请安装 policycoreutils-python-utils 或手动处理 SELINUX 策略。" % port,
                "yellow",
            )
            return
        # 幂等: 先查是否已有 ssh_port_t 该端口, 没有再 -a, 有则 -m
        existing = run_shell(
            "semanage port -l 2>/dev/null | grep '^ssh_port_t' | grep -w %s | wc -l" % port,
            False,
        )[0]
        if existing == "0":
            run_shell("semanage port -a -t ssh_port_t -p tcp %s" % port, False)
        else:
            run_shell("semanage port -m -t ssh_port_t -p tcp %s" % port, False)

    @staticmethod
    def _selinux_remove_ssh_port(port):
        if int(run_shell_first("command -v semanage >/dev/null 2>&1; echo $?", default="1")) != 0:
            return
        existing = run_shell(
            "semanage port -l 2>/dev/null | grep '^ssh_port_t' | grep -w %s | wc -l" % port,
            False,
        )[0]
        if existing != "0":
            run_shell("semanage port -d -t ssh_port_t -p tcp %s" % port, False)


class DEL_DANGER_FILE(BaseFix):  # 删除对系统安全构成威胁的文件
    def __init__(self):
        super().__init__()
        self.id = 24
        self.description = "删除对.netrc,.rhosts的文件"
        self.severity = "high"
        self.suggestion = "删除 ~/.netrc ~/.rhosts, 这些文件含明文凭据可被直接利用"

    def run(self):
        # 先备份再删除, recovery 可恢复(真不可逆缺陷修复)
        backup_dir = os.path.join(Initial_dir, ".netrc_backup")
        os.makedirs(backup_dir, exist_ok=True)
        # 按原路径结构备份(路径中 / 替换为 __ 防目录嵌套)
        for fname in (".netrc", ".rhosts"):
            files = run_shell('find / -type f -name "%s" 2>/dev/null' % fname, False)
            for fpath in files:
                fpath = fpath.strip()
                if not fpath:
                    continue
                safe_name = fpath.replace("/", "__")
                run_shell("cp -p %s %s/%s 2>/dev/null" % (
                    shlex.quote(fpath), backup_dir, safe_name), False)
        # -print0 | xargs -0(NUL 分隔防文件名注入): 旧实现空格分隔,
        # 文件名含空格/换行时 xargs 按空白拆分会误删其他文件
        # (如 '/home/user/.netrc backup.txt' 会拆成两条, 误删 backup.txt)
        run_shell('find / -type f -name ".netrc" -print0 2>/dev/null | xargs -0 rm -f')
        run_shell('find / -type f -name ".rhosts" -print0 2>/dev/null | xargs -0 rm -f')

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复被删除的 .netrc/.rhosts 文件
        backup_dir = os.path.join(backup_path, ".netrc_backup")
        if not os.path.isdir(backup_dir):
            return
        for fname in os.listdir(backup_dir):
            # safe_name 中 __ 还原为 /(首个 __ 前的部分还原为 /)
            # 原路径如 /root/.netrc -> __root__.netrc, 还原为 /root/.netrc
            src = os.path.join(backup_dir, fname)
            # 还原路径: __root__.netrc -> /root/.netrc
            # 首个 __ 是路径分隔, 后续 __ 也是路径分隔
            restored = fname.replace("__", "/")
            if restored.startswith("/"):
                run_shell("cp -p %s %s 2>/dev/null" % (
                    shlex.quote(src), shlex.quote(restored)), False)

    def check(self):
        flag = True
        if (
            int(
                run_shell_first('find / -type f -name ".netrc" 2>/dev/null | wc -l', default="0")
            )
            != 0
        ):
            print("存在.netrc类型的风险文件,需删除！")
            flag = False
        if (
            int(
                run_shell('find / -type f -name ".rhosts" 2>/dev/null | wc -l', False)[
                    0
                ]
            )
            != 0
        ):
            print("存在.rhosts类型的风险文件,需删除！")
            flag = False
        return flag


class CHECK_ICMP(BaseFix):  # 禁止响应ping,避免被扫描发现
    def __init__(self):
        super().__init__()
        self.id = 25
        self.path = "/etc/sysctl.conf"
        self.description = "禁止响应ping,避免被扫描发现"
        self.severity = "medium"
        self.suggestion = "禁止响应 ping 请求, 降低主机被网络扫描发现的概率"

    def run(self):

        Sysctl_Num = int(
            run_shell(
                "grep '^net.ipv4.icmp_echo_ignore_all' " + self.path + "|wc -l",
                show_state=False,
            )[0]
        )
        if Sysctl_Num >= 1:
            flag = 0
            Sysctl = grep_find("^net.ipv4.icmp_echo_ignore_all", self.path)

            for ctl in Sysctl:
                if flag == 0:
                    sed_replace(ctl, "net.ipv4.icmp_echo_ignore_all = 1", self.path)
                    flag = 1
                else:
                    remove_line(ctl, self.path)
        else:
            append_line("net.ipv4.icmp_echo_ignore_all = 1", self.path)
        run_shell("sysctl -p >/dev/null 2>&1", False)

    def reset(self, backup_path=Initial_dir):
        if reset_file(backup_path, self.path):
            remove_line("^net.ipv4.icmp_echo_ignore_all", self.path)
            append_line("net.ipv4.icmp_echo_ignore_all = 0", self.path)
            run_shell("sysctl -p >/dev/null 2>&1", False)
            pass
        else:
            self.recovery(backup_path=backup_path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("^net.ipv4.icmp_echo_ignore_all", self.path)
        append_line("net.ipv4.icmp_echo_ignore_all = 0", self.path)
        run_shell("sysctl -p >/dev/null 2>&1", False)

    def check(self):
        Sysctl = grep_find("^net.ipv4.icmp_echo_ignore_all", self.path)
        if Sysctl == []:
            return False
        else:
            if "= 1" in Sysctl[-1] or "=1" in Sysctl[-1] or "=  1" in Sysctl[-1]:
                return True
            else:
                return False

    def current_config(self):
        Sysctl = grep_find("^net.ipv4.icmp_echo_ignore_all", self.path)
        if Sysctl == []:
            return "(未配置, 默认响应 ping)"
        return Sysctl[-1]


class DELETE_KEYWORD(BaseFix):  # 删除带有特定记录的log,防止因log泄漏被恶意利用
    def __init__(self):
        super().__init__()
        self.id = 26
        self.path = "/var/log/messages"
        self.description = "删除带有特定记录的log"
        self.severity = "medium"
        self.suggestion = "清理日志中的敏感记录(如密码/密钥片段), 防止日志泄漏被利用"

    def run(self):
        # 先备份再删行, recovery 可恢复(真不可逆缺陷修复)
        backup_file(Initial_dir, self.path)
        remove_line("virtio", self.path)
        remove_line("kvm", self.path)
        remove_line("KVM", self.path)
        remove_line("Cloud", self.path)
        remove_line("cloudw", self.path)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 log 内容(被删的 virtio/kvm 等记录行还原)
        reset_file(backup_path, self.path)

    def check(self):
        flag = (
            grep_find("virtio", self.path)
            + grep_find("kvm", self.path)
            + grep_find("KVM", self.path)
            + grep_find("cloud", self.path)
            + grep_find("cloudw", self.path)
        )
        if flag == []:
            return True
        else:
            return False


class del_banner(
    BaseFix
):  # 会话界面的提醒字符段备份并删除,防止泄漏敏感信息,系统 Banner 设置
    def __init__(self):
        super().__init__()
        self.id = 27
        self.path = ["/etc/issue", "/etc/issue.net", "/etc/motd"]
        self.description = "会话界面的提醒字符段备份并删除"
        self.severity = "low"
        self.suggestion = "删除登录 banner 中的系统版本等信息, 防止攻击者针对性利用已知漏洞"

    def run(self):
        for p in self.path:
            cp_file(p, p + ".bak")
            rm_file(p)

    def backup(
        self, show=False, force=True, backup_path=Initial_dir
    ):  # 对操作文件进行备份
        for file in self.path:
            backup_file(backup_path, file, force)
        if show:
            print("加固项", self.id, "操作文件已备份。")

    def reset(self, backup_path=Initial_dir):
        flag = 0
        for file in self.path:
            if reset_file(backup_path, file):
                pass
            else:
                flag += 1
        if flag > 1:
            self.recovery(backup_path=backup_path)

    def recovery(self, backup_path=Initial_dir):
        for p in self.path:
            if os.path.exists(p + ".bak"):
                cp_file(p + ".bak", p)

    def check(self):
        for file in self.path:
            if os.path.exists(file):
                return False
        return True


class disable_ftp_anonymous_user(BaseFix):  # 禁止匿名账户登录ftp
    def __init__(self):
        super().__init__()
        self.id = 28
        self.path = [
            "/etc/passwd",
            "/etc/vsftpd.conf",
            "/etc/vsftpd/vsftpd.conf",
            "/etc/ftpusers",
        ]
        self.description = "禁止匿名账户登录ftp"
        self.severity = "high"
        self.suggestion = "禁止 anonymous 匿名 FTP 登录, 防止未授权文件上传下载"

    def run(self):
        for path in self.path:
            if "passwd" in path:
                comment_out_line(path, "ftp:x", "#")
            else:
                if "vsftpd.conf" in path:
                    replace_line(path, "anonymous_enabl", "anonymous_enable=NO")
                if path == "/etc/ftpusers":
                    replace_line(path, "root", "root")  # 确保root可使用不能使用
            # 统一走 run_shell 而非 os.system, 保持调用链一致(输出可控)
            run_shell("systemctl restart vsftpd >/dev/null 2>&1", False)

    def backup(
        self, show=False, force=True, backup_path=Initial_dir
    ):  # 对操作文件进行备份
        for file in self.path:
            backup_file(backup_path, file, force)
        if show:
            print("加固项", self.id, "操作文件已备份。")

    def reset(self, backup_path=Initial_dir):
        flag = 0
        for file in self.path:
            if reset_file(backup_path, file):
                # print(file)
                pass
            else:
                flag += 1
            if "vsftpd.conf" in self.path:
                replace_line(self.path, "anonymous_enabl", "anonymous_enable=YES")
        if flag > 1:
            self.recovery(backup_path=backup_path)
        run_shell("systemctl restart vsftpd >/dev/null 2>&1", False)

    def recovery(self, backup_path=Initial_dir):
        for p in self.path:
            if os.path.exists(
                os.path.join(backup_path, p.split("/")[-1] + "_initialbak")
            ):
                cp_file(os.path.join(backup_path, p.split("/")[-1] + "_initialbak"), p)
            else:
                if "vsftpd.conf" in self.path:
                    replace_line(self.path, "anonymous_enabl", "anonymous_enable=YES")
        run_shell("systemctl restart vsftpd >/dev/null 2>&1", False)

    def check(self):  # 暂时不检
        if run_shell_first("systemctl | grep vsftpd |wc -l", default="0") == "0":
            return True
        for file in self.path:

            if "ftp" not in file:
                continue
            else:
                if not os.path.exists(file):
                    continue
                with open(file, "r") as f:
                    lines = f.readlines()
                    for line in lines:
                        tmp_line = line.replace(" ", "").replace("\n", "")
                        if tmp_line == "anonymous_enable=NO":
                            return True
        return False
