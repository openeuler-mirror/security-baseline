"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 账户加固相关项,编号从1开始

# path
import os.path
from do_shell import run_shell, run_shell_first
from base_function import (
    split_file_by_line,
    grep_find,
    sed_replace,
    append_line,
    remove_line,
)
from base_function import cp_file, rm_file, backup_file, reset_file, BaseFix, safe_print
from base_function import comment_out_line, replace_line, check_file_permission
from config import fixed_config

config = fixed_config()
Initial_dir = config.Initial_dir


class CHECK_EMPTY_PASS(BaseFix):
    def __init__(self):
        super().__init__()
        self.id = 1
        self.config = fixed_config()
        self.path = "/etc/shadow"
        self.description = "空口令账户检查"
        self.severity = "high"
        self.suggestion = "为空口令账户设置强密码或禁用该账户; 排查是否有人利用空口令登录"

    def run(self):  # 空口令账户检查
        # 先备份 shadow, recovery 可恢复原始口令字段(真不可逆缺陷修复)
        backup_file(Initial_dir, self.path)
        New_Pass = self.config.UserPass  #'"1230"'
        Empty_Users = split_file_by_line(
            self.path, ":", "", 1, 0
        )  # Empty_User=(`awk -F ":" '( $2 == "" ) { print $1 }' /etc/shadow`)
        for Empty_User in Empty_Users:
            command = 'echo "' + Empty_User + ":" + New_Pass + '" | chpasswd'
            run_shell(command, False)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 shadow(被设密码的空口令账户回到加固前状态)
        reset_file(backup_path, self.path)

    def reset(self, backup_path=Initial_dir):
        reset_file(backup_path, self.path)

    def check(self):
        Empty_Users = split_file_by_line(self.path, ":", "", 1, 0)
        flag = True
        if Empty_Users != []:
            flag = False
            for Empty_User in Empty_Users:
                safe_print("存在密码为空账户: ", Empty_User)
        return flag

    def current_config(self):
        Empty_Users = split_file_by_line(self.path, ":", "", 1, 0)
        if Empty_Users == []:
            return "无空口令账户"
        return "存在空口令账户: " + ",".join(Empty_Users)


class LOCKING_INVAILD_USER(BaseFix):  # 锁定无效账号
    def __init__(self):
        super().__init__()
        self.id = 2
        self.config = fixed_config()
        self.description = "无效账户锁定"
        self.severity = "medium"
        self.suggestion = "锁定 listen/gdm/webservd/nobody 等无效账户, 防止被用作后门"

    def run(self):
        # 记录初始状态: useradd 文件备份 + 各 Lock_user 锁定状态
        # (修复硬编码 INACTIVE=-1/无条件解锁回滚: 初始已加固态被破坏)
        import json
        state_file = os.path.join(Initial_dir, "lock_user_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        backup_file(Initial_dir, "/etc/default/useradd")
        Lock_users = self.config.Lock_users
        lock_state = {}
        for Lock_user in Lock_users:
            command = "passwd -S " + Lock_user + " 2>/dev/null"
            out = run_shell(command, False)
            if out:
                lock_state[Lock_user] = out[0].split(" ")[1]  # LK/PS/NP
        # 原子写: 锁定初始状态是 recovery 还原依据, 损坏会导致回滚状态错误
        from file_utils import atomic_json_dump
        atomic_json_dump(lock_state, state_file)
        for Lock_user in Lock_users:
            command = "id " + Lock_user + " 2>/dev/null | wc -l"
            num = run_shell_first(command, default="0")
            if num == "1" or num == 1:
                command = "passwd -l " + Lock_user + " &>/dev/null"
                run_shell(command, False)
        flags = grep_find("^INACTIVE", "/etc/default/useradd")
        if flags:
            sed_replace(flags[0], "INACTIVE=0", "/etc/default/useradd")
        else:
            append_line("INACTIVE=0", "/etc/default/useradd")

    def recovery(self, backup_path=""):  # 对锁定的账户予以解封
        # 1. useradd 文件从备份恢复(初始 INACTIVE 值精确还原)
        reset_file(backup_path or Initial_dir, "/etc/default/useradd")
        # 2. 各 Lock_user 按记录的初始锁定状态还原(初始 LK 保持锁,
        #    初始 PS 解锁; 修复无条件解锁导致已锁定账户被解开)
        import json
        state_file = os.path.join(backup_path or Initial_dir, "lock_user_state.json")
        if not os.path.exists(state_file):
            return
        try:
            with open(state_file, encoding="utf-8") as f:
                lock_state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            # 状态文件损坏: 跳过锁定状态还原, 避免崩掉整个 recovery
            return
        for Lock_user, init_status in lock_state.items():
            command = "id " + Lock_user + " 2>/dev/null | wc -l"
            num = run_shell_first(command, default="0")
            if num == "1" or num == 1:
                if init_status == "LK":
                    run_shell("passwd -l " + Lock_user + " &>/dev/null", False)
                else:
                    run_shell("passwd -u " + Lock_user + " &>/dev/null", False)
        run_shell("rm -f " + state_file, False)

    def check(self):
        Lock_users = self.config.Lock_users
        flag = True
        for Lock_user in Lock_users:
            command = "passwd -S " + Lock_user + " 2>/dev/null"
            num = run_shell(command, False)

            if num != []:
                num = num[0].split(" ")[1]
                if num != "LK":
                    return False
        # 原实现 grep_find(...)[0] 对空列表直接 IndexError,
        # 后面的 if flags == [] 成为永远走不到的死代码。
        flags = grep_find("^INACTIVE", "/etc/default/useradd")
        if flags == []:
            # useradd 未配置 INACTIVE, 视为不满足基线(默认不过期锁定)
            return False
        if flags[0].split("=")[-1] != "0":
            return False
        return flag


class CHECK_UID_ZERO(BaseFix):  # 检测UID权限为0的账户,并删除
    def __init__(self):
        super().__init__()
        self.id = 3
        self.path = "/etc/passwd"
        self.description = "UID权限为0的非root账户处置"
        self.severity = "high"
        self.suggestion = "删除或降权 UID=0 的非 root 账户, 该账户拥有与 root 等同权限, 属严重后门"

    def run(self):
        # 先备份 passwd, recovery 可恢复被删的 UID0 账户(真不可逆缺陷修复)
        backup_file(Initial_dir, self.path)
        UidZeroUser = split_file_by_line("/etc/passwd", ":", "0", 2, 0)

        if len(UidZeroUser) != 1 and UidZeroUser != ["root"]:
            for ZeroUser in UidZeroUser:
                if ZeroUser != "root":
                    command = "userdel -f " + ZeroUser + " 2>/dev/null"
                    run_shell(command, False)

        UidZeroUser = split_file_by_line("/etc/passwd", ":", "0", 2, 0)
        if UidZeroUser != []:
            for ZeroUser in UidZeroUser:
                if ZeroUser == "root":
                    continue
                if not os.path.exists(os.path.join("/home/", ZeroUser)):
                    os.mkdir(os.path.join("/home/", ZeroUser))
                    run_shell(
                        "chown -R " + ZeroUser + " " + os.path.join("/home/", ZeroUser)
                    )
                    run_shell("chmod 700 " + os.path.join("/home/", ZeroUser))

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复 passwd(被删的 UID0 非 root 账户还原;
        # 注意: userdel 同时删了 home 目录的无法恢复, 仅 passwd 条目还原)
        reset_file(backup_path, self.path)

    def check(self):
        UidZeroUser = split_file_by_line("/etc/passwd", ":", "0", 2, 0)
        flag = True
        if len(UidZeroUser) != 1 and UidZeroUser != ["root"]:
            flag = False
            for ZeroUser in UidZeroUser:
                if ZeroUser != "root":
                    safe_print("存在非root账户管理员: ", ZeroUser)
        return flag


class REBUILD_FILE(
    BaseFix
):  # 修改密码相关限制,1.密码最长有效天数,2.密码最小长度,3.密码最短有效期,4.密码有效期结束前七天提醒修改
    def __init__(self):
        super().__init__()
        self.id = 4
        self.path = "/etc/login.defs"
        self.description = "用户密码长度和有效期相关设定"
        self.severity = "medium"
        # 参数化(0.1.1-11): 密码 4 参数从 policy password.* 读取(代码默认值兜底),
        # run/check/suggestion 统一用同一组参数(配置不一致时按配置执行与判定)
        p = self._passwd_policy()
        self.suggestion = ("设置密码有效期 %d 天/最小长度 %d/最短修改间隔 %d 天/提前 %d 天提醒"
                           % (p["max_days"], p["min_length"], p["min_days"], p["warn_age"]))

    @staticmethod
    def _passwd_policy():
        """读取密码策略 4 参数(policy password.*, 类型守卫 + 范围钳制 + 默认兜底)。
        返回 {max_days, min_length, min_days, warn_age}。"""
        defaults = {"max_days": 90, "min_length": 8, "min_days": 1, "warn_age": 7}
        ranges = {"max_days": (30, 365), "min_length": (6, 32),
                  "min_days": (0, 30), "warn_age": (1, 30)}
        result = dict(defaults)
        try:
            from policy_config import get_policy
            for key in result:
                val = get_policy("password.%s" % key, defaults[key])
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    continue  # 非法类型用默认
                lo, hi = ranges[key]
                result[key] = max(lo, min(int(val), hi))
        except Exception:
            pass  # policy 读取失败全用默认(保证加固可用)
        return result

    def run(self):
        p = self._passwd_policy()
        for key, val in (("PASS_MAX_DAYS", p["max_days"]), ("PASS_MIN_LEN", p["min_length"]),
                         ("PASS_MIN_DAYS", p["min_days"]), ("PASS_WARN_AGE", p["warn_age"])):
            new_line = "%s\t%s" % (key, val)
            if grep_find("^" + key, self.path) != []:
                sed_replace(grep_find("^" + key, self.path)[0], new_line, self.path)
            else:
                append_line(new_line, self.path)

    def recovery(self, backup_path=Initial_dir):
        if grep_find("^PASS_MAX_DAYS", self.path) != []:
            sed_replace(
                grep_find("^PASS_MAX_DAYS", self.path)[0],
                "PASS_MAX_DAYS	99999",
                self.path,
            )
        else:
            append_line("PASS_MAX_DAYS	99999", self.path)
        if grep_find("^PASS_MIN_LEN", self.path) != []:
            sed_replace(
                grep_find("^PASS_MIN_LEN", self.path)[0], "PASS_MIN_LEN	   8", self.path
            )
        else:
            append_line("PASS_MIN_LEN	   8", self.path)
        if grep_find("^PASS_MIN_DAYS", self.path) != []:
            sed_replace(
                grep_find("^PASS_MIN_DAYS", self.path)[0], "PASS_MIN_DAYS	0", self.path
            )
        else:
            append_line("PASS_MIN_DAYS	0", self.path)
        if grep_find("^PASS_WARN_AGE", self.path) != []:
            sed_replace(
                grep_find("^PASS_WARN_AGE", self.path)[0], "PASS_WARN_AGE	7", self.path
            )
        else:
            append_line("PASS_WARN_AGE	7", self.path)

    def check(self):
        # 参数化(0.1.1-11): 判定阈值从 policy password.* 读取(与 run() 同一组参数),
        # 系统当前值达到目标基线即通过; 配置不一致时按配置判定
        p = self._passwd_policy()

        def _get(key, default):
            """解析 login.defs 某键的数值(tab/空格分隔均兼容, 解析失败用 default)。"""
            try:
                line = grep_find("^" + key, self.path)[0]
                # split() 无参自动按任意空白分(tab/空格/多个), 取最后一个字段
                return int(line.split()[-1])
            except (IndexError, ValueError):
                return default

        cur_max = _get("PASS_MAX_DAYS", 99999)
        cur_len = _get("PASS_MIN_LEN", 1)
        cur_min = _get("PASS_MIN_DAYS", 0)
        cur_warn = _get("PASS_WARN_AGE", 7)
        safe_print("密码有效期：", cur_max, "(目标≤%d)" % p["max_days"])
        safe_print("密码最短长度：", cur_len, "(目标≥%d)" % p["min_length"])
        safe_print("密码最短修改频率：", cur_min, "(目标≥%d)" % p["min_days"])
        safe_print("密码过期提醒天数：", cur_warn, "(目标≥%d)" % p["warn_age"])
        # 判定: max_days 越小越严(当前>目标不通过); 其余越大越严(当前<目标不通过)
        # 修正原 check 缺陷: 原 min_days>1 判不通过方向反(min_days 越大越严格,
        # 正确应为 min_days<目标 不通过, 如 min_days=0 不限制才不安全)
        if (
            cur_max > p["max_days"]
            or cur_len < p["min_length"]
            or cur_min < p["min_days"]
            or cur_warn < p["warn_age"]
        ):
            return False
        return True

    def current_config(self):
        def _get(key, default):
            try:
                return grep_find("^" + key, self.path)[0].split()[-1]
            except (IndexError, ValueError):
                return str(default)
        return (
            "PASS_MAX_DAYS=%s, PASS_MIN_LEN=%s, PASS_MIN_DAYS=%s, PASS_WARN_AGE=%s"
            % (
                _get("PASS_MAX_DAYS", 99999),
                _get("PASS_MIN_LEN", 1),
                _get("PASS_MIN_DAYS", 0),
                _get("PASS_WARN_AGE", 7),
            )
        )


class SET_CRACK(
    BaseFix
):  # 设置密码组成限制(参数化: 复杂度类别数/difok 从 policy password.* 读取)
    def __init__(self):
        super().__init__()
        self.id = 5
        self.path = "/etc/pam.d/system-auth"
        self.description = "用户密码组成相关设定"
        self.severity = "medium"
        # 参数化(0.1.1-11): 复杂度 2 参数从 policy password.min_class/difok 读取,
        # run/check/suggestion 统一用同一组参数(配置不一致时按配置执行与判定)
        p = self._crack_policy()
        self.suggestion = ("启用密码复杂度: 强制 %d 类字符组合 + 新旧密码至少 %d 位不同"
                           % (p["min_class"], p["difok"]))

    @staticmethod
    def _crack_policy():
        """读取密码复杂度参数(policy password.min_class/difok, 类型守卫 + 范围钳制 + 默认兜底)。
        返回 {min_class, difok}。min_class: 4=四类全要/3=不强制特殊/2=再不强制数字/1=仅大小写。"""
        result = {"min_class": 4, "difok": 3}
        try:
            from policy_config import get_policy
            for key, (lo, hi) in (("min_class", (1, 4)), ("difok", (1, 10))):
                val = get_policy("password.%s" % key, result[key])
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    continue
                result[key] = max(lo, min(int(val), hi))
        except Exception:
            pass  # policy 读取失败全用默认(保证加固可用)
        return result

    @staticmethod
    def _build_crack_line(p):
        """按复杂度参数构造 pam_pwquality 配置行(查表法, 消除分支冗余)。
        credit=-1 表示该类至少出现 1 个; min_class 控制强制类别数:
          4: dcredit+lcredit+ucredit+ocredit 全强制(四类全要)
          3: 去 ocredit(大小写+数字, 特殊字符可选)
          2: 去 dcredit+ocredit(仅大小写, 数字/特殊可选)
          1: 无 credit 强制(仅 difok 约束新旧差异)
        排序固定(difok 在前, credit 按 d/l/u/o 顺序, 与历史配置格式一致
        便于 check 精确匹配; min_class=4 必须与原硬编码行完全一致)。"""
        credit_table = {
            4: ["dcredit=-1", "lcredit=-1", "ucredit=-1", "ocredit=-1"],
            3: ["dcredit=-1", "lcredit=-1", "ucredit=-1"],
            2: ["lcredit=-1", "ucredit=-1"],
            1: [],
        }
        credits = credit_table.get(p["min_class"], credit_table[4])
        line = "password    requisite     pam_pwquality.so difok=%d" % p["difok"]
        if credits:
            line += " " + " ".join(credits)
        return line

    def run(self):
        # 先备份 system-auth, recovery 恢复原始行(而非删除,
        # 避免初始已有自定义复杂度配置时被删行导致状态不一致)
        backup_file(Initial_dir, self.path)
        p = self._crack_policy()
        target = self._build_crack_line(p)  # run 时重读 policy(支持热更新)
        flag = grep_find("^password    requisite     pam_pwquality.so", self.path)
        if flag != []:  # 若检测到满足的行,直接替换后取值即可
            sed_replace(flag[0], target, self.path)  # 核实credit
        else:  # 若检测不到,则添加需求的行
            append_line(target, self.path)

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 system-auth 内容(初始有行则恢复该行原参数,
        # 初始无行则回到无行状态; 比 remove_line 更精确)
        reset_file(backup_path, self.path)

    def check(self):
        # 参数化判定: 目标行从 policy 构造(与 run() 同一组参数), 系统含该行即通过
        p = self._crack_policy()
        target = self._build_crack_line(p)
        flag = True
        if grep_find("^" + target, self.path) == []:
            flag = False
        return flag


class LOGIN_USER_FALSE(
    BaseFix
):  # 设定密码输入错误锁定账户(参数化: 次数/锁定时长从 policy login_lock.* 读取)
    def __init__(self):
        super().__init__()
        self.id = 6
        self.path = "/etc/pam.d/system-auth"
        self.description = "密码输入错误锁定账户的设定"
        self.severity = "medium"
        # 参数化(0.1.1-11): 锁定参数从 policy login_lock.* 读取(代码默认值兜底),
        # run/check/suggestion 统一用同一组参数, 消除原 suggestion(5次/10分钟)/
        # 硬编码(deny=3/180)/policy(5/600) 三方不一致问题
        p = self._lock_policy()
        self.line = self._build_line(p)
        root_hint = "(root 同样锁定 %ds)" % p["root_unlock_time"] if p["even_deny_root"] else "(root 不受限)"
        self.suggestion = ("启用失败锁定: 连续输错 %d 次锁定 %d 秒 %s, 防暴力破解"
                           % (p["deny"], p["unlock_time"], root_hint))

    @staticmethod
    def _lock_policy():
        """读取登录锁定参数(policy login_lock.*, 类型守卫 + 范围钳制 + 默认兜底)。
        返回 {deny, unlock_time, even_deny_root, root_unlock_time}。"""
        result = {"deny": 5, "unlock_time": 600,
                  "even_deny_root": True, "root_unlock_time": 300}
        try:
            from policy_config import get_policy
            for key, (lo, hi) in (("deny", (3, 10)), ("unlock_time", (60, 3600)),
                                   ("root_unlock_time", (60, 3600))):
                val = get_policy("login_lock.%s" % key, result[key])
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    continue
                result[key] = max(lo, min(int(val), hi))
            edr = get_policy("login_lock.even_deny_root", True)
            if isinstance(edr, bool):
                result["even_deny_root"] = edr
        except Exception:
            pass  # policy 读取失败全用默认(保证加固可用)
        return result

    @staticmethod
    def _build_line(p):
        """按锁定参数构造 pam_faillock 配置行(even_deny_root 控制是否加 root 限制)。"""
        base = ("auth        required      pam_faillock.so preauth audit deny=%d "
                "unlock_time=%d" % (p["deny"], p["unlock_time"]))
        if p["even_deny_root"]:
            base += " even_deny_root root_unlock_time=%d" % p["root_unlock_time"]
        return base

    def run(self):
        p = self._lock_policy()
        self.line = self._build_line(p)  # run 时重读 policy(支持热更新)
        flag = grep_find("^auth        required      pam_faillock.so", self.path)
        if flag != []:  # 若检测到满足的行,直接替换后取值即可
            sed_replace(flag[0], self.line, self.path)  # 核实credit
        else:  # 若检测不到,则添加需求的行
            append_line(self.line, self.path)

    def recovery(self, backup_path=Initial_dir):
        flag = grep_find("^auth        required      pam_faillock.so", self.path)
        if flag != []:  # 若检测到满足的行,直接替换后取值即可
            sed_replace(
                flag[0],
                "auth        required      pam_faillock.so preauth audit deny=6  unlock_time=180 even_deny_root root_unlock_time=300",
                self.path,
            )  # 核实credit
        else:  # 若检测不到,则添加需求的行
            append_line(
                "auth        required      pam_faillock.so preauth audit deny=6 unlock_time=180 even_deny_root root_unlock_time=300",
                self.path,
            )

    def check(self):
        # 参数化(0.1.1-11): 判定目标行从 policy login_lock.* 构造(与 run() 同一组
        # 参数), 配置不一致时按配置判定; 系统含该行即通过
        p = self._lock_policy()
        target = self._build_line(p)
        flag = True
        if grep_find("^" + target, self.path) == []:
            flag = False
        return flag


class REBUILD_UMASK(
    BaseFix
):  # 设置umask(默认027),表示默认创建新文件权限收紧,防其他用户读取敏感文件
    def __init__(self):
        super().__init__()
        self.id = 7
        self.path = "/etc/profile"
        self.description = "umask设置用户文件权限"
        self.severity = "low"
        # 参数化(0.1.1-11): umask 值从 policy session.umask 读取(默认 027),
        # run/check/suggestion 统一用同一参数(配置不一致时按配置执行与判定)
        um = self._umask()
        self.suggestion = ("设置 umask %s, 收紧新文件默认权限, 防止敏感文件被其他用户读取" % um)

    @staticmethod
    def _umask():
        """读取 umask 值(policy session.umask, 默认 027)。
        格式校验: 3~4 位八进制数字字符串(如 022/027/077/0027), 非法回退 027。"""
        try:
            from policy_config import get_policy
            val = get_policy("session.umask", "027")
            s = str(val).strip()
            if s and all(c in "01234567" for c in s) and 3 <= len(s) <= 4:
                return s
            return "027"
        except Exception:
            return "027"  # policy 读取失败回退默认(保证加固可用)

    def run(self):
        # run 时重读 policy(支持热更新), grep ^umask -> 有则替换/无则追加 -> source 生效
        self.apply_line_setting("^umask", "umask %s" % self._umask(),
                                restart="source " + self.path)

    def recovery(self, backup_path=Initial_dir):
        # 恢复为默认 umask 022, 与 run() 镜像, 仅目标值不同
        self.apply_line_setting("^umask", "umask 022", restart="source " + self.path)

    def check(self):
        umasks = grep_find("^umask", self.path)
        flag = False
        if umasks != [] and self._umask() in umasks[-1]:
            flag = True
        return flag

    def current_config(self):
        umasks = grep_find("^umask", self.path)
        if umasks == []:
            return "(未配置 umask)"
        return umasks[-1]


class CHECK_USER_FILE(BaseFix):  # 修改与账户信息相关的文件权限,防止被恶意复制篡改
    def __init__(self):
        super().__init__()
        self.id = 8
        self.description = "重要用户信息文件权限"
        self.severity = "medium"
        self.suggestion = "收紧 /etc/passwd /etc/shadow /etc/group 权限, 防止被恶意复制篡改"

    def run(self):
        commands = [
            "chmod 600 /etc/shadow",
            "chmod 644 /etc/group",
            "chmod 644 /etc/passwd",
        ]
        for command in commands:
            run_shell(command)

    def recovery(self, backup_path=Initial_dir):  # 不设置修复项目
        commands = [
            "chmod 600 /etc/shadow",
            "chmod 644 /etc/group",
            "chmod 644 /etc/passwd",
        ]
        for command in commands:
            run_shell(command)

    def check(self):
        commands = ["/etc/shadow 600", "/etc/group 644", "/etc/passwd 644"]
        for file_mode in commands:
            if not check_file_permission(
                file_path=file_mode.split(" ")[0], mode_code=file_mode.split(" ")[1]
            ):
                return False
        return True


class CHECK_ROOTDIR(BaseFix):  # 检查rootdir相关权限
    def __init__(self):
        super().__init__()
        self.id = 9
        self.description = "rootdir权限设定"
        self.severity = "low"
        self.suggestion = "收紧 root 家目录权限为 700, 防止其他用户窥探 root 文件"

    def run(self):
        commands = [
            "chown root:root /root",
            "chmod 700 /root",
        ]  # 修复/root目录的归属,设置/root目录权限到root可用
        for command in commands:
            run_shell(command)

    def recovery(self, backup_path=Initial_dir):
        commands = ["chown root:root /root", "chmod 550 /root"]
        for command in commands:
            run_shell(command)

    def check(self):
        self.run()
        return True


class LOGIN_TMOUT(BaseFix):  # 设置登录无操作中断会话时间
    def __init__(self):
        super().__init__()
        self.id = 10
        self.path = "/etc/profile"
        self.description = "用户会话无操作时长中断设定"
        self.severity = "low"
        # 参数化(0.1.1-11): 超时秒数从 policy session.tmout 读取(默认 300),
        # check/run/suggestion 统一用同一参数(配置不一致时按配置执行与判定)
        tmout = self._tmout()
        self.suggestion = "设置会话 %ds 无操作自动断开, 防止无人值守终端被滥用" % tmout

    @staticmethod
    def _tmout():
        """读取会话超时秒数(policy session.tmout, 默认 300, 范围 60~3600)。"""
        try:
            from policy_config import get_policy
            val = get_policy("session.tmout", 300)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return 300
            return max(60, min(int(val), 3600))
        except Exception:
            return 300  # policy 读取失败回退默认(保证加固可用)

    def run(self):
        tmout = self._tmout()
        # 声明式助手: 先删旧 TMOUT 行(两种写法), 再追加 export TMOUT=<配置值>
        self.remove_line_setting(["^TMOUT", "^export TMOUT"])
        self.apply_line_setting("^export TMOUT", "export TMOUT=%d" % tmout,
                                restart="source " + self.path)

    def recovery(self, backup_path=Initial_dir):
        # 恢复: 只删 TMOUT 行不追加, 回到系统默认(无超时)
        self.remove_line_setting(["^TMOUT", "^export TMOUT"],
                                 restart="source " + self.path)

    def check(self, backup_path=Initial_dir):
        tmout = self._tmout()
        tmouts = grep_find("TMOUT=", self.path)
        flag = False
        target = str(tmout)
        for tm in tmouts:
            if tm[0] == "#":
                continue
            # 精确匹配目标值(避免 300 误匹配 3000/30)
            if ("=" + target) in tm and (target + "0") not in tm:
                flag = True
        return flag

    def current_config(self):
        tmouts = grep_find("^export TMOUT|^TMOUT", self.path)
        active = [t for t in tmouts if not t.startswith("#")]
        if not active:
            return "(未配置会话超时)"
        return active[-1]


class SYSLOG(BaseFix):  # 配置系统日志到路径
    def __init__(self):
        super().__init__()
        self.id = 11
        self.path = "/etc/rsyslog.conf"
        self.description = "本地系统日志设定"
        self.severity = "low"
        self.suggestion = "配置本地日志分级存储(messages/cron/secure), 便于审计与追溯"

    def run(self):
        # 先备份 rsyslog.conf, recovery 恢复原始行内容
        # (修复注释化回滚: 初始有效行被注释后 check=False 不一致)
        backup_file(Initial_dir, self.path)
        try:
            sed_replace(
                grep_find("^*.err;kern.debug;daemon.notice", self.path)[0],
                "*.err;kern.debug;daemon.notice;        /var/log/messages",
                self.path,
            )
        except (IndexError, ValueError):
            append_line(
                "*.err;kern.debug;daemon.notice;        /var/log/messages", self.path
            )
        try:
            sed_replace(
                grep_find("^cron.*", self.path)[0],
                "cron.*                                 /var/log/cron",
                self.path,
            )
        except (IndexError, ValueError):
            append_line(
                "cron.*                                 /var/log/cron", self.path
            )
        try:
            sed_replace(
                grep_find("^authpriv.*", self.path)[0],
                "authpriv.*                             /var/log/secure",
                self.path,
            )
        except (IndexError, ValueError):
            append_line(
                "authpriv.*                             /var/log/secure", self.path
            )
        run_shell("systemctl restart rsyslog")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 rsyslog.conf 内容(初始有效行恢复有效行,
        # 初始无行回到无行; 比注释化更精确)
        reset_file(backup_path, self.path)
        run_shell("systemctl restart rsyslog")  # 生效设置

    def check(self, backup_path=Initial_dir):
        log1 = grep_find("^*.err;kern.debug;daemon.notice", self.path)
        log2 = grep_find("^cron.*", self.path)
        log3 = grep_find("^authpriv.*", self.path)
        if log1 == [] or log2 == [] or log3 == []:
            return False
        if log1 != [] and "/var/log/messages" not in log1[0]:
            return False
        if log2 != [] and "/var/log/cron" not in log2[0]:
            return False
        if log3 != [] and "/var/log/secure" not in log3[0]:
            return False
        return True


class RSYSLOG(BaseFix):  # 设置远程log的存放
    def __init__(self):
        super().__init__()
        self.id = 12
        self.path = "/etc/rsyslog.conf"
        self.description = "远程日志设定"
        self.severity = "low"
        self.suggestion = "配置远程日志服务器, 防止本地日志被攻击者删除掩盖痕迹"

    def run(self):
        # 备份供 recovery 恢复原始远程日志配置(初始已有转发行时,
        # 删行式回滚会把初始行也删掉导致不一致)
        backup_file(Initial_dir, self.path)
        remove_line("@192.168.0.1", self.path)
        append_line("*.*    @192.168.0.1", self.path)
        run_shell("systemctl restart rsyslog")

    def recovery(self, backup_path=Initial_dir):
        # 从备份恢复原始 rsyslog.conf(初始有转发行恢复该行,
        # 初始无则回到无行状态, 比 remove_line 更精确)
        reset_file(backup_path, self.path)
        run_shell("systemctl restart rsyslog")

    def check(self):
        # 修复严重 bug: 原实现 check() 直接调用 self.run(),
        # 导致只读检测模式每次都在真实执行加固(改 rsyslog.conf
        # 并重启 rsyslog), 且恒返回 True 让该项永远显示"满足"。
        # 改为纯读检测: 存在生效的远程日志转发行即满足。
        flags = grep_find(r"^\*\.\*", self.path)
        for flag in flags:
            if flag.startswith("#"):
                continue
            if "@" in flag:
                return True
        return False

    def current_config(self):
        flags = grep_find(r"^\*\.\*", self.path)
        active = [f for f in flags if not f.startswith("#")]
        if not active:
            return "(未配置远程日志转发)"
        return active[-1]


class ADD_SECURE(BaseFix):  # 添加安全账户,用于系统安全管理
    def __init__(self):
        super().__init__()
        self.id = 13
        self.path = "/etc/sudoers"
        self.config = fixed_config()
        self.description = "添加用于安全管理的账户"
        self.severity = "high"
        self.suggestion = "创建独立安全管理账户并授权 sudo, 避免日常直接用 root 操作"

    def run(self):
        UserName = self.config.UserName
        UserPass = self.config.UserPass
        # 用户名白名单校验(防御纵深): UserName 拼接 useradd/passwd/rm -rf /home/
        # 等 root 级命令, 若未来引入配置覆盖传入恶意值(如含空格/分号/..)即命令注入;
        # POSIX 用户名规范: 小写字母开头, 仅小写字母数字下划线连字符, ≤32 字符
        if not UserName or len(UserName) > 32 or not UserName[0].islower() \
                or not all(c.islower() or c.isdigit() or c in "_-" for c in UserName):
            raise ValueError("非法安全账户名: %r (需小写字母开头, 仅含 a-z0-9_-, ≤32 字符)" % UserName)
        # 记录初始状态(账户是否已存在) + 备份 sudoers,
        # recovery 精确还原(初始已有账户被 userdel 后回滚不一致)
        import json
        state_file = os.path.join(Initial_dir, "add_secure_state.json")
        os.makedirs(Initial_dir, exist_ok=True)
        backup_file(Initial_dir, self.path)
        SecureNum = int(run_shell_first("id " + UserName + " 2>/dev/null|wc -l", default="0"))
        # 原子写: 账户初始存在状态是 recovery 精确还原依据, 损坏会导致回滚不一致
        from file_utils import atomic_json_dump
        atomic_json_dump({"user_existed": SecureNum == 1, "username": UserName}, state_file)
        if SecureNum != 1:
            run_shell("useradd " + UserName)
        # 无论账户是否新建, 都统一重置密码确保符合基线预期
        command = (
            "echo " + UserPass + " | passwd --stdin " + UserName + " &>/dev/null"
        )
        run_shell(command)
        # 添加安全账户到sudoer组,基于安全账户sudo权限
        SD_Z = UserName + "    ALL=(ALL)    NOPASSWD: ALL"
        remove_line(SD_Z, self.path)
        append_line(SD_Z, self.path)
        # 给安全账户ssh权限
        command = (
            "mkdir -p /home/"
            + UserName
            + "/.ssh/ &&  chmod 700 /home/"
            + UserName
            + "/.ssh/"
        )
        run_shell(command)
        if not os.path.exists(
            "/home/" + UserName + "/.ssh/authorized_keys"
        ) and os.path.exists("/root/.ssh/authorized_keys"):
            cp_file(
                "/root/.ssh/authorized_keys",
                "/home/" + UserName + "/.ssh/authorized_keys",
                False,
            )
            command = (
                "chmod 644 /home/"
                + UserName
                + "/.ssh/authorized_keys && chown "
                + UserName
                + "."
                + UserName
                + " /home/"
                + UserName
                + "/.ssh/authorized_keys"
            )
            run_shell(command, False)
        # 安全基线不应把 root 的 SSH 私钥(id_rsa/id_dsa)复制给安全账户:
        # 任何拿到该账户的人都能以 root 身份免密登录回本机甚至跳板到
        # 其他信任了该密钥的主机, 等于把 root 身份凭证明文分发, 属于严重
        # 横向移动隐患。只保留 authorized_keys(公钥)授权, 让已有管理员
        # key 可以登录安全账户; 安全账户需要出站 SSH 时应使用独立密钥对。
        # 历史版本曾在此复制 /root/.ssh/id_rsa 与 id_dsa, 已移除。

    def check(self):
        UserName = self.config.UserName
        command = "id " + UserName + " 2>/dev/null | wc -l"
        num = run_shell_first(command, default="0")
        if num == "1" or num == 1:
            flag = True
            safe_print("存在安全符合账户,账户名：", UserName)
        else:
            flag = False
        return flag

    def reset(self, backup_path=Initial_dir):
        self.recovery(backup_path=backup_path)

    def recovery(self, backup_path=Initial_dir):
        UserName = self.config.UserName
        # 同 run() 的白名单校验: 防止恶意 UserName 进入 userdel/rm -rf /home/ 命令
        if not UserName or len(UserName) > 32 or not UserName[0].islower() \
                or not all(c.islower() or c.isdigit() or c in "_-" for c in UserName):
            raise ValueError("非法安全账户名: %r (需小写字母开头, 仅含 a-z0-9_-, ≤32 字符)" % UserName)
        # 1. sudoers 从备份恢复(SD_Z 行回到初始状态)
        reset_file(backup_path, self.path)
        # 2. 账户: 初始不存在才 userdel, 初始已存在保留(不破坏已有账户)
        import json
        state_file = os.path.join(backup_path, "add_secure_state.json")
        if os.path.exists(state_file):
            try:
                with open(state_file, encoding="utf-8") as f:
                    state = json.load(f)
            except (json.JSONDecodeError, IOError, OSError):
                # 状态文件损坏: 默认初始已存在(不 userdel, 防误删已有账户)
                state = {}
            if not state.get("user_existed", True):
                run_shell("userdel -f " + UserName + " 2>/dev/null", False)
            run_shell("rm -f " + state_file, False)
        if os.path.exists("/home/" + UserName):
            command = "rm -rf " + "/home/" + UserName
            run_shell(command, False)


class SU_WHEEL(BaseFix):  # 限制部分用户不能使用su
    def __init__(self):
        super().__init__()
        self.id = 14
        self.path = "/etc/pam.d/su"
        self.description = "su权限的设定"
        self.severity = "medium"
        self.suggestion = "限制 su 仅 wheel 组可用, 防止普通账户提权切换到高权限账户"

    def run(self):
        if os.path.exists(self.path):
            Strand = "auth sufficient pam_rootok.so"
            StrandNum = len(grep_find(Strand, self.path))
            if StrandNum < 1:
                append_line(Strand, self.path)
            Strand = "auth required pam_wheel.so group=wheel"
            StrandNum = len(grep_find(Strand, self.path))
            if StrandNum < 1:
                append_line(Strand, self.path)

    def recovery(self, backup_path=Initial_dir):
        remove_line("auth sufficient pam_rootok.so", self.path)
        remove_line("auth required pam_wheel.so group=wheel", self.path)

    def check(self):
        flag1 = False
        flag2 = False
        if os.path.exists(self.path):
            Strand = "auth required pam_wheel.so"
            StrandNum = len(grep_find(Strand, self.path))
            if StrandNum >= 1:
                flag1 = True
            Strand = "auth sufficient pam_rootok.so"
            StrandNum = len(grep_find(Strand, self.path))
            if StrandNum >= 1:
                flag2 = True
        return flag1 and flag2
