"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 内核与系统安全扩展加固项(ID 280~289)。
# 参考 Linux 安全加固标准(CIS/STIG), 全部支持可回退。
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

config = fixed_config()
Initial_dir = config.Initial_dir
SYSCTL_CONF = "/etc/sysctl.conf"

# 进程级已备份文件集合(同一 sysctl.conf 被多个内核项连续修改,
# 只备份第一次保留真正初始态, 408/244 同款坑预防)
_BACKED_UP_FILES = set()


def _sysctl_runtime_get(key):
    """读取内核运行时值(sysctl -n), 不存在返回 None。"""
    out = run_shell("sysctl -n %s 2>/dev/null" % key, False)
    return out[0] if out and out[0] else None


def _sysctl_record_initial(key):
    """记录 sysctl key 的初始运行时值与配置状态到 JSON(recovery 还原用)。

    修复深层缺陷: check 读运行时内核值(sysctl -n),
    旧 _sysctl_unset 只删配置行 + sysctl -p, 但 sysctl -p 只应用配置文件
    里的值, 被删的 key 不会恢复默认值, 内核运行时值仍是 fix 设置的值
    -> 回滚后 check 仍 True('初始False->回滚后True')。
    """
    import json
    state_file = os.path.join(Initial_dir, "sysctl_initial_state.json")
    os.makedirs(Initial_dir, exist_ok=True)
    state = {}
    if os.path.exists(state_file):
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
        except (json.JSONDecodeError, IOError, OSError):
            state = {}
    if key not in state:
        state[key] = {"runtime": _sysctl_runtime_get(key)}
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)


def _sysctl_set(key, value):
    """设置 sysctl 配置项(幂等), 记录初始运行时值 + 去重备份配置。"""
    _sysctl_record_initial(key)
    if SYSCTL_CONF not in _BACKED_UP_FILES:
        backup_file(Initial_dir, SYSCTL_CONF)
        _BACKED_UP_FILES.add(SYSCTL_CONF)
    line = "%s = %s" % (key, value)
    flags = grep_find("^" + key, SYSCTL_CONF)
    if flags:
        for flag in flags:
            sed_replace(flag, line, SYSCTL_CONF)
    else:
        append_line(line, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


def _sysctl_restore(key, backup_path=Initial_dir):
    """恢复 sysctl key: 配置行备份恢复 + 运行时值还原到初始。"""
    import json
    state_file = os.path.join(backup_path, "sysctl_initial_state.json")
    initial_runtime = None
    if os.path.exists(state_file):
        try:
            with open(state_file, encoding="utf-8") as f:
                state = json.load(f)
            initial_runtime = state.get(key, {}).get("runtime")
        except (json.JSONDecodeError, IOError, OSError):
            initial_runtime = None
    # 1. 配置行从备份恢复(初始有行恢复行, 初始无行回到无行)
    reset_file(backup_path, SYSCTL_CONF)
    # 2. 运行时值还原: 初始有运行时值则设回, 无则仅重载(内核默认值)
    if initial_runtime is not None:
        run_shell("sysctl -w %s=%s >/dev/null 2>&1" % (key, initial_runtime), False)
    run_shell("sysctl -p >/dev/null 2>&1", False)


def _sysctl_unset(key):
    """删除 sysctl 配置项(恢复)。

    注意: 仅在确认初始无该行且 check 不读运行时值时用;
    初始已有该行或 check 读运行时值应改用 _sysctl_restore。
    """
    remove_line("^" + key, SYSCTL_CONF)
    run_shell("sysctl -p >/dev/null 2>&1", False)


class DISABLE_KEXEC(BaseFix):  # 禁用 kexec(防内核替换)
    def __init__(self):
        super().__init__()
        self.id = 280
        self.path = SYSCTL_CONF
        self.description = "禁用 kexec(防运行时替换内核)"
        self.severity = "medium"
        self.suggestion = "kernel.kexec_load_disabled=1, 防止运行时替换内核绕过安全机制"

    def run(self):
        _sysctl_set("kernel.kexec_load_disabled", "1")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.kexec_load_disabled", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.kexec_load_disabled 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n kernel.kexec_load_disabled 2>/dev/null", False)
        return "kexec_load_disabled=%s" % (out[0] if out else "?")


class DISABLE_SYSRQ(BaseFix):  # 禁用 SysRq 魔术键
    def __init__(self):
        super().__init__()
        self.id = 281
        self.path = SYSCTL_CONF
        self.description = "禁用 SysRq 魔术键(防本地提权)"
        self.severity = "medium"
        self.suggestion = "kernel.sysrq=0, 禁用 SysRq 魔术键防本地绕过安全机制"

    def run(self):
        _sysctl_set("kernel.sysrq", "0")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.sysrq", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.sysrq 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n kernel.sysrq 2>/dev/null", False)
        return "sysrq=%s" % (out[0] if out else "?")


class ENABLE_ASLR(BaseFix):  # 启用 ASLR 地址空间随机化
    def __init__(self):
        super().__init__()
        self.id = 282
        self.path = SYSCTL_CONF
        self.description = "启用 ASLR 地址空间随机化(防溢出利用)"
        self.severity = "high"
        self.suggestion = "kernel.randomize_va_space=2, 启用完整 ASLR 防缓冲区溢出利用"

    def run(self):
        _sysctl_set("kernel.randomize_va_space", "2")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.randomize_va_space", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.randomize_va_space 2>/dev/null", False)
        return out and out[0] == "2"

    def current_config(self):
        out = run_shell("sysctl -n kernel.randomize_va_space 2>/dev/null", False)
        return "randomize_va_space=%s" % (out[0] if out else "?")


class ENABLE_YAMA_PTRACE(BaseFix):  # 启用 Yama ptrace 限制
    def __init__(self):
        super().__init__()
        self.id = 283
        self.path = SYSCTL_CONF
        self.description = "启用 Yama ptrace 限制(防进程注入)"
        self.severity = "medium"
        self.suggestion = "kernel.yama.ptrace_scope=1, 限制 ptrace 防进程注入与调试"

    def run(self):
        _sysctl_set("kernel.yama.ptrace_scope", "1")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.yama.ptrace_scope", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.yama.ptrace_scope 2>/dev/null", False)
        return out and out[0] in ("1", "2", "3")

    def current_config(self):
        out = run_shell("sysctl -n kernel.yama.ptrace_scope 2>/dev/null", False)
        return "ptrace_scope=%s" % (out[0] if out else "?")


class DISABLE_UNPRIVILEGED_USERNS(BaseFix):  # 禁用非特权用户命名空间
    def __init__(self):
        super().__init__()
        self.id = 284
        self.path = SYSCTL_CONF
        self.description = "禁用非特权用户命名空间(防容器逃逸)"
        self.severity = "medium"
        self.suggestion = "kernel.unprivileged_userns_clone=0, 防非特权用户创建命名空间容器逃逸"

    def run(self):
        _sysctl_set("kernel.unprivileged_userns_clone", "0")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.unprivileged_userns_clone", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.unprivileged_userns_clone 2>/dev/null", False)
        return out and out[0] == "0"

    def current_config(self):
        out = run_shell("sysctl -n kernel.unprivileged_userns_clone 2>/dev/null", False)
        return "unprivileged_userns_clone=%s" % (out[0] if out else "?")


class DISABLE_PERF_EVENT(BaseFix):  # 限制 perf 事件(防信息泄漏)
    def __init__(self):
        super().__init__()
        self.id = 285
        self.path = SYSCTL_CONF
        self.description = "限制 perf 事件(防内核信息泄漏)"
        self.severity = "medium"
        self.suggestion = "kernel.perf_event_paranoid=2, 限制 perf 防内核敏感信息泄漏"

    def run(self):
        _sysctl_set("kernel.perf_event_paranoid", "2")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.perf_event_paranoid", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.perf_event_paranoid 2>/dev/null", False)
        return out and out[0] in ("2", "3")

    def current_config(self):
        out = run_shell("sysctl -n kernel.perf_event_paranoid 2>/dev/null", False)
        return "perf_event_paranoid=%s" % (out[0] if out else "?")


class DISABLE_KPTR_RESTRICT(BaseFix):  # 限制内核指针暴露
    def __init__(self):
        super().__init__()
        self.id = 286
        self.path = SYSCTL_CONF
        self.description = "限制内核指针暴露(防地址泄漏)"
        self.severity = "medium"
        self.suggestion = "kernel.kptr_restrict=2, 限制 /proc 内核指针暴露防地址泄漏"

    def run(self):
        _sysctl_set("kernel.kptr_restrict", "2")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.kptr_restrict", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.kptr_restrict 2>/dev/null", False)
        return out and out[0] in ("1", "2")

    def current_config(self):
        out = run_shell("sysctl -n kernel.kptr_restrict 2>/dev/null", False)
        return "kptr_restrict=%s" % (out[0] if out else "?")


class DISABLE_DMESG_RESTRICT(BaseFix):  # 限制 dmesg 访问
    def __init__(self):
        super().__init__()
        self.id = 287
        self.path = SYSCTL_CONF
        self.description = "限制 dmesg 访问(防内核日志泄漏)"
        self.severity = "medium"
        self.suggestion = "kernel.dmesg_restrict=1, 限制非特权用户读取内核日志防信息泄漏"

    def run(self):
        _sysctl_set("kernel.dmesg_restrict", "1")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.dmesg_restrict", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.dmesg_restrict 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n kernel.dmesg_restrict 2>/dev/null", False)
        return "dmesg_restrict=%s" % (out[0] if out else "?")


class DISABLE_MODULE_LOADING(BaseFix):  # 限制内核模块加载
    def __init__(self):
        super().__init__()
        self.id = 288
        self.path = SYSCTL_CONF
        self.description = "限制内核模块加载(防恶意模块)"
        self.severity = "medium"
        self.suggestion = "kernel.modules_disabled=1(谨慎, 重启前需加载完成所有模块), 防恶意内核模块"

    def run(self):
        # 注意: 此项会禁用所有后续模块加载, 生产环境需谨慎
        # 默认不启用, 仅作为可选加固项(需 --allow-dangerous 显式执行)
        _sysctl_set("kernel.modules_disabled", "1")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("kernel.modules_disabled", backup_path)

    def check(self):
        out = run_shell("sysctl -n kernel.modules_disabled 2>/dev/null", False)
        return out and out[0] == "1"

    def current_config(self):
        out = run_shell("sysctl -n kernel.modules_disabled 2>/dev/null", False)
        return "modules_disabled=%s" % (out[0] if out else "?")


class SECURE_HARDENED_MEMORY(BaseFix):  # 内存安全加固(禁用用户命名空间内存映射)
    def __init__(self):
        super().__init__()
        self.id = 289
        self.path = SYSCTL_CONF
        self.description = "内存安全加固(禁用用户命名空间内存映射)"
        self.severity = "medium"
        self.suggestion = "vm.mmap_min_addr=65536, 限制低地址内存映射防空指针利用"

    def run(self):
        _sysctl_set("vm.mmap_min_addr", "65536")

    def recovery(self, backup_path=Initial_dir):
        # 配置行备份恢复 + 内核运行时值还原到初始(修复运行时值残留缺陷)
        _sysctl_restore("vm.mmap_min_addr", backup_path)

    def check(self):
        out = run_shell("sysctl -n vm.mmap_min_addr 2>/dev/null", False)
        return out and out[0] == "65536"

    def current_config(self):
        out = run_shell("sysctl -n vm.mmap_min_addr 2>/dev/null", False)
        return "mmap_min_addr=%s" % (out[0] if out else "?")
