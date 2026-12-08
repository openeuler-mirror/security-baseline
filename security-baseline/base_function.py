"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

import os
import shutil
import shlex
import unicodedata
from do_shell import run_shell
from config import fixed_config


def _display_width(text):
    """计算字符串在终端的显示宽度(中文/全角按 2 列计)。"""
    width = 0
    for ch in str(text):
        if unicodedata.east_asian_width(ch) in ("F", "W", "A"):
            width += 2
        else:
            width += 1
    return width


def _pad_to_width(text, width):
    """把字符串右侧补空格到指定显示宽度。"""
    text = str(text)
    padding = width - _display_width(text)
    return text + " " * max(padding, 0)


def render_table(headers, rows):
    """渲染一个简单的 ASCII 表格, 正确处理中文列宽。

    替换原 prettytable.PrettyTable 的两处使用, 顺带摘除对
    prettytable 第三方包的依赖(目标机安装该包曾踩坑)。

    边界处理(修复 IndexError):
      - row 比 headers 少列: 缺失列补空字符串(旧实现 `row[i]` 越界 IndexError);
      - row 比 headers 多列: 超出列截断忽略(只对齐 headers 列数);
      - 空 headers: 返回空字符串(旧实现渲染出无意义的 '++' 框)。
    """
    headers = [str(h) for h in headers]
    if not headers:
        return ""
    col_count = len(headers)
    # 规整 rows: 少列补空, 多列截断, 保证每行都是 col_count 列
    normalized = []
    for row in rows:
        cells = [str(c) for c in row][:col_count]
        cells += [""] * (col_count - len(cells))
        normalized.append(cells)
    rows = normalized
    widths = [0] * col_count
    for i, h in enumerate(headers):
        widths[i] = max(widths[i], _display_width(h))
    for row in rows:
        for i in range(col_count):
            widths[i] = max(widths[i], _display_width(row[i]))

    def _fmt(row):
        cells = [_pad_to_width(row[i], widths[i]) for i in range(col_count)]
        return "| " + " | ".join(cells) + " |"

    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [border, _fmt(headers), border]
    for row in rows:
        lines.append(_fmt(row))
    lines.append(border)
    return "\n".join(lines)
import hashlib

config = fixed_config()
Initial_dir = config.Initial_dir


class BaseFix:
    def __init__(self):
        self.id = ""
        self.path = ""
        self.description = ""

    def run(self):
        pass

    def backup(
        self, show=True, force=False, backup_path=Initial_dir
    ):  # 对操作文件进行备份
        if self.path != "" and os.path.exists(self.path):
            backup_file(backup_path, self.path, force)
            if show:
                print("加固项", self.id, "操作文件" + self.path + "已备份。")
        else:
            if show:
                print("加固项", self.id, "无需备份(无操作文件或设置文件不存在)！")

    def reset(self, backup_path=Initial_dir):
        # 修复: 原实现忽略传入的 backup_path, 直接用全局 Initial_dir,
        # 导致调用方指定自定义备份目录时 reset 找不到备份文件。
        if self.path == "" or reset_file(backup_path, self.path):
            pass
        else:
            # 把 backup_path 继续传给 recovery, 保持传递链不断
            self.recovery(backup_path=backup_path)

    def recovery(self, backup_path=Initial_dir):
        pass

    def check(self):
        pass

    def current_config(self):
        """返回当前配置内容(供报告"当前配置"列与网页展示)。

        基类默认实现: 读取 self.path 指向的文件, 返回与加固项相关的行
        (按 id 关键词启发式过滤, 无匹配返回文件前若干行摘要);
        子类可覆写提供更精确的值。文件不存在返回提示而非抛异常,
        保证报告生成不中断。
        """
        if not self.path or not isinstance(self.path, str):
            return "(无固定配置文件)"
        if not os.path.exists(self.path):
            return "(文件不存在: %s)" % self.path
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except (IOError, OSError) as e:
            return "(读取失败: %s)" % e
        # 非注释非空行
        content = [l.rstrip() for l in lines if l.strip() and not l.strip().startswith("#")]
        if not content:
            return "(空文件或全注释)"
        # 超过 8 行截断, 标注总行数
        if len(content) > 8:
            preview = "\n".join(content[:8])
            return "%s\n... (共 %d 行有效配置)" % (preview, len(content))
        return "\n".join(content)

    def change_plan(self):
        """返回本加固项将修改的配置计划(用于网页展示'会修改哪些配置')。

        返回 list[dict]: 每个元素 {"file": 配置文件路径, "action": 动作类型,
        "detail": 具体修改内容描述}。

        默认实现: 内置项先查 builtin_change_plans.BUILTIN_PLANS 静态计划,
        未命中则返回基于 self.path 的通用描述; 声明式项覆盖此方法
        从操作原语自动生成精确计划。
        """
        if not self.path:
            return []
        # 内置项静态计划(高频项提供精确描述)
        try:
            from builtin_change_plans import get_builtin_plan
            plan = get_builtin_plan(self.id)
            if plan is not None:
                return plan
        except ImportError:
            pass
        # 通用描述兜底
        return [{
            "file": self.path,
            "action": "modify",
            "detail": "按加固逻辑修改(详见加固项描述)",
        }]

    # ------- 声明式共性助手(功能增强4/4) -------
    # 把最高频的 "grep 找行 -> 有则替换/无则追加 -> 重启服务" 流程
    # 统一成一行调用, 消除各加固项里重复的样板代码块。
    # 调用方只需声明: 找什么(pattern)、设成什么(new_line)、重启什么(restart)。
    def apply_line_setting(self, pattern, new_line, restart=None,
                           skip_commented=False):
        """把 self.path 中匹配 pattern 的行统一设为 new_line。

        行为:
          - 有匹配行: 逐行 sed_replace 为 new_line
            (skip_commented=True 时跳过 # 开头的注释行, 只改生效行)
          - 无匹配行: append_line 追加 new_line
          - restart 非空: 执行该重启命令使配置生效

        返回:
          int 实际修改的行数(追加算 1 行)

        示例(REBUILD_UMASK):
          self.apply_line_setting("^umask", "umask 027", restart="source " + self.path)
        """
        changed = 0
        flags = grep_find(pattern, self.path)
        if flags != []:
            for flag in flags:
                if skip_commented and flag.startswith("#"):
                    continue
                sed_replace(flag, new_line, self.path)
                changed += 1
        else:
            append_line(new_line, self.path)
            changed = 1
        if restart:
            run_shell(restart)
        return changed

    def remove_line_setting(self, patterns, restart=None):
        """删除 self.path 中匹配各 pattern 的行, 可选重启服务。

        参数:
          patterns  str 或 list[str], 要删除的行模式
          restart   非空时删除后执行该重启命令
        返回:
          int 删除的 pattern 个数(每模式调一次 remove_line)
        """
        if isinstance(patterns, str):
            patterns = [patterns]
        for p in patterns:
            remove_line(p, self.path)
        if restart:
            run_shell(restart)
        return len(patterns)

    def run_shell_idempotent(self, check_cmd, apply_cmd, show=False):
        """幂等执行有状态命令: 先 check_cmd 探测目标状态, 已满足则跳过。

        用于 iptables 规则/semanage 端口/用户创建等重复执行会叠加
        或报错的有状态操作。check_cmd 退出码为 0(找到)视为已满足。

        参数:
          check_cmd  探测命令, 退出码 0 = 目标状态已存在
          apply_cmd  实际执行命令
        返回:
          True 实际执行了 apply_cmd, False 已满足被跳过
        """
        result = run_shell(check_cmd + " >/dev/null 2>&1; echo $?", False)
        if result and result[0] == "0":
            return False
        run_shell(apply_cmd, show)
        return True

    def run_with_timeout(self, timeout_seconds, func, *args, **kwargs):
        """带超时执行一个函数(默认用于 run/recovery 超时保护)。

        超时实现按线程环境自动选择(子线程兼容修复):
          - 主线程: signal.alarm(精确, 可中断阻塞中的 C 调用如 subprocess.wait);
          - 子线程(Web/并行模式): ThreadPoolExecutor + future.result(timeout),
            signal.alarm 仅主线程有效, 子线程会 ValueError: signal only works
            in main thread, 降级为线程池超时(对 Python 级阻塞有效,
            对 C 级阻塞无法强杀但能标记超时返回, 不拖死整个流程)。
        timeout_seconds <= 0 表示不限制。

        参数:
          timeout_seconds  超时秒数
          func             要执行的函数
          *args, **kwargs  传给 func 的参数
        返回:
          func 的返回值
        抛:
          TimeoutError  超时
        """
        import threading

        if timeout_seconds <= 0:
            return func(*args, **kwargs)

        if threading.current_thread() is threading.main_thread():
            # 主线程: signal.alarm 实现(精确, 可中断 C 级阻塞)
            import signal

            def _handler(signum, frame):
                raise TimeoutError(
                    "加固项执行超过 %d 秒被中断" % timeout_seconds)

            old_handler = signal.signal(signal.SIGALRM, _handler)
            signal.alarm(timeout_seconds)
            try:
                return func(*args, **kwargs)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old_handler)
        else:
            # 子线程(Web/并行): ThreadPoolExecutor 超时实现,
            # signal.alarm 仅主线程有效(子线程会 ValueError), 降级线程池。
            # 不用 with 语句: with 退出时 shutdown(wait=True) 会等卡住的
            # worker 结束才返回, 超时保护形同虚设(调用方仍被拖住);
            # shutdown(wait=False) 让调用方按时拿到 TimeoutError, 卡住的
            # worker 在后台自然结束(泄漏有界, 进程退出时随 daemon 线程消亡)
            from concurrent.futures import ThreadPoolExecutor, TimeoutError as _TE
            pool = ThreadPoolExecutor(max_workers=1)
            try:
                future = pool.submit(func, *args, **kwargs)
                return future.result(timeout=timeout_seconds)
            except _TE:
                raise TimeoutError(
                    "加固项执行超过 %d 秒被中断(子线程)" % timeout_seconds)
            finally:
                pool.shutdown(wait=False)


def split_file_by_line(
    file, sym, condi, condi_order, out_order
):  # (`awk -F ":" '( $2 == "" ) { print $1 }' /etc/shadow`)
    """按行检索文档,并以sym作为分割,返回第out_order个分割结果
    等于condi的所有结果(等价 awk -F sym '$condi_order==condi {print $out_order}')。

    修复 IndexError 缺陷: 旧实现 `ls[condi_order]`/`ls[out_order]` 对
    字段不足的短行(如 /etc/passwd 里缺列的畸形行、含空行)直接
    IndexError 崩溃, 导致依赖它的加固项(1/3号账户项)异常中断。
    现跳过字段不足的行(awk 对短行字段取空, 不等长不匹配条件)。

    修复换行符偏差: split 前 strip 行尾 `\n`, 否则最后一列带换行符
    (如 'x:5\n' 最后一列是 '5\n' 而非 '5'), 查最后一列时漏匹配
    (awk 语义自动去行尾, Python split 不去)。
    """
    result = []
    with open(file, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
        for l in lines:
            ls = l.rstrip("\n").split(sym)  # rstrip('\n') 对齐 awk 去行尾语义
            # 字段不足的行跳过(防止 condi_order/out_order 越界 IndexError)
            if condi_order >= len(ls) or out_order >= len(ls):
                continue
            if ls[condi_order] == condi:
                result.append(ls[out_order])
    return result


# --- shell 命令构造约束(GG 审计结论) ---
# 下列函数拼接到 shell 命令里的参数来源:
#   file/raw/new/new_line: 各加固项类属性(self.path 等)与配置常量,
#     均为代码内硬编码或受控配置, 不来自外部网络输入。
# 防护策略: 文件路径统一 shlex.quote 兜底(路径含空格/特殊字符时安全);
#   raw/new 因参与 sed 表达式不能整体 quote, 调用方不得传入不可控数据。
# 若未来引入外部输入(如 API 参数), 必须先在此层加白名单校验。


def grep_find(para, file):  # 寻找指定的行
    """在文件中 grep 匹配 pattern 的行, 返回行列表。

    实现: subprocess 参数列表(不走 shell), 彻底规避 shell 注入/
    变量展开/命令替换问题(旧字符串拼命令曾踩双引号截断/$展开坑)。
    pattern 作为独立参数传给 grep, 保留 grep 基本正则语义。
    文件不存在或无匹配返回空列表(grep exit 1 属正常, 非异常)。
    """
    import subprocess
    if not os.path.exists(file):
        return []
    try:
        proc = subprocess.Popen(
            ["grep", para, file],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            universal_newlines=True,
        )
        out, _ = proc.communicate()
    except (OSError, ValueError):
        return []
    return [line.rstrip("\n") for line in out.splitlines()] if out else []


def sed_replace(raw, new, file):  # 用new替换掉raw行
    """把文件中匹配 raw(sed正则) 的内容替换为 new。

    实现: subprocess 参数列表(不走 shell), 彻底规避 shell 注入/
    转义问题(旧字符串拼命令曾踩 `&` 反向引用/`#` 分隔符冲突坑)。
    sed 表达式 's#raw#new#g' 作为单个参数传给 sed, 正则语义由 sed 解析;
    new 侧的 `&`/`#` 仍需按 sed 语法转义(这是 sed 自身语义, 与 shell 无关)。
    """
    import subprocess
    if not os.path.exists(file):
        return
    new_escaped = new.replace("&", "\\&").replace("#", "\\#")
    raw_escaped = raw.replace("#", "\\#")
    expr = "s#" + raw_escaped + "#" + new_escaped + "#g"
    try:
        subprocess.Popen(
            ["sed", "-i", expr, file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).wait()
    except (OSError, ValueError):
        pass


def append_line(new_line, file, dedup=True):  # 向文件添加一行
    """向文件追加一行。

    dedup=True(默认): 若文件中已存在与 new_line 完全相同的非注释行,
    则跳过追加, 保证重复执行加固不产生重复配置(幂等核心)。
    dedup=False: 保留旧行为, 无条件追加(调用方明确需要重复行时用)。

    返回 True 表示实际追加了一行, False 表示已存在被跳过。
    """
    if dedup and os.path.exists(file):
        existing = grep_find("^" + _grep_escape(new_line) + "$", file)
        if existing:
            return False
    # 直接以 Python 追加写入(不走 shell echo), 彻底规避 shell 注入/
    # 变量展开/命令替换(旧 echo 拼命令曾踩双引号被吃/$展开/反引号执行坑)。
    # 返回值语义不变: True 实际追加, False 已存在被跳过。
    try:
        with open(file, "a", encoding="utf-8") as f:
            f.write(new_line + "\n")
    except (IOError, OSError):
        return False
    return True


def _grep_escape(text):
    """转义 grep 基本正则中的特殊字符, 用于精确匹配整行。"""
    special = "\\.^$[]*"
    result = []
    for ch in text:
        if ch in special:
            result.append("\\" + ch)
        else:
            result.append(ch)
    return "".join(result)


def remove_line(line, file):  # 删除文件中有特定内容中的行
    """删除文件中匹配 line(sed正则) 的行。

    实现: subprocess 参数列表(不走 shell), 彻底规避 shell 注入/
    转义问题(旧字符串拼命令曾踩 `/` 分隔符冲突/双引号截断坑)。
    sed 表达式 '/line/d' 作为单个参数传给 sed, 正则语义由 sed 解析;
    line 侧的 `/` 需按 sed 语法转义(这是 sed 自身语义, 与 shell 无关)。
    """
    import subprocess
    if not os.path.exists(file):
        return
    safe_line = line.replace("\\", "\\\\").replace("/", "\\/")
    expr = "/" + safe_line + "/d"
    try:
        subprocess.Popen(
            ["sed", "-i", expr, file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).wait()
    except (OSError, ValueError):
        pass


def cp_file(raw_path, new_path, show=True):
    """复制文件保留权限/属主/时间戳(等价 cp -p), 用 shutil 原生实现(不走 shell)。

    旧实现 `\\cp -p ...` 走 shell: 路径含空格/特殊字符需 shlex.quote 防御,
    且 &> /dev/null 吞掉错误无法感知失败。shutil.copy2 保留元数据,
    copystat 兜底时间戳, 失败抛异常由调用方按需处理。
    """
    import shutil
    try:
        shutil.copy2(raw_path, new_path)
        if show:
            print("已复制 %s -> %s" % (raw_path, new_path))
        return True
    except (IOError, OSError) as e:
        if show:
            print("复制失败 %s -> %s: %s" % (raw_path, new_path, e))
        return False


def rm_file(raw_path, show=True):
    """删除文件(等价 rm -f), 用 os.remove 原生实现(不走 shell)。

    旧实现 `rm -f ...` 走 shell: 路径含特殊字符需 shlex.quote 防御。
    os.remove 文件不存在时 FileNotFoundError 捕获为返回 False(等价 rm -f 不报错)。
    """
    try:
        os.remove(raw_path)
        if show:
            print("已删除 %s" % raw_path)
        return True
    except FileNotFoundError:
        return False  # rm -f 语义: 不存在不报错
    except (IOError, OSError) as e:
        if show:
            print("删除失败 %s: %s" % (raw_path, e))
        return False


def get_file_md5(file_name):
    m = hashlib.md5()
    with open(file_name, "rb") as fp:
        while True:
            data = fp.read(4096)
            if not data:
                break
            m.update(data)
    return m.hexdigest()


# 滚动备份保留份数, 超过后最旧的一份被新备份占用其序号位
MAX_BACKUP_ROTATIONS = 10

import contextlib


@contextlib.contextmanager
def file_lock(lock_path, exclusive=True):
    """进程级文件锁上下文管理器(fcntl.flock), 用于"读-改-写"并发安全。

    用法:
      with file_lock("/etc/security-baseline/state.lock"):
          state = load_state()
          state[key] = value
          save_state(state)

    解决的问题: state/policy/groups 等 JSON 的"读-改-写"非原子,
    多进程/多线程并发时 A 读旧值 -> B 读旧值 -> A 写 -> B 写覆盖 A
    (记录丢失); tmp+os.replace 只保证"写"原子, 不保证"读-改-写"原子。
    flock 把整个临界区串行化(排他锁 LOCK_EX 写, 共享锁 LOCK_SH 读)。

    参数:
      lock_path   锁文件路径(自动创建, 与被保护文件同目录)
      exclusive   True 排他锁(写, 默认), False 共享锁(读)
    """
    import fcntl
    lock_file = lock_path + ".lock"
    os.makedirs(os.path.dirname(lock_file) or ".", exist_ok=True)
    fd = open(lock_file, "a+")
    try:
        fcntl.flock(fd.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield fd
    finally:
        try:
            fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
        except (IOError, OSError):
            pass
        fd.close()


# 进程级已备份文件集合(全模块共享): 同一文件在一次加固流程中只备份第一次,
# 保留"真正初始状态"; 修复跨模块重复备份覆盖初始态缺陷(5 个 dengbao/kernel/
# service 模块各自独立的 _BACKED_UP_FILES, 同一文件如 sshd_config 被多个模块
# 修改时, 后一次备份把"已含首次修改"的内容覆盖为新 _initialbak,
# 导致 recovery reset_file 恢复到非初始状态, 408/244 同款坑的跨模块版)
_BACKED_UP_FILES_SHARED = set()


def backup_file_once(Initial_dir, file):
    """同一文件进程内只备份第一次(全模块共享去重), 保留真正初始状态。

    返回 True 表示本次实际备份了(首次), False 表示已备份过被跳过(幂等)。
    各加固项模块的 _set_kv/_sysctl_set/_sshd_set 等 helper 统一调用此函数,
    替代各自独立的 _BACKED_UP_FILES 集合(跨模块去重)。
    """
    if file in _BACKED_UP_FILES_SHARED:
        return False
    backup_file(Initial_dir, file)
    _BACKED_UP_FILES_SHARED.add(file)
    return True


def reset_backup_once_state():
    """重置共享备份集合(新一轮加固流程前调用, 避免跨流程污染)。"""
    _BACKED_UP_FILES_SHARED.clear()


def backup_file(Initial_dir, file, force=True):
    """把 file 备份到 Initial_dir, 主备份名 <basename>_initialbak。

    行为:
      - 首次: 直接把 file 复制为 _initialbak。
      - force=True 且 file 内容与现有 _initialbak 不同:
        把旧 _initialbak 滚动到 _initialbak.N (N 为 0~9 中第一个
        空闲序号), 再把 file 复制为新 _initialbak。
      - force=True 但内容未变化: 不重复滚动, 避免序号被相同
        内容占满。

    存储融合(commit 6):
      备份同时同步注册到快照系统的 CAS 共享区
      (/var/lib/security-baseline/snapshots/_shared/<md5>_<name>),
      相同内容只存一份; reset_file 在老位置找不到备份时
      可回退到 CAS 共享区恢复, 两个备份体系在存储层打通。

    原实现问题:
      - for i in range(10) 魔法数字; md5num 只在个别分支里收集,
        去重判断与实际收集逻辑不匹配, 相同内容可能重复占序号。
      - os.mkdir 对多级路径会 FileNotFoundError, 改 os.makedirs。
    """
    base = file.split("/")[-1] + "_initialbak"
    main_bak = os.path.join(Initial_dir, base)

    # 源文件不存在: 直接返回, 不创建备份目录(避免空目录)
    if not os.path.exists(file):
        return
    if not os.path.exists(Initial_dir):
        os.makedirs(Initial_dir, exist_ok=True)

    # 首次备份
    if not os.path.exists(main_bak):
        cp_file(file, main_bak)
        _register_to_cas(file)
        return

    if not force:
        return

    # 内容未变化: 不滚动, 避免相同内容占满序号位
    if get_file_md5(file) == get_file_md5(main_bak):
        return

    # 找第一个空闲的滚动序号位; 全满则复用最旧的 MAX-1 位
    slot = None
    for i in range(MAX_BACKUP_ROTATIONS):
        candidate = os.path.join(Initial_dir, base + "." + str(i))
        if not os.path.exists(candidate):
            slot = candidate
            break
    if slot is None:
        slot = os.path.join(Initial_dir, base + "." + str(MAX_BACKUP_ROTATIONS - 1))

    # 旧主备份滚入序号位, 新文件成为主备份
    cp_file(main_bak, slot)
    cp_file(file, main_bak)
    _register_to_cas(file)


def _register_to_cas(file):
    """把文件按内容 md5 注册到快照 CAS 共享区(已存在则跳过)。

    返回共享区路径; 任何异常(权限/目录不可写等)静默返回 None,
    CAS 注册失败不应影响老备份流程。
    """
    try:
        import snapshot as _ss
        shared_dir = _ss._shared_dir()
        os.makedirs(shared_dir, exist_ok=True)
        dest = _ss._shared_path(file)
        if not os.path.exists(dest):
            shutil.copy2(file, dest)
        return dest
    except Exception:
        return None


def reset_file(Initial_dir, file):
    """从备份恢复 file。

    优先用 Initial_dir 下的老滚动备份; 找不到时回退到快照 CAS 共享区:
    按 basename 匹配共享区中该文件的任一内容版本, 取 mtime 最新的恢复。
    (不能按当前内容 md5 找——reset 时文件已被改, 当前内容的 md5
    与备份时不同, 按它找必然找不到。)
    返回 True 表示成功恢复, False 表示无任何可用备份。
    """
    main_bak = os.path.join(Initial_dir, file.split("/")[-1] + "_initialbak")
    if os.path.exists(main_bak):
        cp_file(main_bak, file)
        return True
    # CAS 回退: 共享区按 _<basename> 后缀匹配, 取最新一份
    try:
        import snapshot as _ss
        shared_dir = _ss._shared_dir()
        if os.path.exists(shared_dir):
            suffix = "_" + os.path.basename(file)
            candidates = [
                os.path.join(shared_dir, name)
                for name in os.listdir(shared_dir)
                if name.endswith(suffix)
            ]
            if candidates:
                newest = max(candidates, key=os.path.getmtime)
                cp_file(newest, file)
                return True
    except Exception:
        pass
    return False


def print_config(config):
    # 按"属性名"给出的固定描述
    attr_descriptions = {
        "mode": "运行模式",
        "fixed_things": "操作内容,空表示所有",
        "backup_path": "备份目录",
        "force_backup": "强制备份设置项",
        "need_version": "查询版本号",
        "daemon": "守护进程模式",
        "interval": "守护进程检测加固时间间隔",
        "allow_dangerous": "允许执行高危加固项",
        "dry_run": "演练模式,不真正修改系统",
        "snapshot": "快照 ID,配合 --mode restore 使用",
    }
    # 按"mode 取值"给出的描述, 与 main.py 实际 mode 值对齐
    # (原字典 key 写的是 repair, 而 main.py 用 recovery, 永远命中不到)
    mode_descriptions = {
        "fix": "执行加固",
        "check": "加固检测",
        "recovery": "还原加固内容",
        "backup": "备份加固操作文件",
        "reset": "还原加固操作文件",
        "snapshot": "列出加固快照",
        "restore": "还原指定快照",
        "show": "展示加固相关设置和内容",
    }
    rows = []
    for c in vars(config):
        value = getattr(config, c)
        if c == "mode":
            description = mode_descriptions.get(value, "")
        elif isinstance(value, list):
            description = attr_descriptions.get(c, "操作内容,空表示所有")
        else:
            description = attr_descriptions.get(c, "")
        rows.append([c, value, description])
    print_line()
    print("设置项描述")
    print(render_table(["config", "set", "description"], rows))


def print_desc(fixed_items):
    rows = [
        [i, fixed_items[i][1], fixed_items[i][0].description]
        for i in fixed_items.keys()
    ]
    print_line()
    print("加固项描述")
    print(render_table(["id", "item", "description"], rows))
    print_line()


def print_line(sym=True):
    if sym:
        print("=====================================================================")
    else:
        print("---------------------------------------------------------------------")


def print_progress(current, total, prefix="进度"):
    """打印执行进度(简单文本进度条, 无第三方依赖)。

    格式: 进度: [████████░░░░░░░░] 8/22 (36%)
    total <= 0 时不打印。NO_COLOR 不影响(无 ANSI 码)。
    """
    if total <= 0:
        return
    percent = current * 100 // total
    bar_len = 16
    filled = current * bar_len // total
    bar = "█" * filled + "░" * (bar_len - filled)
    print("%s: [%s] %d/%d (%d%%)" % (prefix, bar, current, total, percent))


def safe_print(*args, **kwargs):
    """管道安全的 print(P2-5 优化): check() 诊断输出被 Web/守护进程批量调用时,
    stdout 可能重定向到已关闭管道(BrokenPipeError)或无 TTY 环境, 直接 print 会崩;
    此函数保留 CLI 可见输出, 但捕获 BrokenPipeError/OSError 静默降级(Web 调用
    时输出本就去向空设备, 崩溃毫无意义)。CLI 用户体验完全不变。
    """
    try:
        print(*args, **kwargs)
    except (BrokenPipeError, OSError):
        # stdout 已关闭/重定向失效: 静默丢弃(不影响 check 返回值, 不向上抛)
        try:
            # 重定向 stdout 到 devnull, 避免后续 print 连锁报错(常见 CPython 习惯用法)
            import sys
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def cprint(string, color):
    """彩色输出; 设置 NO_COLOR 环境变量(任意值)时退化为纯文本,
    便于重定向到文件/CI 日志不包含 ANSI 转义码。
    P2-5: 内部 print 改 safe_print(Web 批量调 check 时防 BrokenPipe 崩溃)。"""
    if os.environ.get("NO_COLOR") is not None:
        safe_print(string)
        return
    if color == "red":
        safe_print("\033[31;1m" + string + "\033[0m")
    if color == "yellow":
        safe_print("\033[33;1m" + string + "\033[0m")
    if color == "blue":
        safe_print("\033[34;1m" + string + "\033[0m")
    if color == "green":
        safe_print("\033[36;1m" + string + "\033[0m")


def _atomic_rewrite_lines(f, transform):
    """原子重写文件行(先写同目录临时文件再 os.replace 改名, 保留原权限)。

    修复非原子写缺陷: 直接 open(f, 'w') 写入中断(磁盘满/进程被杀/断电)
    会留半个损坏配置文件(加固项的目标配置文件如 /etc/ssh/sshd_config,
    损坏后服务起不来/管理通道断开); 临时文件与目标同目录(保证同一文件
    系统), os.replace 同文件系统下原子, 异常时清理临时文件。

    参数:
      f          目标文件路径
      transform  行转换函数(lines -> new_lines), 返回要写入的行列表
    """
    import shutil as _shutil
    import tempfile as _tempfile
    with open(f, encoding="utf-8", errors="replace") as fp:
        lines = fp.readlines()
    new_lines = transform(lines)
    dir_name = os.path.dirname(os.path.abspath(f))
    fd, tmp_path = _tempfile.mkstemp(prefix=".rewrite-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.writelines(new_lines)
        # 保留原文件权限(临时文件默认 600, 需同步原权限)
        try:
            _shutil.copystat(f, tmp_path)
        except OSError:
            pass
        os.replace(tmp_path, f)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def replace_line(f, s, new_line):
    """把文件中以 s 开头的行替换为 new_line, 无匹配则追加。

    修复历史缺陷:
      - 旧实现改文件权限为 0o755 再写, 中间窗口期配置文件变可执行
        (安全隐患), 且写失败权限残留 755; 现保留原权限不改动。
      - 备份写 f+".bak" 与正式备份体系(_initialbak/CAS)不一致,
        改为复用 backup_file(Initial_dir, f)(幂等, 不打断现有备份流)。
      - 编码用 utf-8+errors=replace, 避免非 UTF-8 配置文件读写崩。
      - 写入非原子(磁盘满/进程被杀/断电留半个损坏配置), 改原子重写。
    """
    if not os.path.exists(f):
        return
    backup_file(Initial_dir, f)

    def _transform(lines):
        is_find = False
        result = []
        for line in lines:
            if line.find(s) == 0:
                is_find = True
                result.append(new_line + "\n")
            else:
                result.append(line)
        if not is_find:
            result.append(new_line + "\n")
        return result

    _atomic_rewrite_lines(f, _transform)


def comment_out_line(f, s, comment_str):
    """把文件中以 s 开头的行注释掉(行首加 comment_str)。

    修复历史缺陷:
      - 旧实现改文件权限为 0o755 再写, 中间窗口期配置文件变可执行
        (安全隐患), 且写失败权限残留 755; 现保留原权限不改动。
      - 编码用 utf-8+errors=replace, 避免非 UTF-8 配置文件读写崩。
      - 写入非原子(磁盘满/进程被杀/断电留半个损坏配置), 改原子重写。
    """
    if not os.path.exists(f):
        return

    def _transform(lines):
        return [
            (comment_str + line) if line.find(s) == 0 else line
            for line in lines
        ]

    _atomic_rewrite_lines(f, _transform)


def check_file_permission(file_path, mode_code="644"):
    """检查文件权限是否不宽于 mode_code(默认 644)。

    修复历史缺陷: 旧实现 `oct(mode)[-3:] <= mode_code` 用字符串比较
    八进制权限, '1000'>'644'/'600'<'644' 等场景判断错误(字符串序
    非数值序), 且 4 位权限(含特殊位)被截断误判。改为数值比较:
    提取低 12 位权限位, 检查是否每位都不超出 mode_code 的对应位。
    """
    file_stat = os.stat(file_path)
    actual = file_stat.st_mode & 0o7777  # 含特殊位(suid/sgid/sticky)
    allowed = int(mode_code, 8)
    # 权限不宽于 allowed: actual 的权限位是 allowed 权限位的子集
    return (actual & ~allowed) == 0
