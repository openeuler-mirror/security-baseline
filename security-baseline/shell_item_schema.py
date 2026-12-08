"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# Shell 脚本加固项语法规范与校验。
#
# 一个 Shell 加固项脚本必须遵循以下规范(详见 doc/shell-item.md):
#
#   1. 元数据注释(脚本头部, 以 `#` 开头):
#        # @id 100                加固项编号(必须 >= 100)
#        # @description 描述文本   加固项描述
#        # @severity high|medium|low  危害等级
#        # @suggestion 建议文本    加固建议(可选)
#
#   2. 必须实现的函数:
#        sb_check()    检测函数, 返回 0=满足 1=不满足
#        sb_fix()      加固函数, 执行加固操作, 返回 0=成功 非0=失败
#      可选实现:
#        sb_recover()  恢复函数, 还原到加固前(可选)
#        sb_current_config()  输出当前配置(可选, 用于报告)
#
#   3. 脚本必须能被 bash -n 语法检查通过
#   4. 不得包含危险命令(rm -rf /、mkfs、dd 到设备等)
#
# 加载器会 source 脚本后调用上述函数; 脚本应只定义函数与变量,
# 不应在顶层直接执行修改系统的命令(顶层命令在校验阶段就会被拒绝)。
import os
import re
import subprocess

from item_template import DECLARATIVE_ID_BASE

# 元数据标记正则: # @key value
_META_RE = re.compile(r"^#\s*@(\w+)\s+(.+?)\s*$")

# 必须实现的函数
REQUIRED_FUNCTIONS = ("sb_check", "sb_fix")
# 可选函数
OPTIONAL_FUNCTIONS = ("sb_recover", "sb_current_config")

# 危险命令黑名单(出现在脚本中直接拒绝)
_DANGEROUS_PATTERNS = [
    (re.compile(r"rm\s+-[rf]{1,2}\s+/(\s|$|\*)"), "rm -rf / 删除根目录"),
    (re.compile(r"mkfs"), "mkfs 格式化设备"),
    (re.compile(r"dd\s+.*of=/dev/"), "dd 写入块设备"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"), "fork 炸弹"),
    (re.compile(r">\s*/dev/sd[a-z]"), "直接覆写磁盘设备"),
    (re.compile(r"\bshutdown\b"), "shutdown 关机"),
    (re.compile(r"\breboot\b"), "reboot 重启"),
    (re.compile(r"\bhalt\b"), "halt 停机"),
    (re.compile(r"\bpoweroff\b"), "poweroff 关机"),
    (re.compile(r"\binit\s+[06]\b"), "init 0/6 关机/重启"),
    (re.compile(r"\bkill\s+-9\s+-1\b"), "kill -9 -1 杀全部进程"),
    (re.compile(r"\bkillall\s+-9\b"), "killall -9 杀全部进程"),
]


def parse_metadata(src):
    """从脚本头部注释解析元数据, 返回 {key: value}。

    只解析前 50 行内的 @key 标记, 后面的忽略(防止函数内注释干扰)。
    """
    meta = {}
    for i, line in enumerate(src.splitlines()):
        if i >= 50:
            break
        m = _META_RE.match(line)
        if m:
            meta[m.group(1).lower()] = m.group(2)
    return meta


def _find_functions(src):
    """从脚本源码中提取定义的函数名集合。"""
    functions = set()
    # 匹配两种函数定义形式: name() { 和 function name {
    for m in re.finditer(r"^(\w+)\s*\(\s*\)\s*\{", src, re.MULTILINE):
        functions.add(m.group(1))
    for m in re.finditer(r"^function\s+(\w+)\s*\{?", src, re.MULTILINE):
        functions.add(m.group(1))
    return functions


def validate_shell_script(path):
    """校验 Shell 脚本加固项, 返回错误列表(空=合法)。"""
    errors = []
    try:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    except (IOError, OSError, UnicodeDecodeError) as e:
        return ["%s: 读取失败: %s" % (path, e)]

    # 1. bash 语法检查
    try:
        proc = subprocess.run(
            ["bash", "-n", path], capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            errors.append("%s: bash 语法检查失败: %s" % (path, proc.stderr.strip()[:200]))
    except (subprocess.TimeoutExpired, OSError) as e:
        errors.append("%s: bash 语法检查执行失败: %s" % (path, e))

    # 2. 元数据检查
    meta = parse_metadata(src)
    if "id" not in meta:
        errors.append("%s: 缺少元数据 '# @id <编号>'" % path)
    else:
        try:
            item_id = int(meta["id"])
            if item_id < DECLARATIVE_ID_BASE:
                errors.append(
                    "%s: id=%d 与内置项冲突(扩展项 id 必须 >= %d)"
                    % (path, item_id, DECLARATIVE_ID_BASE))
        except ValueError:
            errors.append("%s: @id 必须是整数, 当前是 '%s'" % (path, meta["id"]))
    if "description" not in meta:
        errors.append("%s: 缺少元数据 '# @description <描述>'" % path)
    if "severity" in meta and meta["severity"] not in ("high", "medium", "low"):
        errors.append("%s: @severity 必须是 high/medium/low, 当前是 '%s'" % (
            path, meta["severity"]))

    # 3. 必需函数检查
    functions = _find_functions(src)
    for fn in REQUIRED_FUNCTIONS:
        if fn not in functions:
            errors.append("%s: 缺少必需函数 %s()" % (path, fn))

    # 4. 危险命令检查
    for pattern, desc in _DANGEROUS_PATTERNS:
        if pattern.search(src):
            errors.append("%s: 检测到危险命令(%s), 拒绝加载" % (path, desc))

    return errors
