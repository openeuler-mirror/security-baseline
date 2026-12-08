"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 声明式检测表达式求值器: 把模板中的 checks 翻译成 True/False。
#
# 每个检测类型一个 _ck_<type> 函数, 签名统一为 (item_path, entry) -> bool
# True=满足(该检测通过)。check() 要求全部检测都通过才算"已加固"(AND 语义)。
from base_function import grep_find
from do_shell import run_shell
import os
import stat


def _ck_line_exists(item_path, entry):
    """line_exists: 存在匹配行; active_only=True 时要求非注释行。"""
    active_only = entry.get("active_only", False)
    for flag in grep_find(entry["pattern"], item_path):
        if active_only and flag.startswith("#"):
            continue
        return True
    return False


def _ck_line_absent(item_path, entry):
    """line_absent: 不存在匹配行。"""
    return grep_find(entry["pattern"], item_path) == []


def _ck_line_contains(item_path, entry):
    """line_contains: 匹配行的内容包含指定子串。"""
    for flag in grep_find(entry["pattern"], item_path):
        if entry["text"] in flag:
            return True
    return False


def _ck_mode_equals(item_path, entry):
    """mode_equals: 文件权限等于指定值(八进制字符串)。"""
    if not os.path.exists(item_path):
        return False
    # 八进制格式校验(与 action_executor._do_chmod 同款): 非法值(999/abc)
    # 应明确报格式错误而非笼统的求值异常
    try:
        target = int(str(entry["mode"]), 8)
    except (ValueError, TypeError):
        return False
    current = stat.S_IMODE(os.stat(item_path).st_mode)
    return current == target


def _ck_shell_ok(item_path, entry):
    """shell_ok: shell 命令退出码为 0。"""
    result = run_shell(entry["command"] + " >/dev/null 2>&1; echo $?", False)
    return bool(result) and result[0] == "0"


def _ck_file_exists(item_path, entry):
    """file_exists: 文件存在; negate=True 时要求不存在。"""
    exists = os.path.exists(item_path)
    if entry.get("negate"):
        return not exists
    return exists


# 检测类型 -> 求值函数映射(与 template_schema.CHECK_TYPES 对齐)
EVALUATORS = {
    "line_exists": _ck_line_exists,
    "line_absent": _ck_line_absent,
    "line_contains": _ck_line_contains,
    "mode_equals": _ck_mode_equals,
    "shell_ok": _ck_shell_ok,
    "file_exists": _ck_file_exists,
}


def evaluate_checks(item_path, checks):
    """求值一组检测表达式(AND 语义: 全部通过才 True)。

    返回 (satisfied, failures):
      satisfied  bool, 全部检测通过
      failures   list[str], 未通过的检测描述(用于报告展示差在哪)
    """
    failures = []
    for i, entry in enumerate(checks):
        t = entry.get("type")
        fn = EVALUATORS.get(t)
        if fn is None:
            failures.append("checks[%d]: 未知类型 '%s'" % (i, t))
            continue
        try:
            if not fn(item_path, entry):
                failures.append("checks[%d]: 类型 '%s' 未通过(参数: %s)" % (
                    i, t, _describe(entry)))
        except Exception as e:
            failures.append("checks[%d]: 求值异常 %s: %s" % (
                i, type(e).__name__, e))
    return (len(failures) == 0, failures)


def _describe(entry):
    """把检测条目序列化为简洁描述(去除 type 字段)。"""
    parts = ["%s=%s" % (k, v) for k, v in entry.items() if k != "type"]
    return " ".join(parts)


def current_config(item_path, checks):
    """生成当前配置摘要: 逐项列出各检测的通过/失败状态。

    用于报告的"当前配置"列, 展示差在哪个具体检测上。
    """
    lines = []
    for i, entry in enumerate(checks):
        t = entry.get("type")
        fn = EVALUATORS.get(t)
        if fn is None:
            continue
        try:
            ok = fn(item_path, entry)
        except Exception:
            ok = False
        mark = "✓" if ok else "✗"
        lines.append("%s %s(%s)" % (mark, t, _describe(entry)))
    return "; ".join(lines) if lines else "(无检测项)"
