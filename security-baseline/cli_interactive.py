"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 交互式勾选组件: 终端菜单, 无第三方依赖。
#
# 提供两种交互:
#   checkbox_list  多选列表(加固项勾选): 空格切换, 回车确认
#   radio_list     单选列表(模式选择): 数字/上下键选择, 回车确认
#
# 终端交互约束:
#   - 仅在 TTY 环境可用; 非 TTY(脚本/pipe)抛 InteractiveError
#   - 用 ANSI 转义序列控制光标与反显, NO_COLOR 时用纯文本标记
#   - 支持 j/k/上下键移动, 空格勾选, a 全选, n 全不选, 回车确认, q 取消
import os
import sys

from i18n import is_chinese


class InteractiveError(Exception):
    """交互式操作错误(非 TTY 等)。"""

    pass


def _require_tty():
    """非 TTY 环境拒绝交互。"""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise InteractiveError(
            "交互式勾选需要 TTY 终端; 非交互环境请用 --opt/--template 指定")


def _supports_ansi():
    """检测终端是否支持 ANSI 转义(NO_COLOR 时禁用反显)。"""
    return os.environ.get("NO_COLOR") is None and os.environ.get("TERM", "") != "dumb"


def _read_key():
    """读取一个按键(支持方向键的多字节序列), 返回规范化键名。"""
    ch = sys.stdin.read(1)
    if ch == "\x1b":  # ESC 序列(方向键等)
        seq = sys.stdin.read(2)
        if seq == "[A":
            return "up"
        if seq == "[B":
            return "down"
        return "esc"
    if ch in ("\r", "\n"):
        return "enter"
    if ch == " ":
        return "space"
    if ch in ("q", "Q"):
        return "quit"
    if ch in ("j", "J"):
        return "down"
    if ch in ("k", "K"):
        return "up"
    if ch in ("a", "A"):
        return "all"
    if ch in ("n", "N"):
        return "none"
    if ch.isdigit():
        return ch
    return ch


def _render_checkbox(items, selected, cursor, ansi):
    """渲染多选列表(清屏重绘)。"""
    lines = []
    for i, (label, _value) in enumerate(items):
        mark = "[x]" if i in selected else "[ ]"
        if not ansi:
            mark = "[*]" if i in selected else "[ ]"
        prefix = "> " if i == cursor else "  "
        line = "%s%s %s" % (prefix, mark, label)
        if ansi and i == cursor:
            line = "\033[7m" + line + "\033[0m"  # 反显高亮光标行
        lines.append(line)
    return "\n".join(lines)


def checkbox_list(title, items, preselected=None):
    """多选列表: 空格切换, 回车确认, q 取消。

    参数:
      title       标题
      items       list[tuple(label, value)]: 选项
      preselected set[int]: 预选的索引集合

    返回:
      list[value]: 勾选的值列表(按 items 顺序); 取消返回 None
    """
    _require_tty()
    ansi = _supports_ansi()
    selected = set(preselected or [])
    cursor = 0

    hint = "空格勾选/取消, j/k 移动, a 全选, n 全不选, 回车确认, q 取消" if is_chinese() else \
        "Space toggle, j/k move, a all, n none, Enter confirm, q cancel"
    print(title)
    print(hint)
    print("-" * 60)

    while True:
        # 渲染
        if ansi:
            print("\033[H\033[J", end="")  # 清屏
            print(title)
            print(hint)
            print("-" * 60)
        print(_render_checkbox(items, selected, cursor, ansi))
        if not ansi:
            print("-" * 60)

        key = _read_key()
        if key == "up":
            cursor = (cursor - 1) % len(items)
        elif key == "down":
            cursor = (cursor + 1) % len(items)
        elif key == "space":
            if cursor in selected:
                selected.discard(cursor)
            else:
                selected.add(cursor)
        elif key == "all":
            selected = set(range(len(items)))
        elif key == "none":
            selected = set()
        elif key == "enter":
            break
        elif key == "quit":
            return None
        # 非 ANSI 模式每次按键后重绘(纯文本环境)
        if not ansi:
            print("\n" * 2)

    return [items[i][1] for i in sorted(selected)]


def radio_list(title, items, default=0):
    """单选列表: 数字/上下键选择, 回车确认, q 取消。

    参数:
      title   标题
      items   list[tuple(label, value)]: 选项
      default 默认选中的索引

    返回:
      选中的 value; 取消返回 None
    """
    _require_tty()
    ansi = _supports_ansi()
    cursor = default

    hint = "j/k 或数字选择, 回车确认, q 取消" if is_chinese() else \
        "j/k or number to select, Enter confirm, q cancel"
    print(title)
    print(hint)
    print("-" * 60)

    while True:
        for i, (label, _value) in enumerate(items):
            prefix = "(*) " if i == cursor else "( ) "
            line = "%d. %s%s" % (i + 1, prefix, label)
            if ansi and i == cursor:
                line = "\033[7m" + line + "\033[0m"
            print(line)
        print("-" * 60)

        key = _read_key()
        if key == "up":
            cursor = (cursor - 1) % len(items)
        elif key == "down":
            cursor = (cursor + 1) % len(items)
        elif key.isdigit():
            idx = int(key) - 1
            if 0 <= idx < len(items):
                cursor = idx
        elif key == "enter":
            return items[cursor][1]
        elif key == "quit":
            return None
        if not ansi:
            print("\n" * 2)
        else:
            print("\033[%dA" % (len(items) + 1), end="")  # 光标回退重绘
