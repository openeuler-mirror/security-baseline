"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 命令行输出布局美化: 分区标题/状态徽章/分隔线。
#
# 与 base_function 的 print_line/cprint 关系:
#   本模块是高层布局组件, 内部复用 cprint 的颜色输出,
#   遵循 NO_COLOR 环境变量(无颜色时退化为纯文本徽章)。
import os

from base_function import cprint, _display_width, _pad_to_width

# 终端宽度(默认 80, 太窄时降级)
_TERM_WIDTH = int(os.environ.get("COLUMNS", "80"))


def _width():
    return max(60, min(_TERM_WIDTH, 100))


def section(title, subtitle=""):
    """打印分区标题(主分隔线 + 标题居中 + 副标题)。

    示例:
      ==================== 执行系统加固 ====================
      共 22 项, 预计 2 分钟
    """
    w = _width()
    text = " %s " % title
    side = (w - _display_width(text)) // 2
    if side < 2:
        side = 2
    line = "=" * side + text + "=" * (w - side - _display_width(text))
    print(line)
    if subtitle:
        sub_w = _display_width(subtitle)
        pad = (w - sub_w) // 2
        print(" " * max(pad, 0) + subtitle)


def badge(text, style="info"):
    """打印状态徽章。

    style:
      ok      绿色 [ 通过 ]
      fail    红色 [ 失败 ]
      warn    黄色 [ 警告 ]
      info    蓝色 [ 信息 ]
      high    红色 [ 高危 ]
      medium  黄色 [ 中危 ]
      low     蓝色 [ 低危 ]
    """
    color_map = {
        "ok": ("green", " 通过 "),
        "fail": ("red", " 失败 "),
        "warn": ("yellow", " 警告 "),
        "info": ("blue", " 信息 "),
        "high": ("red", " 高危 "),
        "medium": ("yellow", " 中危 "),
        "low": ("blue", " 低危 "),
    }
    color, label = color_map.get(style, ("blue", " %s " % style))
    content = "[%s]" % label
    if text:
        cprint(content + " " + text, color)
    else:
        cprint(content, color)


def status_line(item_id, description, status, severity=""):
    """打印一条加固项状态行(编号 + 描述 + 徽章 + 危害)。

    示例:
      [  1] 空口令账户检查                    [ 通过 ] 高危
    """
    id_part = "[%3d]" % item_id
    desc_part = _pad_to_width(description, 32)
    line = "%s %s" % (id_part, desc_part)
    print(line, end="")
    if status is True:
        badge("", "ok")
    elif status is False:
        badge("", "fail")
    else:
        badge("", "info")
    if severity:
        sev_style = {"high": "high", "medium": "medium", "low": "low"}.get(severity, "")
        if sev_style:
            badge("", sev_style)


def divider(char="-", width=None):
    """打印分隔线(可定制字符与宽度)。"""
    w = width or _width()
    print(char * w)


def header(title, width=None):
    """打印主标题(上下双线)。"""
    w = width or _width()
    print("=" * w)
    text = " %s " % title
    side = (w - _display_width(text)) // 2
    if side < 2:
        side = 2
    print("=" * side + text + "=" * (w - side - _display_width(text)))
    print("=" * w)


def kv_line(key, value, key_width=20):
    """打印键值对行(键对齐)。"""
    print("%s: %s" % (_pad_to_width(key, key_width), value))
