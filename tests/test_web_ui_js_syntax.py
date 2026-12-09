# -*- coding: utf-8 -*-
"""Web UI 渲染后 JS 语法回归测试(模块级函数风格)。

覆盖 2026-12-07 修复的面板级系统性 bug:
  web_ui.py 的 _HTML 是非 raw 三引号字符串, 内嵌 JS 的转义序列被
  Python 先吃掉一层(源码 /\\\\/g 渲染成 /\\/g, 正则未闭合; 字符串内
  字面换行未转义), 导致整个 <script> 块浏览器解析失败, 面板全灭。

  该 bug 能逃过 290 个单元测试, 是因为没有任何一个测试校验
  "渲染后"的 JS 是否仍是合法语法 —— 本文件补上这一道。

防回归点:
- _HTML 必须带 raw 前缀(不再被 Python 吃掉 JS 转义)
- 渲染后 JS 中不得出现 onclick="fn('' + x + '')" 裸拼接(自由变量)
- 渲染后 JS 不得出现字符串内字面换行
- node 可用时: 渲染后 <script> 块必须通过 node --check(软依赖)
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _sub in ("", "sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(_SRC, _sub) if _sub else _SRC
    if os.path.isdir(_p):
        sys.path.insert(0, _p)

_WEB_UI_PATH = os.path.join(_SRC, "sb_site", "web_ui.py")


def _rendered_js():
    """import web_ui 并提取渲染后(经 Python 三引号处理)的全部 script 内容。"""
    import importlib
    import web_ui
    importlib.reload(web_ui)
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", web_ui._HTML, re.S)
    assert scripts, "未从 _HTML 提取到任何 <script> 块"
    return "\n".join(scripts)


def test_html_uses_raw_prefix():
    """_HTML 必须声明为 raw 三引号(根因修复, 防 JS 转义被 Python 吞掉)。"""
    with open(_WEB_UI_PATH, encoding="utf-8") as f:
        src = f.read()
    assert '_HTML = r"""' in src, \
        "_HTML 缺少 raw 前缀, JS 转义会被 Python 三引号吞掉(面板级回归)"


def test_no_bare_quote_concat_in_rendered_js():
    """渲染后不得出现 ('' + 变量 + '') 裸拼接(onclick 内自由变量必崩)。"""
    js = _rendered_js()
    bad = re.findall(r"onclick=\"[a-zA-Z]+\('' \+", js)
    assert not bad, "渲染后存在裸引号拼接(点击必 ReferenceError): %s" % bad[:3]


def test_no_literal_newline_in_js_strings():
    """渲染后不得有 JS 字符串内字面换行(单引号串跨行即 SyntaxError)。"""
    js = _rendered_js()
    # 启发式: 逐行找奇数个未配对单引号(字符串未闭合跨行的典型特征)。
    # 转义密集行(esc/escJs 这类含大量正则与转义引号的工具函数)启发式
    # 不可靠且已由 node --check 权威覆盖, 直接跳过; 本测试专注拦截
    # 手写 HTML 拼接处(占此类 bug 全部实例)的字面换行。
    regex_lit = re.compile(r"/(?:\\.|[^/\\\n])+/[gimsuy]*")
    suspicious = []
    for ln, line in enumerate(js.split("\n"), 1):
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        if s.startswith("return String(s).replace("):
            continue  # esc/escJs 转义函数体, 交给 node --check 权威校验
        no_regex = regex_lit.sub("", line)
        stripped = no_regex.replace("\\'", "").replace('\\"', "")
        if stripped.count("'") % 2 == 1 and not s.endswith(
                ("+", ",", "{", "(", "\\", "?", ":")):
            suspicious.append((ln, s[:60]))
    assert not suspicious, \
        "渲染后存在疑似字符串内字面换行(单引号未闭合): %s" % suspicious[:5]


def test_rendered_js_passes_node_check():
    """node 可用时, 渲染后 JS 必须通过 node --check(面板级语法兜底)。"""
    node = shutil.which("node")
    if not node:
        # 软依赖: 目标机无 node 时跳过(结构类断言已由上面测试覆盖)
        return
    js = _rendered_js()
    with tempfile.NamedTemporaryFile(
            mode="w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(js)
        tmp = f.name
    try:
        proc = subprocess.run(
            [node, "--check", tmp],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, \
            "渲染后 JS 未通过 node --check:\n%s" % (proc.stderr[:800])
    finally:
        os.unlink(tmp)
