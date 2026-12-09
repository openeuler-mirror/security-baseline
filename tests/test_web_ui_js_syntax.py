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
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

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


def test_historical_escape_signatures_rendered_correctly():
    """对历史 bug 的确定特征做断言(替代不可靠的引号配对启发式)。

    曾经的真实 bug:
    - escJs 正则源码 /\\\\/g 被非 raw 三引号吞成 /\/g(未闭合, 面板全灭);
      修复后渲染结果必须含 /\\/g(浏览器视角: 单反斜杠正则)。
    - textContent 处 JS 字符串跨字面多行; 修复后必须含 '\\n' 转义拼接。
    - onclick 裸拼接 ('' + 已由 test_no_bare_quote_concat_in_rendered_js 覆盖。
    更全面的语法兜底由 test_rendered_js_passes_node_check 权威承担。
    """
    js = _rendered_js()
    # Python repr: 渲染后 JS 中 /\/g 即源码四个字符 / \ \ / g
    assert "/\\\\/g" in js, \
        "escJs 反斜杠正则被 Python 吞转义(应为 /\\/g), raw 前缀可能丢失"
    assert "replace(/\\\\/g" in js, \
        "escJs 未按预期渲染 replace(/\\/g, ...): 可能重新引入转义回归"
    # 字符串内字面换行的历史位置现在必须用 \n 转义拼接
    assert "'\\n[exit: '" in js or "\\n[exit:" in js, \
        "textContent 输出拼装缺少 \\n 转义(曾为字面换行 SyntaxError)"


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
