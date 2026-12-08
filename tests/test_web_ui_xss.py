# -*- coding: utf-8 -*-
"""Web UI XSS 防护回归测试(模块级函数风格)。

覆盖 2026-12 修复: web_ui.py 全文无 HTML 转义, 后端可控数据
(服务名/进程命令行/日志/cron 命令/分组名/快照 ID 等)直接拼 innerHTML
造成存储型 XSS。

防回归点:
- esc()/escJs() 转义函数存在于前端代码中
- esc() 覆盖全部 5 个 HTML 元字符(& < > " ')
- 高风险渲染函数(services/items/logs/groups/processes/cron)都经过 esc()
- 用户可控 path 参数的 API 调用走 encodeURIComponent
"""

import os
import re
import sys

# 包结构拆分后 web_ui.py 位于 sb_site 子包; sys.path 加全部子目录
_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _sub in ("", "sb_base", "sb_extra", "sb_improve", "sb_site"):
    _p = os.path.join(_SRC, _sub) if _sub else _SRC
    if os.path.isdir(_p):
        sys.path.insert(0, _p)

_WEB_UI_PATH = os.path.join(_SRC, "sb_site", "web_ui.py")


def _load_js():
    with open(_WEB_UI_PATH, encoding="utf-8") as f:
        return f.read()


def test_esc_function_exists():
    """esc() 转义函数必须存在(被移除即重新打开 XSS 面)。"""
    js = _load_js()
    assert "function esc(" in js, "esc() 转义函数缺失"
    assert "function escJs(" in js, "escJs() JS 字符串转义函数缺失"


def test_esc_covers_all_html_metachars():
    """esc() 必须转义全部 5 个 HTML 元字符(& < > " ')。"""
    js = _load_js()
    # 提取 esc 函数体
    m = re.search(r"function esc\(s\)\s*\{(.*?)\n\}", js, re.S)
    assert m, "无法提取 esc() 函数体"
    body = m.group(1)
    for entity in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
        assert entity in body, "esc() 缺少 %s 转义" % entity


def test_escjs_handles_quotes_and_angle_brackets():
    """escJs() 必须处理引号(断出字符串)与 <>(防 </script> 闭合)。"""
    js = _load_js()
    m = re.search(r"function escJs\(s\)\s*\{(.*?)\n\}", js, re.S)
    assert m, "无法提取 escJs() 函数体"
    body = m.group(1)
    assert "\\\\'" in body or "\\x27" in body or "\\\\\"" in body, \
        "escJs() 缺少引号转义: %s" % body
    assert "\\x3c" in body or "\\x3C" in body, "escJs() 缺少 < 转义(防 </script>)"


def test_service_table_uses_esc():
    """服务表(最高风险: 服务名本地用户可控)必须经 esc()/escJs()。"""
    js = _load_js()
    assert "esc(s.name)" in js, "服务名未转义"
    assert "escJs(s.name)" in js, "服务名 onclick 参数未转义"
    assert "esc((s.description || '')" in js or "esc(s.description" in js, \
        "服务描述未转义"


def test_items_table_uses_esc():
    """加固项表(description/severity 来自模板文件)必须经 esc()。"""
    js = _load_js()
    assert "esc(it.description)" in js, "加固项描述未转义"
    assert "esc(it.severity)" in js, "危害等级未转义"


def test_log_tables_use_esc():
    """日志表(命令/操作者/详情可控)必须经 esc()。"""
    js = _load_js()
    assert "esc(e.command)" in js, "日志命令未转义"
    assert "esc(e.operator)" in js, "操作者未转义"
    assert "esc(e.detail" in js or "esc(e.detail || '')" in js, "日志详情未转义"


def test_groups_and_snapshots_use_esc():
    """分组名/快照 ID/路径必须经 esc()。"""
    js = _load_js()
    assert "esc(g.name)" in js, "分组名未转义"
    assert "escJs(g.name)" in js, "分组名 onclick 参数未转义"
    assert "esc(d.snapshot_id)" in js or "esc(s.snapshot_id)" in js, "快照 ID 未转义"


def test_process_views_use_esc():
    """进程视图(进程名/命令行最可控)必须经 esc()。"""
    js = _load_js()
    assert "esc(p.user)" in js, "进程用户名未转义"
    assert "esc(node.name)" in js, "进程树节点名未转义"
    assert "esc(child.name)" in js, "子进程名未转义"


def test_cron_table_uses_esc():
    """cron 表(schedule/command 用户可写)必须经 esc()。"""
    js = _load_js()
    assert "esc(job.schedule)" in js, "cron schedule 未转义"
    assert "esc(job.file)" in js, "cron file 未转义"


def test_api_path_params_encoded():
    """用户可控 path 参数(服务名/快照/分组)必须走 encodeURIComponent。"""
    js = _load_js()
    assert "encodeURIComponent(name)" in js, "API path name 参数未编码"
    assert "encodeURIComponent(sid)" in js, "API path sid 参数未编码"


def test_no_raw_dangerous_join_separator():
    """禁止未 esc 的 '</code>, <code>' join(HTML 结构注入)。"""
    js = _load_js()
    # 允许的形式: (x || []).map(esc).join('</code>, <code>')
    bad = re.findall(r"\.join\('</code>, <code>'\)", js)
    for m in bad:
        # 检查该 join 的调用方是否带 .map(esc)
        idx = js.find(m)
        context = js[max(0, idx - 60):idx]
        assert ".map(esc)" in context, \
            "存在未 esc 的 HTML 结构 join: ...%s" % context[-40:]
