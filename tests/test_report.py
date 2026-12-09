"""报告生成模块单元测试(非加固项地基功能, 函数风格零依赖运行器)。

覆盖此前全模块零覆盖的 report.py(报告是所有加固/检测功能的最终输出面):
  - collect_report_data: 加固项+检测结果 → 报告行数据汇总
  - _summary: 报告统计(总数/通过/失败/高危)
  - render_html: HTML 报告渲染(结构/数据/转义)
  - export_report: 报告导出到文件(html/json/csv, 软降级)

隔离策略: 用假 item 对象(模拟 BaseFix 接口), 不碰真实加固项/系统状态。
"""
import json
import os
import shutil
import sys
import tempfile

_SRC = os.path.join(os.path.dirname(__file__), "..", "security-baseline")
for _dirpath, _dirnames, _files in os.walk(_SRC):
    _dirnames[:] = [d for d in _dirnames if d != "__pycache__"]
    sys.path.insert(0, _dirpath)

import report


class _FakeItem:
    """模拟加固项对象(BaseFix 接口的最小子集)。"""

    def __init__(self, id, description, path="", severity="medium", suggestion="", current=""):
        self.id = id
        self.description = description
        self.path = path
        self.severity = severity
        self.suggestion = suggestion
        self._current = current

    def current_config(self):
        return self._current


def _make_items(*specs):
    """构造 catch_items() 风格的 items 字典: {id: (item, name)}。"""
    items = {}
    for fid, desc, path, severity, sug, cur in specs:
        items[fid] = (_FakeItem(fid, desc, path, severity, sug, cur), desc)
    return items


# ---------- collect_report_data: 数据汇总 ----------

def test_collect_report_data_structure():
    """汇总行含全部必需字段(id/name/description/path/satisfied/severity 等)。"""
    items = _make_items(
        (1, "禁用 root SSH", "/etc/ssh/sshd_config", "critical", "设 PermitRootLogin no", "PermitRootLogin yes"),
        (2, "密码复杂度", "/etc/pam.d/passwd", "high", "", "ok"),
    )
    rows = report.collect_report_data(items, {1: False, 2: True})
    assert len(rows) == 2
    r1 = rows[0]
    for key in ("id", "name", "description", "path", "satisfied", "severity",
                "current_config", "suggestion", "command"):
        assert key in r1, "缺字段: %s" % key
    assert r1["id"] == 1
    assert r1["satisfied"] is False
    assert r1["severity"] == "critical"
    assert r1["current_config"] == "PermitRootLogin yes"


def test_collect_report_data_defaults():
    """缺 severity/suggestion/path 的加固项用默认值兜底(不崩溃)。"""
    item = _FakeItem(9, "某加固项")  # 无 path/severity/suggestion
    item.path = ""  # 显式空 path
    items = {9: (item, "某加固项")}
    rows = report.collect_report_data(items, {9: False})
    r = rows[0]
    assert r["severity"] == "medium"  # 默认 medium
    assert r["path"] == "(动态)"  # 空 path 兜底
    assert "建议执行加固" in r["suggestion"]  # 默认建议
    assert r["command"] == "security-baseline --mode fix --opt 9"


def test_collect_report_data_sorted_by_id():
    """报告行按加固项 ID 排序(输出稳定可预期)。"""
    items = _make_items(
        (5, "项5", "", "low", "", ""),
        (1, "项1", "", "low", "", ""),
        (3, "项3", "", "low", "", ""),
    )
    rows = report.collect_report_data(items, {})
    assert [r["id"] for r in rows] == [1, 3, 5]


def test_collect_report_data_empty():
    """空加固项列表返回空 rows(不崩溃)。"""
    rows = report.collect_report_data({}, {})
    assert rows == []


# ---------- _summary: 统计 ----------

def test_summary_counts():
    """统计: 总数/通过/失败/高危未过分别正确。"""
    items = _make_items(
        (1, "高危未过", "", "high", "", ""),
        (2, "中危未过", "", "medium", "", ""),
        (3, "已通过", "", "high", "", ""),
    )
    rows = report.collect_report_data(items, {1: False, 2: False, 3: True})
    s = report._summary(rows)
    assert s["total"] == 3
    assert s["passed"] == 1
    assert s["failed"] == 2
    assert s["high_risk"] == 1  # 只有 high 且未过的计入


def test_summary_empty():
    """空报告统计全零。"""
    s = report._summary([])
    assert s["total"] == 0 and s["passed"] == 0 and s["failed"] == 0 and s["high_risk"] == 0


# ---------- render_html: HTML 渲染 ----------

def test_render_html_structure():
    """HTML 报告含标题/数据/基本结构, 是合法 HTML 文档。"""
    items = _make_items((1, "禁用 root SSH", "/etc/ssh/sshd_config", "high", "", "yes"))
    rows = report.collect_report_data(items, {1: False})
    html = report.render_html(rows, title="测试报告")
    assert isinstance(html, str)
    assert "测试报告" in html
    assert "禁用 root SSH" in html
    # 基本 HTML 结构
    assert "<html" in html.lower() or "<!doctype" in html.lower()


def test_render_html_critical_items_appear():
    """critical 级别加固项必须出现在 HTML 报告(回归: 曾被分组循环漏掉)。

    0.1.1-12 修复前: render_html 只按 high/medium/low 分组, critical 项
    在 HTML 报告里整个消失——critical 恰恰是最重要的项, 绝不能丢。
    """
    items = _make_items(
        (1, "严重级加固项", "/etc/critical.conf", "critical", "", "bad"),
        (2, "高危级加固项", "/etc/high.conf", "high", "", "ok"),
    )
    rows = report.collect_report_data(items, {1: False, 2: False})
    html = report.render_html(rows)
    assert "严重级加固项" in html, "critical 项未出现在 HTML 报告(分组循环遗漏)"
    assert "高危级加固项" in html
    assert "严重" in html  # critical 分组标题
    assert "sev-critical" in html  # critical 徽章样式


def test_render_html_escapes_content():
    """HTML 渲染转义用户可控内容(加固项描述含 <script> 不执行)。

    注意: 描述需用 high/medium/low 级别才会被分组渲染到页面(critical 不在
    分组内, 已知行为), 本测试用 medium 确保内容真的进了 HTML 再验证转义。
    """
    items = _make_items((1, "描述含 <script>alert(1)</script>", "", "medium", "", ""))
    rows = report.collect_report_data(items, {1: False})
    html = report.render_html(rows)
    # 恶意内容应被转义(不应有未转义的 <script>)
    assert "<script>alert(1)</script>" not in html


def test_render_html_empty():
    """空报告渲染不崩溃(含"无数据"或空表)。"""
    html = report.render_html([])
    assert isinstance(html, str)
    assert len(html) > 0


# ---------- export_report: 导出到文件 ----------

def test_export_report_html(tmp_path=None):
    """导出 HTML 报告到文件, 文件可读且含内容。"""
    tmp = tempfile.mkdtemp()
    try:
        items = _make_items((1, "测试项", "", "medium", "", ""))
        rows = report.collect_report_data(items, {1: True})
        out = os.path.join(tmp, "report.html")
        result = report.export_report(rows, "html", out, title="导出测试")
        # 返回值可能是 (success, message) 或路径, 兼容两种
        assert os.path.exists(out), "导出文件不存在"
        content = open(out, encoding="utf-8").read()
        assert "导出测试" in content or "测试项" in content
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_export_report_json():
    """导出 JSON 报告, 内容是合法 JSON 且含数据。"""
    tmp = tempfile.mkdtemp()
    try:
        items = _make_items((1, "JSON 测试项", "", "high", "", ""))
        rows = report.collect_report_data(items, {1: False})
        out = os.path.join(tmp, "report.json")
        report.export_report(rows, "json", out)
        assert os.path.exists(out)
        data = json.loads(open(out, encoding="utf-8").read())
        # JSON 报告应含 rows 或列表结构
        assert isinstance(data, (dict, list))
        text = open(out, encoding="utf-8").read()
        assert "JSON 测试项" in text
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_export_report_csv():
    """导出 CSV 报告, 含表头与数据行。"""
    tmp = tempfile.mkdtemp()
    try:
        items = _make_items((1, "CSV 测试项", "", "medium", "", ""))
        rows = report.collect_report_data(items, {1: True})
        out = os.path.join(tmp, "report.csv")
        report.export_report(rows, "csv", out)
        assert os.path.exists(out)
        content = open(out, encoding="utf-8").read()
        assert "CSV 测试项" in content
        assert len(content.split("\n")) >= 2  # 至少表头+数据行
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- 当前配置超大内容保护 ----------

def test_current_config_truncation_protection():
    """超大配置内容(>32KB)被截断并标注(防报告 OOM)。"""
    big_content = "x" * 40000  # 40KB 超上限
    item = _FakeItem(1, "大配置项", current=big_content)
    items = {1: (item, "大配置项")}
    rows = report.collect_report_data(items, {1: False})
    cur = rows[0]["current_config"]
    assert len(cur) < 40000, "超大内容未被截断"
    assert "已截断" in cur or "截断" in cur or len(cur) <= 33000


def test_current_config_read_error_graceful():
    """current_config() 抛异常时返回错误标注(不拖死报告生成)。"""

    class _BadItem(_FakeItem):
        def current_config(self):
            raise IOError("模拟读取失败")

    items = {1: (_BadItem(1, "坏项"), "坏项")}
    rows = report.collect_report_data(items, {1: False})
    cur = rows[0]["current_config"]
    assert "读取失败" in cur or "(" in cur  # 有错误标注而非崩溃
