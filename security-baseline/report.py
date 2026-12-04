"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 基线扫描报告导出: 支持 html(内置模板) 与 xlsx(依赖 openpyxl, 可选)
import html
import os
import time
import socket


def _severity_of(item):
    """获取加固项危害等级, 默认 medium。"""
    return getattr(item, "severity", "medium")


def _suggestion_of(item):
    """获取加固建议, 默认按 description 生成。"""
    sug = getattr(item, "suggestion", "")
    if sug:
        return sug
    return "建议执行加固: " + (item.description or "未命名加固项")


def _current_config_of(item):
    """获取当前配置内容; 加固项可覆写 current_config() 提供精确值。

    返回值强制转 str 并截断, 防止加固项返回非字符串类型
    (如 MagicMock/自定义对象)导致报告 JSON 序列化失败。
    """
    fn = getattr(item, "current_config", None)
    if callable(fn):
        try:
            value = fn()
            if not isinstance(value, str):
                value = str(value)
            return value[:500]  # 截断防止超长
        except Exception as e:  # 报告生成不应被单个加固项的读取错误拖死
            return "(读取失败: %s)" % e
    return "-"


def _command_suggestion(item, mode="fix"):
    """生成 security-baseline 命令建议。"""
    if mode == "fix":
        return "security-baseline --mode fix --opt %d" % item.id
    return "security-baseline --mode check --opt %d" % item.id


def collect_report_data(items, check_results):
    """汇总报告数据。

    参数:
      items         catch_items() 返回的加固项字典
      check_results {id: bool} check() 结果(True=满足加固)

    返回:
      list[dict], 每个加固项一行报告数据
    """
    rows = []
    for fid in sorted(items.keys()):
        item = items[fid][0]
        satisfied = check_results.get(fid, False)
        rows.append({
            "id": fid,
            "name": items[fid][1],
            "description": item.description,
            "path": item.path or "(动态)",
            "satisfied": satisfied,
            "severity": _severity_of(item),
            "current_config": _current_config_of(item),
            "suggestion": _suggestion_of(item),
            "command": _command_suggestion(item),
        })
    return rows


def _summary(rows):
    total = len(rows)
    passed = sum(1 for r in rows if r["satisfied"])
    failed = total - passed
    high = sum(1 for r in rows if not r["satisfied"] and r["severity"] == "high")
    return {"total": total, "passed": passed, "failed": failed, "high_risk": high}


# ---------------- HTML 报告 ----------------

def render_html(rows, title="安全基线扫描报告"):
    """渲染 HTML 报告(无第三方依赖)。"""
    s = _summary(rows)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    host = socket.gethostname()

    def esc(x):
        return html.escape(str(x))

    def sev_badge(sev):
        color = {"high": "#c0392b", "medium": "#e67e22", "low": "#27ae60"}.get(sev, "#7f8c8d")
        return '<span style="background:%s;color:#fff;padding:2px 8px;border-radius:3px">%s</span>' % (color, esc(sev))

    def status_badge(ok):
        if ok:
            return '<span style="background:#27ae60;color:#fff;padding:2px 8px;border-radius:3px">满足</span>'
        return '<span style="background:#c0392b;color:#fff;padding:2px 8px;border-radius:3px">未通过</span>'

    trs = []
    for r in rows:
        trs.append(
            "<tr>"
            "<td>%d</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td><td><code>%s</code></td>"
            "</tr>" % (
                r["id"],
                esc(r["description"]),
                status_badge(r["satisfied"]),
                sev_badge(r["severity"]),
                esc(r["current_config"]),
                esc(r["suggestion"]),
                esc(r["command"]),
            )
        )

    return """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>%s</title>
<style>
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:2em;color:#2c3e50}
h1{border-bottom:3px solid #3498db;padding-bottom:.3em}
.summary{background:#ecf0f1;padding:1em;border-radius:6px;margin:1em 0}
.summary b{color:#c0392b}
table{border-collapse:collapse;width:100%%;margin-top:1em;font-size:14px}
th,td{border:1px solid #bdc3c7;padding:8px;text-align:left;vertical-align:top}
th{background:#3498db;color:#fff}
tr:nth-child(even){background:#f8f9fa}
code{background:#f4f4f4;padding:1px 4px;border-radius:3px;font-size:12px}
.meta{color:#7f8c8d;font-size:13px}
</style></head><body>
<h1>%s</h1>
<div class="meta">生成时间: %s &nbsp;|&nbsp; 主机: %s &nbsp;|&nbsp; 工具: security-baseline</div>
<div class="summary">
总项数: %d &nbsp;|&nbsp; 满足: <span style="color:#27ae60">%d</span> &nbsp;|&nbsp;
未通过: <b>%d</b> &nbsp;|&nbsp; 高危未通过: <b>%d</b>
</div>
<table>
<thead><tr><th>编号</th><th>加固项</th><th>状态</th><th>危害等级</th><th>当前配置</th><th>加固建议</th><th>命令建议</th></tr></thead>
<tbody>%s</tbody>
</table>
</body></html>""" % (esc(title), esc(title), now, esc(host), s["total"], s["passed"], s["failed"], s["high_risk"], "\n".join(trs))


# ---------------- XLSX 报告 ----------------

def _rows_to_sheet(rows, title):
    """把报告数据行转为 xlsx 表格行(含表头与汇总行)。"""
    s = _summary(rows)
    sheet = [["编号", "加固项", "状态", "危害等级", "当前配置", "加固建议", "命令建议"]]
    for r in rows:
        sheet.append([
            str(r["id"]), r["description"],
            "满足" if r["satisfied"] else "未通过",
            r["severity"], r["current_config"], r["suggestion"], r["command"],
        ])
    sheet.append([])
    sheet.append(["总项数", str(s["total"]), "满足", str(s["passed"]),
                  "未通过", str(s["failed"]), "高危未通过", str(s["high_risk"])])
    return sheet


def render_xlsx(rows, path, title="安全基线扫描报告"):
    """渲染 XLSX 报告。

    优先用 openpyxl(样式更美观); 未安装时降级到内置零依赖写入器
    (xlsx_writer, zipfile+手写 OOXML), 保证目标机无 pip 也能导出。
    """
    sheet = _rows_to_sheet(rows, title)
    col_widths = [6, 28, 8, 10, 30, 36, 40]

    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        # 降级: 内置零依赖写入器
        from xlsx_writer import write_xlsx
        write_xlsx(path, sheet, col_widths)
        return True

    # openpyxl 路径: 样式更丰富(表头上色/状态徽章色/列宽)
    wb = Workbook()
    ws = wb.active
    ws.title = "基线扫描"
    for r in sheet:
        ws.append(r)
    header_fill = PatternFill("solid", fgColor="3498DB")
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    from openpyxl.styles import PatternFill as PF
    for i, r in enumerate(rows, start=2):
        status_cell = ws.cell(row=i, column=3)
        status_cell.fill = PF("solid", fgColor="C0392B" if not r["satisfied"] else "27AE60")
        status_cell.font = Font(color="FFFFFF")
        sev_cell = ws.cell(row=i, column=4)
        sev_color = {"high": "C0392B", "medium": "E67E22", "low": "27AE60"}.get(r["severity"], "7F8C8D")
        sev_cell.fill = PF("solid", fgColor=sev_color)
        sev_cell.font = Font(color="FFFFFF")
    for i, w in enumerate(col_widths, start=1):
        ws.column_dimensions[chr(64 + i)].width = w
    wb.save(path)
    return True


# ---------------- JSON 报告 ----------------

def render_json(rows, title="安全基线扫描报告"):
    """渲染 JSON 报告(零依赖), 便于脚本/CI 消费。"""
    import json
    s = _summary(rows)
    doc = {
        "title": title,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        "summary": s,
        "items": rows,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


# ---------------- CSV 报告 ----------------

def render_csv(rows):
    """渲染 CSV 报告(零依赖, 标准库 csv), 便于 Excel/数仓导入。"""
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["编号", "加固项", "状态", "危害等级", "当前配置", "加固建议", "命令建议"])
    for r in rows:
        w.writerow([
            r["id"], r["description"],
            "满足" if r["satisfied"] else "未通过",
            r["severity"], r["current_config"], r["suggestion"], r["command"],
        ])
    return buf.getvalue()


def export_report(rows, fmt, path, title="安全基线扫描报告"):
    """导出报告。

    参数:
      fmt  "html" / "xlsx" / "json" / "csv"
      path 输出文件路径
    返回:
      (success, message)
    """
    if fmt == "html":
        content = render_html(rows, title)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return True, path
    if fmt == "json":
        content = render_json(rows, title)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return True, path
    if fmt == "csv":
        content = render_csv(rows)
        # utf-8-sig 让 Excel 正确识别中文编码
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            f.write(content)
        return True, path
    if fmt == "xlsx":
        ok = render_xlsx(rows, path, title)
        if not ok:
            return False, "xlsx 导出失败"
        return True, path
    return False, "不支持的格式: %s (支持 html/xlsx/json/csv)" % fmt
