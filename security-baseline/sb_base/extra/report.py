"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 基线扫描报告导出: 支持 html(内置模板) 与 xlsx(依赖 openpyxl, 可选)
import html
import os
import tempfile
import time
import socket


def _atomic_write(path, content, encoding="utf-8", newline=None):
    """原子写入文本文件: 先写同目录临时文件再 os.replace 改名。

    防止报告写入过程中断(磁盘满/进程被杀/断电)留下半个损坏报告文件;
    os.replace 同文件系统下原子, 要么完整新文件要么保留旧文件。
    临时文件与目标同目录(保证同一文件系统), 异常时清理临时文件。
    """
    dir_name = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(prefix=".report-", dir=dir_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            f.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _severity_of(item):
    """获取加固项危害等级, 默认 medium。"""
    return getattr(item, "severity", "medium")


def _suggestion_of(item):
    """获取加固建议, 默认按 description 生成。"""
    sug = getattr(item, "suggestion", "")
    if sug:
        return sug
    return "建议执行加固: " + (item.description or "未命名加固项")


# 当前配置内容上限保护: 防止加固项返回超大内容(如整个日志文件)导致
# 报告生成 OOM 或响应体过大; 上限取 32KB(远大于正常配置文件几 KB,
# 配置过长时不截断丢失而是完整保留, 仅对异常超大内容兜底截断并标注)
_CONFIG_MAX_CHARS = 32768


def _current_config_of(item):
    """获取当前配置内容; 加固项可覆写 current_config() 提供精确值。

    返回值强制转 str; 不再硬截断到 500 字符(配置过长时丢失信息),
    改为完整返回并加 32KB 上限保护(防异常超大内容 OOM,
    超上限时截断并追加标注提示用户查看原文件)。
    """
    fn = getattr(item, "current_config", None)
    if callable(fn):
        try:
            value = fn()
            if not isinstance(value, str):
                value = str(value)
            # 完整保留配置内容(不硬截断), 仅对异常超大内容(>32KB)兜底截断并标注
            if len(value) > _CONFIG_MAX_CHARS:
                return value[:_CONFIG_MAX_CHARS] + (
                    "\n... (内容超过 %d 字符, 已截断防止报告过大; "
                    "完整内容请查看原配置文件)" % _CONFIG_MAX_CHARS)
            return value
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
    """渲染 HTML 报告(无第三方依赖)。

    样式优化(对比旧版):
      - 顶部统计卡片 + 通过率进度条 + 高危未通过醒目提示
      - 按危害等级分组展示(high/medium/low), 组内未通过项排前,
        组头显示该组统计并可折叠
      - 搜索框实时过滤(按编号/描述/配置匹配), "只看未通过"开关
      - 当前配置超长截断展开, 表格隔行变色+悬停高亮, 返回顶部按钮
    """
    s = _summary(rows)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    host = socket.gethostname()

    def esc(x):
        return html.escape(str(x))

    def sev_badge(sev):
        label = {"critical": "严重", "high": "高", "medium": "中", "low": "低"}.get(sev, sev)
        return '<span class="badge sev-%s">%s</span>' % (esc(sev), esc(label))

    def status_badge(ok):
        if ok:
            return '<span class="badge st-ok">满足</span>'
        return '<span class="badge st-fail">未通过</span>'

    pass_rate = (s["passed"] * 100 // s["total"]) if s["total"] else 0

    # 按危害分组, 组内未通过在前(0.1.1-12 缺陷修复: critical 级也要渲染——
    # 此前只分 high/medium/low 三组, critical 项在 HTML 报告里整个消失,
    # 而 critical 恰恰是最重要的项; 由 test_report 发现并修复)
    groups_html = []
    for sev, sev_name in (("critical", "严重"), ("high", "高危"), ("medium", "中危"), ("low", "低危")):
        group_rows = [r for r in rows if r["severity"] == sev]
        if not group_rows:
            continue
        group_rows = sorted(group_rows, key=lambda r: (r["satisfied"], r["id"]))
        g_failed = sum(1 for r in group_rows if not r["satisfied"])
        trs = []
        for r in group_rows:
            cfg = str(r["current_config"])
            # 防截断: 不再硬截断到 120 字符, 配置过长时完整保留并用
            # <details> 折叠展示(默认折叠, 点击展开查看全部, 不丢信息);
            # 短配置(<=200 字符)直接完整显示, 长配置折叠
            cfg_display = ""
            if len(cfg) > 200:
                cfg_display = (
                    '<details class="cfg-more"><summary>查看完整配置(%d 字符)</summary>'
                    '<pre>%s</pre></details>') % (len(cfg), esc(cfg))
            else:
                cfg_display = '<pre class="cfg-inline">%s</pre>' % esc(cfg)
            trs.append(
                '<tr class="%s" data-search="%s">'
                "<td>%d</td><td>%s</td><td>%s</td><td>%s</td>"
                "<td>%s</td><td>%s</td><td><code>%s</code>"
                "<span class=\"cmd-copy\" onclick=\"copyCmd(this)\">复制</span></td>"
                "</tr>" % (
                    "row-fail" if not r["satisfied"] else "row-ok",
                    esc(("%d %s %s" % (r["id"], r["description"], cfg)).lower()),
                    r["id"],
                    esc(r["description"]),
                    status_badge(r["satisfied"]),
                    sev_badge(r["severity"]),
                    cfg_display,
                    esc(r["suggestion"]),
                    esc(r["command"]),
                )
            )
        groups_html.append(
            '<details class="sev-group" open>'
            '<summary><span class="badge sev-%s">%s</span> %s级项 '
            '<span class="gstat">共 %d 项, 未通过 <b>%d</b> 项</span></summary>'
            "<table><thead><tr><th>编号</th><th>加固项</th><th>状态</th>"
            "<th>危害</th><th>当前配置</th><th>加固建议</th><th>命令建议</th></tr></thead>"
            "<tbody>%s</tbody></table></details>" % (
                sev, sev_name[0], sev_name, len(group_rows), g_failed, "\n".join(trs))
        )

    return """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;color:#2c3e50;background:#f5f7fa}
.wrap{max-width:1280px;margin:0 auto;padding:1.5em}
h1{border-bottom:3px solid #3498db;padding-bottom:.3em;font-size:1.5em}
.meta{color:#7f8c8d;font-size:13px;margin-bottom:1em}
.cards{display:flex;gap:1em;flex-wrap:wrap;margin:1em 0}
.card{flex:1;min-width:140px;background:#fff;border-radius:8px;padding:1em;box-shadow:0 1px 3px rgba(0,0,0,.08);text-align:center}
.card .num{font-size:2em;font-weight:700}
.card .lbl{color:#7f8c8d;font-size:13px}
.card.total .num{color:#3498db}
.card.ok .num{color:#27ae60}
.card.fail .num{color:#c0392b}
.card.high .num{color:#e74c3c}
.bar{height:10px;background:#e0e0e0;border-radius:5px;overflow:hidden;margin:.5em 0 1.5em}
.bar>i{display:block;height:100%%;background:linear-gradient(90deg,#27ae60,#2ecc71)}
.toolbar{display:flex;gap:.8em;align-items:center;margin:1em 0;flex-wrap:wrap}
.toolbar input[type=search]{flex:1;min-width:220px;padding:8px 12px;border:1px solid #bdc3c7;border-radius:6px;font-size:14px}
.toolbar label{font-size:14px;color:#555;cursor:pointer}
.sev-group{background:#fff;border-radius:8px;margin:.8em 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.sev-group>summary{padding:.9em 1.1em;cursor:pointer;font-weight:600;list-style:none}
.sev-group>summary::-webkit-details-marker{display:none}
.sev-group>summary:hover{background:#f8fafc}
.gstat{font-weight:400;color:#7f8c8d;font-size:13px;margin-left:.6em}
.gstat b{color:#c0392b}
table{border-collapse:collapse;width:100%%;font-size:13px}
th,td{border-top:1px solid #ecf0f1;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f8fafc;color:#555;font-weight:600;position:sticky;top:0}
tr.row-fail{background:#fdf6f5}
tr.row-ok:hover,tr.row-fail:hover{background:#eef6fd}
tr.hidden{display:none}
code{background:#f4f4f4;padding:1px 4px;border-radius:3px;font-size:12px;word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:3px;color:#fff;font-size:12px}
.sev-critical{background:#7b241c}.sev-high{background:#c0392b}.sev-medium{background:#e67e22}.sev-low{background:#27ae60}
.st-ok{background:#27ae60}.st-fail{background:#c0392b}
.cfg-more summary{color:#3498db;cursor:pointer;font-size:12px}
.cfg-more pre{background:#f8f9fa;padding:8px;border-radius:4px;white-space:pre-wrap;word-break:break-all;font-size:12px;max-height:300px;overflow:auto}
.cfg-inline{background:transparent;padding:0;margin:0;white-space:pre-wrap;word-break:break-all;font-size:12px;font-family:inherit}
#top{position:fixed;right:1.5em;bottom:1.5em;background:#3498db;color:#fff;border:none;border-radius:50%%;width:44px;height:44px;font-size:20px;cursor:pointer;box-shadow:0 2px 6px rgba(0,0,0,.2);display:none}
.empty{text-align:center;color:#7f8c8d;padding:2em}
.btn{display:inline-block;padding:6px 14px;border:none;border-radius:6px;background:#3498db;color:#fff;font-size:13px;cursor:pointer}
.btn:active{transform:translateY(1px)}
.cmd-copy{cursor:pointer;color:#3498db;margin-left:4px;font-size:11px;user-select:none}
.cmd-copy:hover{text-decoration:underline}
@media print{
  body{background:#fff}
  .toolbar,#top,.cmd-copy{display:none!important}
  .sev-group{box-shadow:none;border:1px solid #ddd;break-inside:avoid}
  .sev-group>summary{cursor:default}
  .sev-group:not([open])>table{display:block!important}
  .card{box-shadow:none;border:1px solid #ddd}
  tr.row-fail{break-inside:avoid}
}
</style></head><body>
<div class="wrap">
<h1>%s</h1>
<div class="meta">生成时间: %s &nbsp;|&nbsp; 主机: %s &nbsp;|&nbsp; 工具: security-baseline</div>
<div class="cards">
<div class="card total"><div class="num">%d</div><div class="lbl">总项数</div></div>
<div class="card ok"><div class="num">%d</div><div class="lbl">满足</div></div>
<div class="card fail"><div class="num">%d</div><div class="lbl">未通过</div></div>
<div class="card high"><div class="num">%d</div><div class="lbl">高危未通过</div></div>
</div>
<div class="bar" title="通过率 %d%%%%"><i style="width:%d%%%%"></i></div>
<div class="toolbar">
<input type="search" id="q" placeholder="搜索: 编号/描述/当前配置..." oninput="filterRows()">
<label><input type="checkbox" id="onlyFail" onchange="filterRows()"> 只看未通过</label>
<button class="btn" onclick="exportFilteredCSV()">导出过滤结果为 CSV</button>
<button class="btn" onclick="window.print()" style="background:#7f8c8d">打印</button>
</div>
%s
<div class="empty hidden" id="emptyTip">无匹配项</div>
</div>
<button id="top" onclick="scrollTo(0,0)" title="返回顶部">&uarr;</button>
<script>
function filterRows(){
  var q=document.getElementById("q").value.toLowerCase();
  var onlyFail=document.getElementById("onlyFail").checked;
  var anyVisible=false;
  document.querySelectorAll("tbody tr").forEach(function(tr){
    var matchQ=!q||(tr.dataset.search||"").indexOf(q)>=0;
    var matchF=!onlyFail||tr.classList.contains("row-fail");
    var show=matchQ&&matchF;
    tr.classList.toggle("hidden",!show);
    if(show)anyVisible=true;
  });
  document.querySelectorAll(".sev-group").forEach(function(g){
    var vis=g.querySelectorAll("tbody tr:not(.hidden)").length;
    g.style.display=vis?"":"none";
  });
  document.getElementById("emptyTip").classList.toggle("hidden",anyVisible);
}
addEventListener("scroll",function(){
  document.getElementById("top").style.display=scrollY>400?"block":"none";
});
// #7 交互增强: 一键复制命令建议(点击命令旁的复制链接)
function copyCmd(btn){
  var code=btn.previousElementSibling;
  var text=code?code.textContent:"";
  function done(){btn.textContent="已复制";setTimeout(function(){btn.textContent="复制"},1500);}
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(done).catch(function(){fallbackCopy(text,done);});
  }else{fallbackCopy(text,done);}
}
function fallbackCopy(text,cb){
  var ta=document.createElement("textarea");
  ta.value=text;ta.style.position="fixed";ta.style.opacity="0";
  document.body.appendChild(ta);ta.select();
  try{document.execCommand("copy");cb&&cb();}catch(e){}
  document.body.removeChild(ta);
}
// #7: 导出当前过滤出的行为 CSV(与搜索/只看未通过联动, 便于离线二次处理)
function exportFilteredCSV(){
  var rows=[["编号","加固项","状态","危害","当前配置","加固建议","命令建议"]];
  document.querySelectorAll("tbody tr:not(.hidden)").forEach(function(tr){
    var cells=tr.querySelectorAll("td");
    if(cells.length<7)return;
    var row=[];
    for(var i=0;i<7;i++){row.push(cells[i].textContent.trim());}
    rows.push(row);
  });
  var csv=rows.map(function(r){
    return r.map(function(c){
      c=String(c).replace(/"/g,'""');
      return /[",\n]/.test(c)?'"'+c+'"':c;
    }).join(",");
  }).join("\n");
  var blob=new Blob(["\ufeff"+csv],{type:"text/csv;charset=utf-8"});
  var a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download="security-baseline-report-filtered.csv";
  document.body.appendChild(a);a.click();
  document.body.removeChild(a);URL.revokeObjectURL(a.href);
}
</script>
</body></html>""" % (
        esc(title), esc(title), now, esc(host),
        s["total"], s["passed"], s["failed"], s["high_risk"],
        pass_rate, pass_rate,
        "\n".join(groups_html),
    )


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

    防篡改签名: html/json 格式生成后自动嵌入 HMAC-SHA256 签名
    (report_sign.sign_report), 下载/验证时用 verify_report 校验完整性;
    xlsx/csv 二进制/纯文本格式暂不嵌入签名(后续可扩展)。
    """
    if fmt == "html":
        content = render_html(rows, title)
        # 防篡改签名(HTML 格式自动嵌入, 确保报告未被篡改)
        try:
            import report_sign
            content = report_sign.sign_report(content, fmt="html")
        except Exception:
            pass  # 签名失败不影响报告生成(向后兼容)
        _atomic_write(path, content)
        return True, path
    if fmt == "json":
        content = render_json(rows, title)
        # 防篡改签名(JSON 格式自动嵌入, signature 字段)
        try:
            import report_sign
            content = report_sign.sign_report(content, fmt="json")
        except Exception:
            pass  # 签名失败不影响报告生成(向后兼容)
        _atomic_write(path, content)
        return True, path
    if fmt == "csv":
        content = render_csv(rows)
        # utf-8-sig 让 Excel 正确识别中文编码
        _atomic_write(path, content, encoding="utf-8-sig", newline="")
        return True, path
    if fmt == "xlsx":
        ok = render_xlsx(rows, path, title)
        if not ok:
            return False, "xlsx 导出失败"
        return True, path
    return False, "不支持的格式: %s (支持 html/xlsx/json/csv)" % fmt
