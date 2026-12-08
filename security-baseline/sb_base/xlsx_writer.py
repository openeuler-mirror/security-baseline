"""
(c) 2024 - Copyright CTyunOS Inc

Authors:
  wukaishun <wuksh@chinatelecom.cn>

"""

# 零依赖 XLSX 写入器: 用 zipfile + 手写 OOXML 生成最小 xlsx 文件
# 目标机 pip 装不了 openpyxl( shlex ValueError), 用内置库实现同等能力
import zipfile
import xml.sax.saxutils as saxutils


def _esc(text):
    return saxutils.escape(str(text))


def _col_letter(idx):
    """1 -> A, 2 -> B, ..."""
    result = ""
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        result = chr(65 + rem) + result
    return result


def _sheet_xml(rows, col_widths=None):
    """生成 sheet1.xml 内容。

    参数:
      rows       list[list[str]], 第一行是表头
      col_widths list[float], 可选列宽
    """
    xml = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>']
    xml.append('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">')
    if col_widths:
        xml.append('<cols>')
        for i, w in enumerate(col_widths, 1):
            xml.append('<col min="%d" max="%d" width="%s" customWidth="1"/>' % (i, i, w))
        xml.append('</cols>')
    xml.append('<sheetData>')
    for r_idx, row in enumerate(rows, 1):
        xml.append('<row r="%d">' % r_idx)
        for c_idx, cell in enumerate(row, 1):
            ref = "%s%d" % (_col_letter(c_idx), r_idx)
            # 表头加粗用内联字符串, 样式索引 1; 数据行样式索引 0
            style = ' s="1"' if r_idx == 1 else ""
            xml.append('<c r="%s"%s><is><t>%s</t></is></c>' % (ref, style, _esc(cell)))
        xml.append('</row>')
    xml.append('</sheetData></worksheet>')
    return "".join(xml)


_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"""

_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""

_WORKBOOK = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"""

_WORKBOOK_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""

_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf/></cellStyleXfs>
<cellXfs count="2"><xf/><xf fontId="1" applyFont="1"/></cellXfs>
</styleSheet>"""


def write_xlsx(path, rows, col_widths=None):
    """把 rows 写入 xlsx 文件。

    参数:
      path       输出文件路径
      rows       list[list[str]], 第一行是表头(自动加粗)
      col_widths list[float], 可选列宽
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _CONTENT_TYPES)
        z.writestr("_rels/.rels", _RELS)
        z.writestr("xl/workbook.xml", _WORKBOOK)
        z.writestr("xl/_rels/workbook.xml.rels", _WORKBOOK_RELS)
        z.writestr("xl/styles.xml", _STYLES)
        z.writestr("xl/worksheets/sheet1.xml", _sheet_xml(rows, col_widths))
