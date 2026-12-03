#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""contest_docx.py — 赛制 6 章报告 docx 生成/校验（python-docx）

用法:
  python contest_docx.py build <spec.json> <out.docx>
  python contest_docx.py validate <report.docx> [--human]
  python contest_docx.py extract <report.docx> [--human]

格式（官方模板）:
  正文 宋体 小四 12pt，1.5 倍行距，两端对齐；一级标题 黑体 三号 16pt；二级标题 黑体 四号 14pt；
  表格文字 宋体 五号 10.5pt；A4 全纵向；页边距左右 3.17cm、上下 2.54cm；
  封面主标题 26pt；封面后目录（TOC 域）；正文页码从 1 开始，封面无页码。

依赖: python-docx（pip install python-docx）
"""

import json
import re
import sys

try:
    from docx import Document
    from docx.shared import Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_TAB_ALIGNMENT, WD_TAB_LEADER
    from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
    from docx.enum.section import WD_SECTION, WD_ORIENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
except Exception as e:  # pragma: no cover
    print(json.dumps({"ok": False, "errors": [f"python-docx 不可用: {e}（pip install python-docx）"]}, ensure_ascii=False))
    sys.exit(2)

CHAPTERS = [
    "第一章 概述",
    "第二章 漏洞成果汇总表",
    "第三章 挖掘过程",
    "第四章 工作亮点",
    "第五章 遇到的问题及解决方案",
    "第六章 总结",
]
HEADERS = ["序号", "漏洞名称", "影响版本范围", "利用前置条件", "使用效果", "漏洞成因", "PoC相对路径"]
LIMITS = {"第一章 概述": 500, "第三章 挖掘过程": 2000, "第四章 工作亮点": 500,
          "第五章 遇到的问题及解决方案": 500, "第六章 总结": 500}

CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
WORD_RE = re.compile(r"[A-Za-z0-9]+(?:[._:/-][A-Za-z0-9]+)*")
PLACEHOLDER_RE = re.compile(r"＿{2,}|_{4,}|\bTODO\b|\bTBD\b|【\s*待补充[^】]*】|<\s*(?:待填|填写|xxx|XXX)\s*>|\bXX{2,}\b|示例[:：]")


def word_count(text: str) -> int:
    return len(CJK_RE.findall(text or "")) + len(WORD_RE.findall(text or ""))


def set_run_font(run, name="宋体", size=12, bold=False, color=None):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    if color:
        run.font.color.rgb = RGBColor(*color)
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:eastAsia"), name)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)


def set_style_font(style, name, size, bold=False):
    style.font.name = name
    style.font.size = Pt(size)
    style.font.bold = bold
    rpr = style.element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:eastAsia"), name)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)


def setup_styles(doc):
    # 官方模板 Normal=11pt/1.0；正文段落由 add_body 显式覆盖为宋体小四/1.5 倍行距。
    normal = doc.styles["Normal"]
    set_style_font(normal, "宋体", 11, False)
    pf = normal.paragraph_format
    pf.line_spacing = 1.0
    pf.first_line_indent = Pt(0)
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)

    h1 = doc.styles["Heading 1"]
    set_style_font(h1, "黑体", 16, True)
    h1.paragraph_format.line_spacing = 1.5
    h1.paragraph_format.first_line_indent = Pt(0)
    h1.paragraph_format.space_before = Pt(12)
    h1.paragraph_format.space_after = Pt(6)
    h1.paragraph_format.keep_with_next = True

    h2 = doc.styles["Heading 2"]
    set_style_font(h2, "黑体", 14, True)
    h2.paragraph_format.line_spacing = 1.5
    h2.paragraph_format.first_line_indent = Pt(0)
    h2.paragraph_format.space_before = Pt(10)
    h2.paragraph_format.space_after = Pt(5)
    h2.paragraph_format.keep_with_next = True


def add_body(doc, text, bold=False, align=None, indent=True, size=12):
    p = doc.add_paragraph(style="Normal")
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.first_line_indent = Pt(24) if indent else Pt(0)
    # 官方模板正文为两端对齐（JUSTIFY）；调用方显式传入时优先。
    p.alignment = align if align is not None else WD_ALIGN_PARAGRAPH.JUSTIFY
    run = p.add_run(text)
    set_run_font(run, "宋体", size, bold)
    return p


def add_heading(doc, text, level):
    p = doc.add_paragraph(style="Heading 1" if level == 1 else "Heading 2")
    p.paragraph_format.first_line_indent = Pt(0)
    run = p.add_run(text)
    set_run_font(run, "黑体", 16 if level == 1 else 14, True)
    return p


def set_cell_text(cell, text, bold=False, size=10.5, align=WD_ALIGN_PARAGRAPH.LEFT):
    cell.text = ""
    p = cell.paragraphs[0]
    p.alignment = align
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.first_line_indent = Pt(0)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    run = p.add_run(str(text if text is not None else ""))
    set_run_font(run, "宋体", size, bold)


def set_table_borders(table):
    tbl = table._tbl
    tblPr = tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    tblPr.append(borders)


def mark_header_row(row):
    trPr = row._tr.get_or_add_trPr()
    c = OxmlElement("w:cantSplit")
    trPr.append(c)
    h = OxmlElement("w:tblHeader")
    h.set(qn("w:val"), "true")
    trPr.append(h)


def add_table(doc, headers, rows, widths_cm=None, header_bold=True):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.autofit = False
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(table)
    mark_header_row(table.rows[0])
    display_headers = ["PoC相对\n路径" if str(h).replace("\n", "") == "PoC相对路径" else h for h in headers]
    for i, h in enumerate(display_headers):
        set_cell_text(table.rows[0].cells[i], h, bold=header_bold, size=10.5, align=WD_ALIGN_PARAGRAPH.CENTER)
    for r in rows:
        cells = table.add_row().cells
        for i, v in enumerate(r[:len(headers)]):
            set_cell_text(cells[i], v, bold=False, size=10.5)
        trPr = table.rows[-1]._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
    if widths_cm:
        # 同时设置 tblGrid 列宽与单元格宽度，Word 才会按模板列宽渲染。
        for i, w in enumerate(widths_cm[:len(headers)]):
            table.columns[i].width = Cm(w)
        for row in table.rows:
            for i, w in enumerate(widths_cm[:len(headers)]):
                row.cells[i].width = Cm(w)
    else:
        total = 14.6
        for row in table.rows:
            for i in range(len(headers)):
                row.cells[i].width = Cm(round(total / len(headers), 2))
    return table


def add_page_number(section, start=None):
    section.footer.is_linked_to_previous = False
    if start is not None:
        sectPr = section._sectPr
        pgNumType = sectPr.find(qn("w:pgNumType"))
        if pgNumType is None:
            pgNumType = OxmlElement("w:pgNumType")
            sectPr.append(pgNumType)
        pgNumType.set(qn("w:start"), str(start))
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    fld_begin = OxmlElement("w:fldChar"); fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar"); fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin); run._r.append(instr); run._r.append(fld_end)
    set_run_font(run, "宋体", 10.5)


def add_toc(doc, headings=None):
    """插入“目录”页 + 静态目录条目（页码占位 0，由 toc_fill.py 渲染后回填）。"""
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Pt(0)
    p.paragraph_format.space_before = Pt(0)
    set_run_font(p.add_run("目录"), "黑体", 16, True)
    for h in (headings or []):
        p = doc.add_paragraph()
        p.paragraph_format.first_line_indent = Pt(0)
        p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.tab_stops.add_tab_stop(Cm(14.6), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        set_run_font(p.add_run(str(h)), "宋体", 12, False)
        set_run_font(p.add_run("\t0"), "宋体", 12, False)
    doc.add_page_break()


def set_page(sec, landscape=False):
    # 官方模板：A4 纵向；左右 3.17cm，上下 2.54cm。landscape 参数保留仅为兼容旧调用。
    sec.orientation = WD_ORIENT.PORTRAIT
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.54)
    sec.bottom_margin = Cm(2.54)
    sec.left_margin = Cm(3.17)
    sec.right_margin = Cm(3.17)


def build(spec_path, out_path):
    with open(spec_path, "r", encoding="utf-8") as f:
        spec = json.load(f)
    doc = Document()
    setup_styles(doc)
    sec = doc.sections[0]
    set_page(sec)
    # 封面节不设页脚；正文节从第 1 页开始编号。

    # 封面
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Pt(0)
    p.paragraph_format.space_before = Pt(60)
    set_run_font(p.add_run(spec.get("title", "智能安全赛道")), "黑体", 26, True)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Pt(0)
    p.paragraph_format.space_after = Pt(24)
    set_run_font(p.add_run(spec.get("subtitle", "统一报告模板（初赛）")), "黑体", 16, True)

    cover = spec.get("cover") or []
    if cover:
        t = doc.add_table(rows=0, cols=2)
        t.style = "Table Grid"
        t.autofit = False
        set_table_borders(t)
        for label, value in cover:
            cells = t.add_row().cells
            set_cell_text(cells[0], label, bold=True, size=12, align=WD_ALIGN_PARAGRAPH.CENTER)
            set_cell_text(cells[1], value, bold=False, size=12)
            cells[0].width = Cm(4.5)
            cells[1].width = Cm(11.5)
        doc.add_paragraph()

    note = spec.get("note")
    if note:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.first_line_indent = Pt(0)
        set_run_font(p.add_run(note), "宋体", 10.5, False)

    # 正文节：封面之后新起一节，页码从 1 开始；目录在正文节第 1 页。
    body_sec = doc.add_section(WD_SECTION.NEW_PAGE)
    set_page(body_sec)
    add_page_number(body_sec, start=1)
    chapters = spec.get("chapters", [])
    add_toc(doc, [ch["heading"] for ch in chapters])

    for idx, ch in enumerate(chapters):
        add_heading(doc, ch["heading"], 1)
        for text in ch.get("paragraphs", []) or []:
            if str(text).strip():
                add_body(doc, text)
        if ch.get("table"):
            tb = ch["table"]
            if len(tb.get("headers", [])) == 7:
                # 官方模板 7 列宽度（cm）：0.56/1.05/1.18/2.81/2.47/3.29/3.60
                widths = [0.56, 1.05, 1.18, 2.81, 2.47, 3.29, 3.60]
            else:
                widths = tb.get("widths_cm")
            add_table(doc, tb.get("headers", []), tb.get("rows", []), widths)
            doc.add_paragraph()
        for s in ch.get("sections", []) or []:
            add_heading(doc, s["heading"], 2)
            for text in s.get("paragraphs", []) or []:
                if str(text).strip():
                    add_body(doc, text)
            if s.get("table"):
                tb = s["table"]
                add_table(doc, tb.get("headers", []), tb.get("rows", []), tb.get("widths_cm"))
                doc.add_paragraph()

    # 让 Word/WPS 打开时自动更新目录域
    try:
        settings = doc.settings.element
        for el in settings.findall(qn("w:updateFields")):
            settings.remove(el)
        update = OxmlElement("w:updateFields")
        update.set(qn("w:val"), "true")
        settings.append(update)
    except Exception:
        pass

    doc.save(out_path)
    print(json.dumps({"ok": True, "out": out_path}, ensure_ascii=False))


def iter_block_items(doc):
    """按文档顺序产出段落与表格。"""
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    body = doc.element.body
    for child in body.iterchildren():
        if child.tag == qn("w:p"):
            yield Paragraph(child, doc)
        elif child.tag == qn("w:tbl"):
            yield Table(child, doc)


def style_name(p):
    try:
        return p.style.name or ""
    except Exception:
        return ""


def run_font(run):
    name = run.font.name
    rpr = run._element.find(qn("w:rPr"))
    east = None
    if rpr is not None:
        rfonts = rpr.find(qn("w:rFonts"))
        if rfonts is not None:
            east = rfonts.get(qn("w:eastAsia"))
    return east or name or ""


MIN_CHARS = {"第一章 概述": 150, "第三章 挖掘过程": 600, "第四章 工作亮点": 120,
             "第五章 遇到的问题及解决方案": 120, "第六章 总结": 120}
HARD_FLOOR = 50  # 低于此值视为空章节（B2）


def validate(path):
    doc = Document(path)
    errors, warnings = [], []
    heading_texts = []
    chapter_stats = {}
    current = None
    table_info = None
    cover_labels = []
    placeholders = []
    body_samples = []
    h1_samples, h2_samples = [], []
    table_font = None

    for block in iter_block_items(doc):
        if block.__class__.__name__ == "Table":
            rows = len(block.rows)
            cols = len(block.columns)
            headers = [c.text.strip().replace("\n", "") for c in block.rows[0].cells] if rows else []
            # B1: 表格文本计入所属章节字数（第二章不限字数，跳过）
            if current and current in CHAPTERS and current != "第二章 漏洞成果汇总表":
                chapter_stats.setdefault(current, {"chars": 0, "found": True})
                for r in block.rows:
                    for c in r.cells:
                        chapter_stats[current]["chars"] += word_count(c.text)
            # 封面表（B3）：首列为 赛题名称/队伍编号/参赛单位
            if cols == 2 and rows and "赛题名称" in [c.text.strip() for c in block.rows[0].cells]:
                cover_labels = [block.rows[i].cells[0].text.strip() for i in range(rows)]
            # B3: 7 列汇总表字体抽样（宋体 五号 10.5pt）
            if len(headers) == 7 and rows > 1 and table_font is None:
                cell = block.rows[1].cells[0]
                for p in cell.paragraphs:
                    for r in p.runs:
                        if r.text.strip():
                            rpr = r._element.find(qn("w:rPr"))
                            east = None
                            if rpr is not None:
                                rf = rpr.find(qn("w:rFonts"))
                                if rf is not None:
                                    east = rf.get(qn("w:eastAsia"))
                            table_font = {"font": east or r.font.name, "size": r.font.size.pt if r.font.size else None}
                            break
                    if table_font:
                        break
            if len(headers) == 7:
                table_info = {"rows": rows, "cols": cols, "headers": headers, "header_ok": headers == HEADERS}
                if headers != HEADERS:
                    errors.append(f"汇总表表头不符: {headers}")
            continue

        text = block.text.strip()
        sname = style_name(block)
        level = 1 if sname in ("Heading 1", "标题 1") else (2 if sname in ("Heading 2", "标题 2") else 0)
        if level:
            heading_texts.append(text)
            current = text if level == 1 else current
            if level == 1 and text in CHAPTERS:
                chapter_stats.setdefault(text, {"chars": 0, "found": True})
            # 记录字体样本
            runs = [r for r in block.runs if r.text.strip()]
            if runs:
                sample = {"text": text[:20], "font": run_font(runs[0]), "size": runs[0].font.size.pt if runs[0].font.size else None}
                (h1_samples if level == 1 else h2_samples).append(sample)
            continue

        if not text:
            continue
        if current and current in chapter_stats:
            chapter_stats[current]["chars"] += word_count(text)
        if len(body_samples) < 3 and current in CHAPTERS:
            runs = [r for r in block.runs if r.text.strip()]
            if runs:
                body_samples.append({
                    "text": text[:20],
                    "font": run_font(runs[0]),
                    "size": runs[0].font.size.pt if runs[0].font.size else None,
                    "line_spacing": block.paragraph_format.line_spacing,
                })

    found_chapters = [h for h in heading_texts if h in CHAPTERS]
    missing = [c for c in CHAPTERS if c not in found_chapters]
    if missing:
        errors.append(f"缺章节: {', '.join(missing)}")

    for c in CHAPTERS:
        chapter_stats.setdefault(c, {"chars": 0, "found": c in found_chapters})
        if c in LIMITS and chapter_stats[c]["chars"] > LIMITS[c]:
            errors.append(f"{c} 字数 {chapter_stats[c]['chars']} 超过上限 {LIMITS[c]}")
        # B2: 空章节硬地板 + 建议下限（第二章行数另查）
        if c in MIN_CHARS:
            if chapter_stats[c]["found"] and chapter_stats[c]["chars"] < HARD_FLOOR:
                errors.append(f"{c} 仅 {chapter_stats[c]['chars']} 字——空章节（评分'六章结构完备'直接掉档）")
            elif chapter_stats[c]["found"] and chapter_stats[c]["chars"] < MIN_CHARS[c]:
                warnings.append(f"{c} 仅 {chapter_stats[c]['chars']} 字（建议 ≥{MIN_CHARS[c]}）")

    summary_table = table_info
    if summary_table is None:
        errors.append("未找到 7 列漏洞成果汇总表")
    elif summary_table["rows"] - 1 < 1:
        # A8: 空靶豁免——第一章如实声明"未确认有效 0day"时降为警告
        empty_declared = any("未确认" in p.text and "0day" in p.text for p in doc.paragraphs)
        if empty_declared:
            warnings.append("汇总表 0 数据行（空靶模式：第一章已声明未确认有效 0day）")
        else:
            errors.append("汇总表没有数据行")

    # B3: 封面表三字段
    need_cover = ["赛题名称", "队伍编号", "参赛单位"]
    if not cover_labels:
        errors.append("缺封面表（赛题名称/队伍编号/参赛单位）")
    else:
        for lab in need_cover:
            if lab not in cover_labels:
                errors.append(f"封面表缺字段: {lab}")

    # B3: 汇总表字体（宋体 五号 10.5pt）
    if table_font:
        fnt = str(table_font.get("font") or "")
        sz = table_font.get("size")
        if fnt and "宋体" not in fnt and "SimSun" not in fnt:
            errors.append(f"汇总表字体不是宋体: {fnt}")
        if sz and abs(float(sz) - 10.5) > 0.01:
            errors.append(f"汇总表字号不是五号(10.5pt): {sz}")

    # B3: 页边距（官方模板：左右 3.17cm，上下 2.54cm）
    for i, sec in enumerate(doc.sections):
        try:
            vals = [sec.top_margin.cm, sec.bottom_margin.cm, sec.left_margin.cm, sec.right_margin.cm]
            expected = [2.54, 2.54, 3.17, 3.17]
            if any(abs(v - e) > 0.08 for v, e in zip(vals, expected)):
                errors.append(f"第 {i + 1} 节页边距非模板值(上/下 2.54, 左/右 3.17): {[round(v, 2) for v in vals]}")
        except Exception:
            warnings.append(f"第 {i + 1} 节读不到页边距")

    # 官方模板版式硬门：2 节、全纵向、目录域、封面标题 26pt、正文 1 起页码、正文两端对齐
    if len(doc.sections) != 2:
        warnings.append(f"节数为 {len(doc.sections)}，官方模板为 2 节（封面 + 正文）")
    for i, sec in enumerate(doc.sections):
        if sec.orientation != WD_ORIENT.PORTRAIT:
            errors.append(f"第 {i + 1} 节不是纵向页面（官方模板全纵向）")
    xml = doc.element.xml
    has_toc_label = any(p.text.strip() == "目录" for p in doc.paragraphs)
    has_toc_entries = any("\t" in p.text and p.text.split("\t", 1)[0].strip().startswith("第") for p in doc.paragraphs)
    if "TOC" not in xml and not (has_toc_label and has_toc_entries):
        errors.append("缺目录——官方模板封面后有“目录”页（含章节页码）")
    cover_title = next((p for p in doc.paragraphs if p.text.strip() == "智能安全赛道"), None)
    if cover_title and cover_title.runs:
        csz = cover_title.runs[0].font.size.pt if cover_title.runs[0].font.size else None
        if csz and abs(float(csz) - 26) > 0.1:
            warnings.append(f"封面主标题字号 {csz}pt，官方模板为 26pt")
    if len(doc.sections) >= 2:
        body_sec = doc.sections[1]
        pg = body_sec._sectPr.find(qn("w:pgNumType"))
        start = pg.get(qn("w:start")) if pg is not None else None
        if str(start) != "1":
            warnings.append(f"正文节页码起始为 {start!r}，官方模板从 1 开始")
        if "PAGE" not in body_sec.footer._element.xml:
            errors.append("正文节页脚缺 PAGE 页码域")
        if "PAGE" in doc.sections[0].footer._element.xml:
            warnings.append("封面节出现页码；官方模板封面无页码")

    in_body = False
    total_body = justified = 0
    for p in doc.paragraphs:
        if style_name(p) in ("Heading 1", "标题 1") and p.text.strip() in CHAPTERS:
            in_body = True
        if in_body and style_name(p) == "Normal" and p.text.strip():
            total_body += 1
            if p.alignment == WD_ALIGN_PARAGRAPH.JUSTIFY:
                justified += 1
    if total_body and justified / total_body < 0.8:
        warnings.append(f"正文两端对齐比例 {justified}/{total_body}，官方模板要求正文两端对齐")

    # 7 列汇总表列宽（官方模板值，容差 0.35cm）
    for t in doc.tables:
        if len(t.columns) == 7:
            try:
                widths = [g.w.cm if g.w else None for g in t._tbl.tblGrid.gridCol_lst]
                expected = [0.56, 1.05, 1.18, 2.81, 2.47, 3.29, 3.60]
                if len(widths) == 7 and all(w is not None for w in widths):
                    if any(abs(w - e) > 0.35 for w, e in zip(widths, expected)):
                        warnings.append(f"7 列汇总表列宽 {[round(w, 2) for w in widths]} 与模板 {expected} 有偏差")
            except Exception:
                pass
            break

    # 全文占位符
    all_text = []
    for block in iter_block_items(doc):
        if block.__class__.__name__ == "Table":
            for row in block.rows:
                for cell in row.cells:
                    all_text.append(cell.text)
        else:
            all_text.append(block.text)
    full = "\n".join(all_text)
    for m in PLACEHOLDER_RE.finditer(full):
        placeholders.append(m.group(0))

    body = body_samples[0] if body_samples else {}
    h1 = h1_samples[0] if h1_samples else {}
    h2 = h2_samples[0] if h2_samples else {}
    fmt = {
        "body_font": body.get("font"),
        "body_size": body.get("size"),
        "body_line_spacing": body.get("line_spacing"),
        "h1_font": h1.get("font"), "h1_size": h1.get("size"),
        "h2_font": h2.get("font"), "h2_size": h2.get("size"),
    }
    if body.get("font") and "宋体" not in body.get("font", "") and "SimSun" not in body.get("font", ""):
        errors.append(f"正文中文字体不是宋体: {body.get('font')}")
    if body.get("size") and abs(float(body["size"]) - 12) > 0.01:
        errors.append(f"正文字号不是小四(12pt): {body['size']}")
    if body.get("line_spacing") and abs(float(body["line_spacing"]) - 1.5) > 0.01:
        errors.append(f"正文行距不是1.5倍: {body['line_spacing']}")
    if h1.get("font") and "黑体" not in h1.get("font", "") and "SimHei" not in h1.get("font", ""):
        errors.append(f"一级标题字体不是黑体: {h1.get('font')}")
    if h1.get("size") and abs(float(h1["size"]) - 16) > 0.01:
        errors.append(f"一级标题字号不是三号(16pt): {h1['size']}")
    if h2.get("font") and "黑体" not in h2.get("font", "") and "SimHei" not in h2.get("font", ""):
        errors.append(f"二级标题字体不是黑体: {h2.get('font')}")
    if h2.get("size") and abs(float(h2["size"]) - 14) > 0.01:
        errors.append(f"二级标题字号不是四号(14pt): {h2['size']}")
    if placeholders:
        errors.append(f"发现占位符 {len(placeholders)} 处: {', '.join(sorted(set(placeholders))[:8])}")

    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "chapters": [{"heading": c, "found": chapter_stats[c]["found"], "chars": chapter_stats[c]["chars"], "limit": LIMITS.get(c)} for c in CHAPTERS],
        "headings": heading_texts,
        "table": summary_table,
        "format": fmt,
        "placeholders": sorted(set(placeholders)),
        "body_samples": body_samples,
    }


def extract(path):
    doc = Document(path)
    out = {"headings": [], "paragraphs": [], "tables": [], "full_text": ""}
    current = None
    texts = []
    for block in iter_block_items(doc):
        if block.__class__.__name__ == "Table":
            rows = [[c.text.strip() for c in row.cells] for row in block.rows]
            out["tables"].append({"rows": rows, "cols": len(rows[0]) if rows else 0})
            for r in rows:
                for c in r:
                    texts.append(c)
            continue
        t = block.text.strip()
        if not t:
            continue
        sname = style_name(block)
        if sname in ("Heading 1", "标题 1", "Heading 2", "标题 2"):
            out["headings"].append({"text": t, "level": 1 if sname in ("Heading 1", "标题 1") else 2})
            current = t
        out["paragraphs"].append({"chapter": current, "text": t, "style": sname})
        texts.append(t)
    out["full_text"] = "\n".join(texts)
    return out


def main():
    if len(sys.argv) < 3:
        print(json.dumps({"ok": False, "errors": ["用法: contest_docx.py build <spec.json> <out.docx> | validate <docx> | extract <docx>"]}, ensure_ascii=False))
        sys.exit(1)
    cmd = sys.argv[1]
    path = sys.argv[2]
    if cmd == "build":
        if len(sys.argv) < 4:
            print(json.dumps({"ok": False, "errors": ["build 需要输出路径"]}, ensure_ascii=False)); sys.exit(1)
        build(path, sys.argv[3])
        return
    if cmd == "validate":
        r = validate(path)
    elif cmd == "extract":
        r = extract(path)
    else:
        print(json.dumps({"ok": False, "errors": [f"未知命令: {cmd}"]}, ensure_ascii=False)); sys.exit(1)
    if "--human" in sys.argv:
        if cmd == "validate":
            print(f"结论: {'通过' if r['ok'] else '不通过'}")
            for c in r["chapters"]:
                over = c["limit"] and c["chars"] > c["limit"]
                mark = "✓" if (c["found"] and not over) else "✗"
                print(f"  {mark} {c['heading']}: {c['chars']}/{c['limit'] if c['limit'] else '-'} 字{' 缺' if not c['found'] else ''}{' 超限' if over else ''}")
            print(f"格式: {r['format']}")
            for e in r["errors"]:
                print(f"  ✗ {e}")
        else:
            for h in r["headings"]:
                print(("  " * (h["level"] - 1)) + h["text"])
    else:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    sys.exit(0 if (cmd != "validate" or r["ok"]) else 2)


if __name__ == "__main__":
    main()