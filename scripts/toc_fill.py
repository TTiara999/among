#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""toc_fill.py — 用 LibreOffice 渲染 PDF，回填静态目录页码（官方模板：目录带页码）。

用法:
  python toc_fill.py <report.docx> [--headings "第一章 概述,第二章 ..."]
依赖: python-docx、pymupdf(fitz)、LibreOffice(soffice)。缺依赖时退出 0 并保留占位 0。
"""
import json
import os
import re
import subprocess
import sys
import tempfile

try:
    from docx import Document
    from docx.shared import Pt
except Exception as e:  # pragma: no cover
    print(json.dumps({"ok": False, "warning": f"python-docx 不可用: {e}"}, ensure_ascii=False))
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
try:
    from contest_docx import set_run_font
except Exception:
    def set_run_font(run, name="宋体", size=12, bold=False, color=None):
        run.font.name = name
        run.font.size = Pt(size)
        run.font.bold = bold


def find_soffice():
    for p in (os.environ.get("SOFFICE"),
              r"C:\Program Files\LibreOffice\program\soffice.exe",
              r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
              "/usr/bin/soffice", "/usr/lib/libreoffice/program/soffice"):
        if p and os.path.exists(p):
            return p
    return None


def headings_from_doc(doc):
    out = []
    for p in doc.paragraphs:
        if p.style and p.style.name in ("Heading 1", "标题 1") and p.text.strip():
            t = p.text.strip()
            if t.startswith("第") and "章" in t:
                out.append(t)
    return out


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "warning": "用法: toc_fill.py <report.docx> [--headings ...]"}, ensure_ascii=False))
        sys.exit(0)
    docx_path = os.path.abspath(sys.argv[1])
    headings = None
    if "--headings" in sys.argv:
        i = sys.argv.index("--headings")
        if i + 1 < len(sys.argv):
            headings = [x.strip() for x in sys.argv[i + 1].split(",") if x.strip()]

    soffice = find_soffice()
    if not soffice:
        print(json.dumps({"ok": False, "warning": "未找到 soffice，目录页码保留占位 0"}, ensure_ascii=False))
        sys.exit(0)
    try:
        import fitz  # pymupdf
    except Exception:
        try:
            import pymupdf as fitz
        except Exception as e:
            print(json.dumps({"ok": False, "warning": f"pymupdf 不可用: {e}；目录页码保留占位 0"}, ensure_ascii=False))
            sys.exit(0)

    doc = Document(docx_path)
    if not headings:
        headings = headings_from_doc(doc)

    tmp = tempfile.mkdtemp(prefix="among-toc-")
    profile = os.path.join(tmp, "lo-profile")
    os.makedirs(profile, exist_ok=True)
    try:
        subprocess.run(
            [soffice, "--headless", f"-env:UserInstallation={__import__('pathlib').Path(profile).as_uri()}",
             "--convert-to", "pdf", "--outdir", tmp, docx_path],
            capture_output=True, timeout=180,
        )
    except Exception as e:
        print(json.dumps({"ok": False, "warning": f"PDF 渲染失败: {e}"}, ensure_ascii=False))
        sys.exit(0)

    pdf_path = os.path.join(tmp, os.path.splitext(os.path.basename(docx_path))[0] + ".pdf")
    if not os.path.exists(pdf_path):
        print(json.dumps({"ok": False, "warning": "PDF 未生成，目录页码保留占位 0"}, ensure_ascii=False))
        sys.exit(0)

    pdf = fitz.open(pdf_path)
    norm = lambda s: re.sub(r"\s+", "", s or "")
    # 找到目录页：含“目录”的页；正文从目录页之后开始。封面不编号，正文目录页=1。
    body_start = 1
    toc_pages = []
    for i in range(len(pdf)):
        if "目录" in norm(pdf[i].get_text()) and "第一章概述" in norm(pdf[i].get_text()):
            body_start = i + 1
            toc_pages.append(i)
    pages = {}
    debug_pages = []
    for h in headings:
        target = norm(h)
        page_no = None
        for i in range(body_start, len(pdf)):
            lines = [norm(x) for x in pdf[i].get_text().splitlines()]
            if target and any(l == target or l.startswith(target) for l in lines):
                page_no = i  # 封面不编号：PDF 0-based index == 打印页码
                break
        pages[h] = page_no
        debug_pages.append({"heading": h, "page": page_no})

    changed = 0
    for p in doc.paragraphs:
        text = p.text
        if "\t" not in text:
            continue
        first = text.split("\t", 1)[0].strip()
        if first in pages and pages[first]:
            p.text = f"{first}\t{pages[first]}"
            for r in p.runs:
                set_run_font(r, "宋体", 12, False)
            changed += 1
    pdf_pages_count = len(pdf)
    doc.save(docx_path)
    pdf.close()
    print(json.dumps({"ok": changed > 0, "changed": changed, "pages": pages,
                      "pdf_pages": pdf_pages_count, "body_start": body_start, "toc_pages": toc_pages,
                      "debug": debug_pages}, ensure_ascii=False))


if __name__ == "__main__":
    main()