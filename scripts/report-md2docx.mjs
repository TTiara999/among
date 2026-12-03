#!/usr/bin/env node
// report-md2docx.mjs — 人工审阅后的 Markdown 报告 → 官方模板 docx
// 流程：report-contest 默认只出 report.md；人工修改 md 后跑本脚本转 Word。
// 用法: node report-md2docx.mjs <report.md> [--out report.docx] [--json]
// 依赖: contest_docx.py + toc_fill.py（python-docx / LibreOffice / pymupdf）

import { join, dirname, resolve, basename } from "node:path";
import { existsSync, readFileSync, writeFileSync, mkdirSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { run, pythonBin, docxPython, parseArgs, isMainModule, writeJson } from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHAPTERS = ["第一章 概述", "第二章 漏洞成果汇总表", "第三章 挖掘过程", "第四章 工作亮点", "第五章 遇到的问题和解决方案", "第六章 总结"];
const CHAPTERS_ALT = ["第一章 概述", "第二章 漏洞成果汇总表", "第三章 挖掘过程", "第四章 工作亮点", "第五章 遇到的问题及解决方案", "第六章 总结"];

function splitRow(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|")) s = s.slice(0, -1);
  return s.split(/(?<!\\)\|/).map((x) => x.replace(/\\\|/g, "|").trim());
}

function isSepRow(line) {
  return /^\s*\|?[\s:|-]+\|?\s*$/.test(line) && line.includes("-");
}

function parseMd(text) {
  const lines = text.split(/\r?\n/);
  const spec = { title: "智能安全赛道", subtitle: "统一报告模板（初赛）", cover: [], chapters: [] };
  let i = 0;
  // 标题/副标题
  while (i < lines.length && !lines[i].trim()) i++;
  if (i < lines.length && /^#\s+/.test(lines[i])) spec.title = lines[i].replace(/^#\s+/, "").trim();
  i++;
  while (i < lines.length && !lines[i].trim()) i++;
  if (i < lines.length && /^##\s+/.test(lines[i]) && !/^##\s+第[一二三四五六]章/.test(lines[i])) {
    spec.subtitle = lines[i].replace(/^##\s+/, "").trim();
    i++;
  }
  // 封面表
  while (i < lines.length && !lines[i].trim()) i++;
  if (i < lines.length && lines[i].trim().startsWith("|")) {
    const rows = [];
    while (i < lines.length && lines[i].trim().startsWith("|")) {
      if (!isSepRow(lines[i])) rows.push(splitRow(lines[i]));
      i++;
    }
    if (rows.length && rows[0][0] === "字段") rows.shift();
    spec.cover = rows.filter((r) => r.length >= 2).map((r) => [r[0], r[1]]);
  }
  // 章节
  let cur = null, curSec = null;
  const flushPara = (t) => {
    if (!t.trim() || !cur) return;
    const target = curSec || cur;
    if (!target.paragraphs) target.paragraphs = [];
    target.paragraphs.push(t.trim());
  };
  while (i < lines.length) {
    const line = lines[i];
    const h2 = /^##\s+(第[一二三四五六]章[^\n]*)/.exec(line);
    if (h2) {
      const heading = h2[1].trim();
      cur = { heading, paragraphs: [] };
      curSec = null;
      spec.chapters.push(cur);
      i++;
      continue;
    }
    const h3 = /^###\s+(.+)/.exec(line);
    if (h3 && cur && cur.heading.startsWith("第三章")) {
      curSec = { heading: h3[1].trim(), paragraphs: [] };
      if (!cur.sections) cur.sections = [];
      cur.sections.push(curSec);
      i++;
      continue;
    }
    // 第二章表格
    if (cur && cur.heading.startsWith("第二章") && line.trim().startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        if (!isSepRow(lines[i])) rows.push(splitRow(lines[i]));
        i++;
      }
      if (rows.length) {
        cur.table = { headers: rows[0], rows: rows.slice(1) };
      }
      continue;
    }
    if (line.trim().startsWith("|")) { i++; continue; } // 其他表格暂不解析
    flushPara(line);
    i++;
  }
  // 只保留 6 章（容忍“问题及解决方案/问题和解决方案”写法）
  const wanted = new Set([...CHAPTERS, ...CHAPTERS_ALT]);
  spec.chapters = spec.chapters.filter((c) => wanted.has(c.heading) || /^第[一二三四五六]章/.test(c.heading));
  return spec;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const md = pos[0] ? resolve(pos[0]) : "";
  if (!md || !existsSync(md)) {
    console.error("用法: node report-md2docx.mjs <report.md> [--out report.docx] [--json]");
    process.exit(1);
  }
  const out = flags.out ? resolve(String(flags.out)) : join(dirname(md), basename(md, ".md") + ".docx");
  mkdirSync(dirname(out), { recursive: true });
  const spec = parseMd(readFileSync(md, "utf8"));
  if (!spec.chapters.length) {
    console.error("未解析到章节：请确认 md 使用 report-contest 生成的标题格式（## 第一章 …）");
    process.exit(2);
  }
  const specPath = join(tmpdir(), `among-md-spec-${process.pid}-${Date.now()}.json`);
  writeJson(specPath, spec);
  const py = pythonBin();
  const build = run(py, [join(HERE, "contest_docx.py"), "build", specPath, out]);
  if (build.status !== 0) {
    console.error(`docx 生成失败: ${(build.stderr || build.stdout || "").trim().slice(0, 800)}`);
    process.exit(2);
  }
  const toc = run(docxPython(), [join(HERE, "toc_fill.py"), out], { env: { ...process.env, PYTHONIOENCODING: "utf-8" } });
  if (toc.status !== 0) console.error(`! 目录页码回填失败: ${(toc.stderr || toc.stdout || "").trim().slice(0, 300)}`);
  const val = run(py, [join(HERE, "contest_docx.py"), "validate", out]);
  const result = { md, docx: out, spec: specPath, validate: (() => { try { return JSON.parse(val.stdout); } catch { return { ok: false, raw: val.stdout }; } })() };
  if (flags.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`已写 ${out}`);
    for (const c of result.validate.chapters || []) console.log(`  ${c.found ? "✓" : "✗"} ${c.heading}: ${c.chars}${c.limit ? "/" + c.limit : ""}`);
    if (!result.validate.ok) console.error("校验未通过:\n" + (result.validate.errors || []).join("\n"));
  }
  process.exit(result.validate.ok ? 0 : 2);
}

if (isMainModule(import.meta.url)) main();