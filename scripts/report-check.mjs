#!/usr/bin/env node
// report-check.mjs — 独立校验一份已写好的赛制报告 docx
// 用法: node report-check.mjs <report.docx> [--json] [--human]
// 校验: 6 章齐全、7 字段表、字数上限、字体字号行距、占位符；
//       官方模板版式：2 节全纵向、页边距 3.17/2.54、目录 TOC 域、封面标题 26pt、
//       正文页码从 1 起、正文两端对齐、7 列表格列宽。

import { resolve } from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { run, pythonBin, parseArgs, isMainModule } from "./contest-lib.mjs";

const SCRIPT = fileURLToPath(new URL("./contest_docx.py", import.meta.url));

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const docx = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(docx)) {
    console.error("用法: node report-check.mjs <report.docx> [--json] [--human]");
    process.exit(1);
  }
  const r = run(pythonBin(), [SCRIPT, "validate", docx, "--human"]);
  if (flags.json) {
    const j = run(pythonBin(), [SCRIPT, "validate", docx]);
    console.log(j.stdout || JSON.stringify({ ok: false, errors: [j.stderr] }));
  } else {
    process.stdout.write(r.stdout || "");
    if (r.stderr) process.stderr.write(r.stderr);
  }
  process.exit(r.status === 0 ? 0 : 2);
}

if (isMainModule(import.meta.url)) main();