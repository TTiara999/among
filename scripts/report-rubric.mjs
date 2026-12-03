#!/usr/bin/env node
// report-rubric.mjs — 报告 10 分制启发式评分（对齐官方 6 章/7 字段/50 分报告要求）
// 说明：这是“内容厚度 + 结构 + 一致性”的启发式打分，不是评委主观分；用于发现自己报告的木桶短板。
// 用法:
//   node report-rubric.mjs <工作区> --docx <report.docx> [--min 8] [--json]
// 输出: report-rubric.json / REPORT-RUBRIC.md
// 退出码: 0=达到 min; 2=低于 min 或报告有硬错误

import { join, resolve } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  loadFindings, run, pythonBin, parseArgs, isMainModule, writeJson,
} from "./contest-lib.mjs";

const DOCX = fileURLToPath(new URL("./contest_docx.py", import.meta.url));

function ratio(n, d) { return d > 0 ? n / d : 0; }
function clamp(x, lo = 0, hi = 1) { return Math.max(lo, Math.min(hi, x)); }

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const docx = flags.docx ? resolve(String(flags.docx)) : join(ws, "report.docx");
  const min = Number(flags.min || 8);
  if (!pos[0] || !existsSync(ws) || !existsSync(docx)) {
    console.error("用法: node report-rubric.mjs <工作区> --docx <report.docx> [--min 8] [--json]");
    process.exit(1);
  }
  const env = { ...process.env, PYTHONIOENCODING: "utf-8" };
  const exR = run(pythonBin(), [DOCX, "extract", docx], { env });
  const vaR = run(pythonBin(), [DOCX, "validate", docx], { env });
  if (exR.status !== 0 || vaR.status !== 0) {
    console.error((exR.stderr || vaR.stderr || "contest_docx 调用失败").slice(0, 800));
    process.exit(2);
  }
  let ex, va;
  try { ex = JSON.parse(exR.stdout); va = JSON.parse(vaR.stdout); }
  catch (e) { console.error("解析 contest_docx 输出失败: " + e.message); process.exit(2); }

  const ch = Object.fromEntries((va.chapters || []).map((c) => [c.heading, c]));
  const get = (name) => ch[name] || { chars: 0, found: false };
  const placeholders = va.placeholders || [];
  const errors = va.errors || [];
  const table = (ex.tables || []).find((t) => t.cols === 7);
  const rows = table ? (table.rows || []).slice(1) : [];
  const findings = loadFindings(ws);
  const confirmed = findings.filter((f) => ["confirmed", "playbooked"].includes(String(f.status || "").toLowerCase()));
  const expectedRows = Math.min(10, Math.max(1, confirmed.length));

  const parts = {};
  // 1) 结构 2 分：6 章 + 无占位符 + 无硬错误
  const found = (va.chapters || []).filter((c) => c.found).length;
  parts.structure = Number((1.0 * ratio(found, 6) + (placeholders.length ? 0 : 0.5) + (errors.length ? 0 : 0.5)).toFixed(2));

  // 2) 第二章 2 分：7 列 + CVSS 首行 + PoC 路径 + 行数
  const cvssRows = rows.filter((r) => /CVSS\s*3\.1/i.test(String(r[4] || ""))).length;
  const pocRows = rows.filter((r) => String(r[6] || "").trim() && !/待补充/.test(String(r[6] || ""))).length;
  parts.table = Number((
    0.5 * (table && rows.length >= 1 ? 1 : 0) +
    0.5 * ratio(cvssRows, rows.length) +
    0.5 * ratio(pocRows, rows.length) +
    0.5 * (rows.length >= expectedRows ? 1 : ratio(rows.length, expectedRows))
  ).toFixed(2));

  // 3) 第三章 2 分：厚度 + 漏斗数字 + 工具/方法关键词
  const c3 = get("第三章 挖掘过程").chars || 0;
  const c3text = ex.full_text || (ex.paragraphs || []).filter((p) => p.chapter === "第三章 挖掘过程").map((p) => p.text).join("\n");
  const depth = c3 >= 1200 ? 1.0 : c3 >= 800 ? 0.8 : c3 >= 500 ? 0.5 : c3 >= 200 ? 0.25 : 0;
  const numbers = /\d/.test(c3text) ? 0.5 : 0;
  const methods = /(among|burp|semgrep|grep|静态|动态|污点|守卫|矩阵|审计|fuzz|工具)/i.test(c3text) ? 0.5 : 0;
  parts.method = Number((depth + numbers + methods).toFixed(2));

  // 4) 根因深度 2 分：成因列含 file:line/扩展名/修复点
  const rootRows = rows.filter((r) => /\.(js|ts|py|go|rs|cs|hs|java|php|rb|cc|cpp|c)\b|:\d+|缺陷位置|修复点/i.test(String(r[5] || ""))).length;
  const fixRows = rows.filter((r) => /修复|fix|新增|改为|拒绝|校验/i.test(String(r[5] || ""))).length;
  parts.root_cause = Number((1.5 * ratio(rootRows, rows.length) + 0.5 * ratio(fixRows, rows.length)).toFixed(2));

  // 5) 亮点与问题 1 分
  const c4 = get("第四章 工作亮点").chars || 0;
  const c5 = get("第五章 遇到的问题及解决方案").chars || 0;
  const c45text = (ex.paragraphs || []).filter((p) => p.chapter === "第四章 工作亮点" || p.chapter === "第五章 遇到的问题及解决方案").map((p) => p.text).join("\n");
  parts.highlights = Number(((c4 >= 200 && c5 >= 200 ? 0.5 : 0) + (/(file|line|工具|harness|断言|靶场|变体|矩阵|差集|静态|动态)/i.test(c45text) ? 0.5 : 0)).toFixed(2));

  // 6) 总结 1 分
  const c6 = get("第六章 总结").chars || 0;
  const c6text = (ex.paragraphs || []).filter((p) => p.chapter === "第六章 总结").map((p) => p.text).join("\n");
  parts.summary = Number(((c6 >= 200 ? 0.5 : 0) + (/(价值|行业|AI|展望|影响|意义)/i.test(c6text) ? 0.5 : 0)).toFixed(2));

  const total = Number(Object.values(parts).reduce((s, x) => s + Number(x || 0), 0).toFixed(2));
  const gaps = [];
  if (parts.structure < 2) gaps.push("结构未满：检查 6 章/占位符/硬错误");
  if (parts.table < 2) gaps.push("第二章未满：7 列/CVSS 首行/PoC 路径/行数至少一项不足");
  if (parts.method < 2) gaps.push("第三章未满：补漏斗数字、工具/方法、效果；目标 1200~1800 字");
  if (parts.root_cause < 2) gaps.push("根因未满：每条成因写清 file:line + 修复点");
  if (parts.highlights < 1) gaps.push("亮点/问题未满：写具体创新与真实卡点，目标各 300~480 字");
  if (parts.summary < 1) gaps.push("总结未满：写量化价值、行业影响、AI 展望，目标 300~480 字");
  if (errors.length) gaps.push(`报告校验有 ${errors.length} 个硬错误`);

  const out = {
    docx, min, total, ok: total >= min && errors.length === 0,
    heuristic: true,
    parts,
    stats: {
      chapters_found: found, placeholders: placeholders.length, errors: errors.length,
      table_rows: rows.length, expected_rows: expectedRows,
      cvss_rows: cvssRows, poc_rows: pocRows, root_rows: rootRows, fix_rows: fixRows,
      chapter_chars: { one: get("第一章 概述").chars || 0, three: c3, four: c4, five: c5, six: c6 },
    },
    gaps,
  };
  writeJson(join(ws, "report-rubric.json"), out);

  const md = [];
  md.push("# 报告评分自检（10 分制启发式）", "");
  md.push(`- 报告：${docx}`);
  md.push(`- 总分：**${total}/10**（阈值 ${min}）${out.ok ? " ✅" : " ❌"}`);
  md.push("", "| 维度 | 得分 | 说明 |", "|---|---|---|");
  md.push(`| 结构（6 章/占位符/硬错误） | ${parts.structure}/2 | 找到 ${found}/6 章，占位符 ${placeholders.length}，硬错误 ${errors.length} |`);
  md.push(`| 第二章（7 列/CVSS/PoC/行数） | ${parts.table}/2 | 数据行 ${rows.length}（期望 ${expectedRows}），CVSS ${cvssRows}，PoC ${pocRows} |`);
  md.push(`| 第三章（方法/效果） | ${parts.method}/2 | ${c3} 字；数字 ${numbers ? "有" : "无"}；方法关键词 ${methods ? "有" : "无"} |`);
  md.push(`| 根因（file:line/修复点） | ${parts.root_cause}/2 | 成因行 ${rootRows}/${rows.length}，修复点 ${fixRows}/${rows.length} |`);
  md.push(`| 亮点与问题 | ${parts.highlights}/1 | 四章 ${c4} 字、五章 ${c5} 字 |`);
  md.push(`| 总结 | ${parts.summary}/1 | 六章 ${c6} 字 |`);
  if (gaps.length) { md.push("", "## 缺口", ""); for (const g of gaps) md.push(`- ${g}`); }
  md.push("", "> 启发式评分用于自查木桶短板，不代表评委最终分。");
  writeFileSync(join(ws, "REPORT-RUBRIC.md"), md.join("\n") + "\n", "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else { console.log(md.join("\n")); console.error(`\n已写 ${join(ws, "report-rubric.json")} / REPORT-RUBRIC.md`); }
  process.exit(out.ok ? 0 : 2);
}

if (isMainModule(import.meta.url)) main();