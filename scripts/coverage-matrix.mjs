#!/usr/bin/env node
// coverage-matrix.mjs — 覆盖负空间矩阵（对应 OSS-Fuzz coverage / Sonar 新代码门）
// 输出：类别 × 入口 × 状态（已确认/已排除/待补证/未审）+ 高风险未深读文件
// 用法: node coverage-matrix.mjs <工作区> [--strict] [--json]
// 退出码: 0=正常; 2=--strict 且存在未审高风险入口/未读高危文件

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import { readJson, writeJson, parseArgs, isMainModule, nowIso, listDirs } from "./contest-lib.mjs";

const CATS = [
  ["auth", /admin|auth|login|user|role|permission|token|session/i],
  ["traversal", /upload|download|file|export|import|preview|attachment/i],
  ["ssrf", /webhook|fetch|proxy|url|request|http|remote/i],
  ["ssti", /template|render|report|pdf/i],
  ["sqli", /sql|query|search|filter|list/i],
  ["injection", /exec|run|cmd|code|eval|script|component/i],
  ["xss", /comment|message|chat|html|markdown|render/i],
];

function catOf(path) {
  for (const [c, re] of CATS) if (re.test(String(path || ""))) return c;
  return "other";
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) { console.error("用法: node coverage-matrix.mjs <工作区> [--strict] [--json]"); process.exit(1); }
  const am = readJson(join(ws, "auth-matrix.json"), null);
  const routes = Array.isArray(am) ? am : am?.routes || am?.entries || [];
  const rowsByCat = {};
  let noAuthPending = 0;
  for (const r of routes) {
    const cat = catOf(r.path || r.file);
    const row = rowsByCat[cat] || (rowsByCat[cat] = { category: cat, routes: 0, no_auth: 0, closed: 0, excluded: 0, gap: 0, pending: 0 });
    row.routes++;
    const noAuth = !r.auth;
    if (noAuth) row.no_auth++;
    const v = String(r.verdict || "").toLowerCase();
    if (/finding/.test(v)) row.closed++;
    else if (/ruled_out|排除|dismiss/.test(v)) row.excluded++;
    else if (/open_proof_gap|待补证/.test(v)) row.gap++;
    else { row.pending++; if (noAuth) noAuthPending++; }
  }
  const matrix = Object.values(rowsByCat).sort((a, b) => (b.no_auth - a.no_auth) || (b.pending - a.pending));

  const fw = readJson(join(ws, "file-weight.json"), null);
  const files = Array.isArray(fw?.files) ? fw.files : [];
  const unreadHigh = files.filter((f) => Number(f.weight) >= 60 && !f.read && !f.readAt).slice(0, 20)
    .map((f) => ({ file: f.file, weight: f.weight, roles: f.roles || "" }));

  const gaps = [];
  if (!routes.length) gaps.push("无 auth-matrix.json（路由覆盖矩阵不可算）——先跑 auth-matrix.mjs --json");
  if (noAuthPending) gaps.push(`${noAuthPending} 条无鉴权路由未闭合（pending）——这是最高优先的攻击面`);
  if (unreadHigh.length) gaps.push(`${unreadHigh.length} 个高权重文件未深读（file-weight weight≥60）`);

  const out = { checked_at: nowIso(), routes: routes.length, matrix, no_auth_pending: noAuthPending, unread_high: unreadHigh, gaps };
  writeJson(join(ws, "coverage-matrix.json"), out);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`路由 ${routes.length}；无鉴权未闭合 ${noAuthPending}`);
    console.log("\n| 类别 | 路由 | 无鉴权 | 已确认 | 已排除 | 待补证 | 未审 |");
    console.log("|---|---|---|---|---|---|---|");
    for (const r of matrix) console.log(`| ${r.category} | ${r.routes} | ${r.no_auth} | ${r.closed} | ${r.excluded} | ${r.gap} | ${r.pending} |`);
    if (unreadHigh.length) { console.log("\n高权重未深读:"); for (const u of unreadHigh.slice(0, 10)) console.log(`- ${u.file} (${u.weight}, ${u.roles})`); }
    for (const g of gaps) console.log(`! ${g}`);
    console.log(gaps.length ? "结论: 存在覆盖缺口" : "结论: 覆盖台账闭合");
  }
  process.exit(flags.strict && (noAuthPending || unreadHigh.length) ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();