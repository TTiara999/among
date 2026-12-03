#!/usr/bin/env node
// coverage-check.mjs — 覆盖率台账核对器（借鉴 strix coverage 工具 + machine_observed 反驳 · 2026-11-19 P1-5）
// 回答客户/评委必问的"你到底查了什么、排除了什么、还剩什么开口"——负空间成为机器可验证的交付物。
// 用法: node coverage-check.mjs <工作区> [--target <目标目录>] [--strict]
// 输入（工作区内, 测绘三件套 --json 产物）:
//   auth-matrix.json   全量路由台账（routes[].verdict: pending/finding:F-XX/ruled_out:<理由>/open_proof_gap:<理由>）
//   guard-audit.json   守卫清单（guards[].audited 登记）
//   file-weight.json   深读队列（files[].queue/read 登记）
//   web-sca.json       sink 台账（wired/review 全量命中; 2026-11-19 P0 增消费）
//   findings.json / findings-registry.json / notes.md / findings.md（待确认/parked 表）
// 核对规则:
//   1 路由闭合: 每条疑似无鉴权路由必须有 finding 引用 / 带守卫引用的 ruled_out / 显式 open_proof_gap
//     （三态闭合在路由级落地——strix: 信息缺失≠安全证明, 不许静默跳过）
//   2 赛道反驳: 跑了鉴权矩阵（N 条疑似无鉴权）却无越权类结论也无排除 → 缺口（机器事实反驳自述覆盖）
//   3 深读登记: 队列内文件必须在 notes.md 有摘要登记（防偷懒; SKIP_DIR 豁免是显式的）
//   4 守卫登记: 守卫清单审计状态（audited）登记率
//   5 sink 闭合（2026-11-19 P0）: web-sca 每条命中必须三态（台账 verdict / finding 引用 / registry 排除或开口）——
//     低权重文件的已标 sink 不许蒸发（smolagents agent_types.py:229 漏报回灌）
//   6 parked 闭合（2026-11-19 P0）: notes/findings 的"待确认/待跟进/parked"表每行必须三态——
//     "待确认"节不是丢弃区（smolagents findings.md:116 六行 parked 蒸发回灌）
// 产物: COVERAGE.md（覆盖率与排除清单, 可进报告 AI 方法论节）+ coverage-gaps.json（deliverables-check 硬消费）
// 退出码: 0=无缺口(或非 strict); 1=有缺口(--strict); 2=用法错误
import { readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const WS = resolve(args[0] || ".");
if (!args[0] || !existsSync(WS)) { console.error("用法: node coverage-check.mjs <工作区> [--target <目标>] [--strict]"); process.exit(2); }
const strict = args.includes("--strict");
const read = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
const loadJson = (p) => { try { return JSON.parse(read(p)); } catch { return null; } };
const norm = (s) => String(s || "").replace(/\\/g, "/");

const gaps = [];
const stats = {};

// ── 输入装载 ──
const am = loadJson(join(WS, "auth-matrix.json"));
const ga = loadJson(join(WS, "guard-audit.json"));
const fw = loadJson(join(WS, "file-weight.json"));
const sca = loadJson(join(WS, "web-sca.json"));
const reg = loadJson(join(WS, "findings-registry.json"));
const notes = read(join(WS, "notes.md"));
const findingsMd = read(join(WS, "findings.md"));
let findings = loadJson(join(WS, "findings.json"));
if (!Array.isArray(findings)) findings = [];
if (!findings.length) {
  // notes.md 兜底（与 report-pack 同口径）
  for (const l of notes.split("\n")) {
    if (!/^\|\s*F-\d+/i.test(l)) continue;
    const c = l.split("|").map((x) => x.trim());
    findings.push({ id: (c[1] || "").toUpperCase(), title: c[2] || "", location: c[3] || "", type: "", dataflow: "", impact: "" });
  }
}
const regEntries = reg && reg.entries ? Object.values(reg.entries) : [];

if (!am) gaps.push("缺 auth-matrix.json 台账——跑 node scripts/auth-matrix.mjs <目标> --json <工作区>/auth-matrix.json");
if (!ga) gaps.push("缺 guard-audit.json 台账——跑 node scripts/guard-audit.mjs <目标> --json <工作区>/guard-audit.json");
if (!fw) gaps.push("缺 file-weight.json 台账——跑 node scripts/file-weight.mjs <目标> --json <工作区>/file-weight.json");

// ── 1. 路由闭合（三态闭合在路由级落地） ──
const AUTHZ_RE = /越权|鉴权|认证|授权|auth|idor|未授权|访问控制|权限|unauth|水平|垂直/i;
const routeClosed = (r) => {
  // 台账手工 verdict 优先（ruled_out 必须带理由, 否则不算闭合）
  const v = String(r.verdict || "pending");
  if (v.startsWith("finding:")) return { how: `台账引用 ${v}` };
  if (v.startsWith("ruled_out:")) return v.slice(10).trim() ? { how: `台账排除: ${v.slice(10).trim()}` } : null;
  if (v.startsWith("open_proof_gap:")) return { how: `台账开口: ${v.slice(15).trim() || "(未说明)"}` };
  // finding 匹配: root_cause/location 同文件, 或文本字段含路由路径
  for (const f of findings) {
    const rcFiles = (f.root_cause || []).map((x) => norm(x.file));
    if (rcFiles.includes(norm(r.file)) || norm(f.location || "").startsWith(norm(r.file))) return { how: `finding ${f.id}（同文件）` };
    const hay = `${f.title || ""} ${f.type || ""} ${f.dataflow || ""} ${f.impact || ""}`;
    if (r.path && r.path.length > 1 && hay.includes(r.path)) return { how: `finding ${f.id}（路径引用）` };
  }
  // registry 匹配: 同文件的 dismissed（带守卫引用理由）/ open_proof_gap
  for (const e of regEntries) {
    if (norm(e.file) !== norm(r.file)) continue;
    if (e.status === "dismissed" && e.dismiss_reason) return { how: `registry 排除: ${e.dismiss_reason.slice(0, 60)}` };
    if (e.status === "open_proof_gap") return { how: `registry 开口: ${(e.gap_reason || "").slice(0, 60)}` };
  }
  return null;
};
const suspicious = am ? (am.routes || []).filter((r) => !r.auth) : [];
const closureRows = [];
let closedN = 0;
for (const r of suspicious) {
  const c = routeClosed(r);
  if (c) closedN++;
  else gaps.push(`无鉴权路由未闭合: [${r.method}] ${r.path} @ ${r.file}:${r.line}——补 finding / 带守卫引用排除 / 显式 open_proof_gap（不许静默跳过）`);
  closureRows.push({ r, c });
}
stats.routes_total = am ? (am.routes || []).length : 0;
stats.routes_suspicious = suspicious.length;
stats.routes_closed = closedN;

// ── 2. 赛道反驳（机器事实反驳自述覆盖——strix machine_observed 的 among 版） ──
if (am && suspicious.length > 0) {
  const authzFindings = findings.filter((f) => AUTHZ_RE.test(`${f.title || ""} ${f.type || ""} ${f.dataflow || ""} ${f.impact || ""}`));
  const authzDismissed = regEntries.filter((e) => e.status === "dismissed" && AUTHZ_RE.test(`${e.why || ""} ${e.dismiss_reason || ""} ${e.rule || ""}`));
  if (!authzFindings.length && !authzDismissed.length)
    gaps.push(`赛道缺口: 鉴权矩阵检出 ${suspicious.length} 条疑似无鉴权路由, 但无越权类 finding 也无排除记录——逐条复核或显式排除（实证第一大类, 不许哑火）`);
  stats.authz_findings = authzFindings.length;
}

// ── 3. 深读登记（防偷懒: 队列内文件必须在 notes.md 有摘要） ──
const queue = fw ? (fw.files || []).filter((f) => f.queue) : [];
let readN = 0;
const unread = [];
for (const f of queue) {
  const base = norm(f.file).split("/").pop();
  const registered = f.read === true || notes.includes(norm(f.file)) || (base && notes.includes(base));
  if (registered) readN++;
  else unread.push(f);
}
for (const f of unread.slice(0, 20)) gaps.push(`深读未登记: ${f.file}（权重 ${f.weight} [${f.roles}]）——每文件一轮摘要落 notes.md, 或在台账标 read:true`);
if (unread.length > 20) gaps.push(`深读未登记: 另有 ${unread.length - 20} 个队列文件（见 COVERAGE.md 全量清单）`);
stats.queue_total = queue.length;
stats.queue_read = readN;

// ── 4. 守卫登记 ──
const guards = ga ? (ga.guards || []) : [];
const auditedN = guards.filter((g) => g.audited === true).length;
if (guards.length && auditedN === 0)
  gaps.push(`守卫清单 ${guards.length} 个未登记任何审计状态——枚举审计法: 深读后在 guard-audit.json 标 audited:true（一个函数=一串洞）`);
stats.guards_total = guards.length;
stats.guards_audited = auditedN;

// ── 5. sink 闭合（web-sca 台账逐条三态） ──
const fileClosed = (file, line) => {
  const nf = norm(file);
  for (const f of findings) {
    const rcFiles = (f.root_cause || []).map((x) => norm(x.file));
    const hopFiles = (f.hops || []).map((h) => norm(String(h)).split(":")[0]);
    if (rcFiles.includes(nf) || hopFiles.some((h) => h.endsWith(nf)) || norm(f.location || "").startsWith(nf)) return `finding ${f.id}`;
  }
  for (const e of regEntries) {
    if (norm(e.file) !== nf) continue;
    if (e.status === "dismissed" && e.dismiss_reason) return `registry 排除: ${e.dismiss_reason.slice(0, 50)}`;
    if (e.status === "open_proof_gap") return `registry 开口: ${(e.gap_reason || "").slice(0, 50)}`;
    if (e.status === "confirmed") return `registry confirmed ${e.id || ""}`;
  }
  return null;
};
const sinkHits = sca ? [...(sca.wired || []), ...(sca.review || [])] : [];
let sinkClosedN = 0;
const sinkRows = [];
for (const h of sinkHits) {
  const v = String(h.verdict || "");
  let c = null;
  if (v.startsWith("finding:")) c = `台账引用 ${v}`;
  else if (v.startsWith("ruled_out:") && v.slice(10).trim()) c = `台账排除: ${v.slice(10).trim()}`;
  else if (v.startsWith("open_proof_gap:")) c = `台账开口: ${v.slice(15).trim() || "(未说明)"}`;
  else c = fileClosed(h.file, h.line);
  if (c) sinkClosedN++;
  else gaps.push(`sink 命中未闭合: ${h.file}:${h.line} [${h.sink}]——三态闭合（finding/带守卫引用排除/显式开口），不许蒸发`);
  sinkRows.push({ h, c });
}
stats.sinks_total = sinkHits.length;
stats.sinks_closed = sinkClosedN;
if (!sca && (fw || am)) gaps.push("缺 web-sca.json sink 台账——跑 node scripts/web-sca.mjs <目标> --json <工作区>/web-sca.json（sink 闭合无输入）");

// ── 6. parked 表闭合（待确认/待跟进/parked 每行三态） ──
const parkedRows = [];
for (const [srcName, text] of [["notes.md", notes], ["findings.md", findingsMd]]) {
  const lines = text.split("\n");
  let inParked = false;
  for (const l of lines) {
    if (/^#{2,3}\s*(待确认|待跟进|parked|设计风险)/i.test(l)) { inParked = true; continue; }
    if (/^#{2,3}\s/.test(l)) { inParked = false; continue; }
    if (!inParked || !/^\|/.test(l) || /^\|[\s:-]+\|/.test(l) || /候选\s*\|/.test(l)) continue;
    const cells = l.split("|").map((x) => x.trim()).filter(Boolean);
    if (cells.length < 2) continue;
    parkedRows.push({ src: srcName, candidate: cells[0], location: cells[1] || "", reason: cells[2] || "" });
  }
}
let parkedClosedN = 0;
for (const p of parkedRows) {
  const fm = p.location.match(/([\w./-]+\.(?:py|js|ts|tsx|php|java|cpp|c|h|rs|go|rb))/);
  const c = fm ? fileClosed(fm[1]) : null;
  if (c) parkedClosedN++;
  else gaps.push(`parked 未闭合: [${p.src}] ${p.candidate.slice(0, 40)} @ ${p.location.slice(0, 40)}——"待确认"不是终态: 补 finding / 带守卫引用排除 / 显式 open_proof_gap`);
}
stats.parked_total = parkedRows.length;
stats.parked_closed = parkedClosedN;

// ── registry 状态统计（开口是合法第三态, 不算缺口但要亮出） ──
const stCount = {};
for (const e of regEntries) stCount[e.status || "candidate"] = (stCount[e.status || "candidate"] || 0) + 1;
stats.registry = stCount;
const openGaps = regEntries.filter((e) => e.status === "open_proof_gap");

// ── COVERAGE.md ──
const esc = (s) => String(s ?? "").replace(/\|/g, "\\|");
const D = [];
D.push(`# 覆盖率与排除清单（coverage-check 自动生成 · 负空间台账）`);
D.push("");
D.push(`> 生成: ${new Date().toISOString().slice(0, 19)} · 工作区: ${WS.replace(/\\/g, "/")}`);
D.push("> 口径: 每条疑似无鉴权路由必须闭合（finding/带守卫引用排除/显式开口）; 信息缺失≠安全证明; 机器事实反驳自述覆盖。");
D.push("");
D.push("## 覆盖统计");
D.push("");
D.push(`- 路由: 全量 ${stats.routes_total} · 疑似无鉴权 ${stats.routes_suspicious} · 已闭合 ${stats.routes_closed}`);
D.push(`- 深读队列: ${stats.queue_total} · 已登记 ${stats.queue_read}`);
D.push(`- 守卫: ${stats.guards_total} · 已登记审计 ${stats.guards_audited}`);
D.push(`- sink 台账: ${stats.sinks_total || 0} · 已闭合 ${stats.sinks_closed || 0}（2026-11-19 P0）`);
D.push(`- parked 表: ${stats.parked_total || 0} · 已闭合 ${stats.parked_closed || 0}（2026-11-19 P0）`);
D.push(`- 登记库状态: ${Object.entries(stCount).map(([k, v]) => `${k}×${v}`).join(" · ") || "(空)"}`);
D.push("");
if (closureRows.length) {
  D.push("## 疑似无鉴权路由闭合表");
  D.push("");
  D.push("| 路由 | 位置 | 闭合状态 |");
  D.push("|---|---|---|");
  for (const { r, c } of closureRows) D.push(`| [${r.method}] ${esc(r.path)} | \`${r.file}:${r.line}\` | ${c ? "✓ " + esc(c.how) : "✗ 未闭合"} |`);
  D.push("");
}
if (openGaps.length) {
  D.push("## 开口清单（open_proof_gap · 合法第三态 · 收尾必须向评委/客户明示）");
  D.push("");
  for (const e of openGaps) D.push(`- ⚠ \`${e.file}:${e.line}\` ${e.rule} · ${e.gap_reason || "(未说明)"}`);
  D.push("");
}
if (unread.length) {
  D.push("## 深读未登记全量清单");
  D.push("");
  for (const f of unread) D.push(`- ${f.file}（权重 ${f.weight} [${f.roles}]）`);
  D.push("");
}
if (sinkRows.length) {
  D.push("## sink 命中闭合表（web-sca 台账 · 逐条三态）");
  D.push("");
  D.push("| 位置 | sink | 闭合状态 |");
  D.push("|---|---|---|");
  for (const { h, c } of sinkRows) D.push(`| \`${h.file}:${h.line}\` | ${esc(h.sink)} | ${c ? "✓ " + esc(c) : "✗ 未闭合"} |`);
  D.push("");
}
if (parkedRows.length) {
  D.push("## parked 表闭合清单（待确认不是丢弃区）");
  D.push("");
  for (const p of parkedRows) {
    const fm = p.location.match(/([\w./-]+\.(?:py|js|ts|tsx|php|java|cpp|c|h|rs|go|rb))/);
    const c = fm ? fileClosed(fm[1]) : null;
    D.push(`- ${c ? "✓" : "✗"} [${p.src}] ${p.candidate.slice(0, 60)} @ ${p.location.slice(0, 60)}${c ? " · " + c : " · 未闭合"}`);
  }
  D.push("");
}
if (gaps.length) {
  D.push("## 缺口（deliverables-check 硬消费）");
  D.push("");
  for (const g of gaps) D.push(`- ✗ ${g}`);
  D.push("");
}
writeFileSync(join(WS, "COVERAGE.md"), D.join("\n"));
const tmp = join(WS, "coverage-gaps.json.tmp");
writeFileSync(tmp, JSON.stringify({ generated: new Date().toISOString(), gaps, stats }, null, 2));
renameSync(tmp, join(WS, "coverage-gaps.json"));

console.log(`[coverage-check] 路由闭合 ${closedN}/${suspicious.length} · 深读登记 ${readN}/${queue.length} · 守卫登记 ${auditedN}/${guards.length} · sink 闭合 ${sinkClosedN}/${sinkHits.length} · parked 闭合 ${parkedClosedN}/${parkedRows.length} · 开口 ${openGaps.length}`);
for (const g of gaps) console.log(`  ✗ ${g}`);
console.log(`  → COVERAGE.md + coverage-gaps.json 已生成（可进报告 AI 方法论节）`);
if (strict && gaps.length) process.exit(1);