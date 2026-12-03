#!/usr/bin/env node
// method-log.mjs — 第三章"挖掘过程"的结构化台账（工具/参数/漏斗/AI 工作流）
// 赛制报告第三章 2000 字，评分点：路径针对性、配置清晰度（工具含版本+关键参数）、推理连贯性。
// 本工具把审计过程中的事实沉淀为 method.json，报告生成器据此写第三章，避免"只点名工具"。
// 用法:
//   node method-log.mjs <工作区> init [--name <靶名> --version <版本> --stack "Flask,LangChain"]
//   node method-log.mjs <工作区> auto                 # 从 auth-matrix/web-sca/file-weight/coverage-gaps 自动统计
//   node method-log.mjs <工作区> set-target --name ... --version ... --stack "a,b"
//   node method-log.mjs <工作区> set-surface --routes 100 --no-auth 7 --sinks 20 --deep-read 30
//   node method-log.mjs <工作区> add-tool --name semgrep --version 1.90 --params "--config p/python" --purpose "..."
//   node method-log.mjs <工作区> add-ai --model deepseek-v4 --prompt-id P-03 --purpose "..." --iterations 4
//   node method-log.mjs <工作区> add-chain --finding F-01 --hops 4 --entry "POST /api/x" --sink "exec()"
//   node method-log.mjs <工作区> add-problem --title "..." --solution "..."
//   node method-log.mjs <工作区> show|render
// 退出码: 0=正常; 1=用法/文件错误

import { join, resolve } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import { readJson, writeJson, parseArgs, loadFindings, isMainModule, nowIso } from "./contest-lib.mjs";

const EMPTY = {
  target: { name: "", version: "", stack: [], entrypoints: null },
  tools: [],
  // surface/funnel 默认 null（未知），只有 auto/手工登记后才落数字——禁止静默归零（缺陷 B5）
  surface: { routes: null, no_auth: null, sinks: null, deep_read: null, candidates: null },
  funnel: { candidates: null, confirmed: null, dismissed: null, open_gap: null },
  ai_workflow: [],
  chains: [],
  problems: [],
  _auto: null,
};

function load(ws) {
  const j = readJson(join(ws, "method.json"), null);
  return { ...EMPTY, ...(j || {}), target: { ...EMPTY.target, ...(j?.target || {}) }, surface: { ...EMPTY.surface, ...(j?.surface || {}) }, funnel: { ...EMPTY.funnel, ...(j?.funnel || {}) } };
}
export function loadMethod(ws) { return load(ws); }
function save(ws, m) { writeJson(join(ws, "method.json"), m); }
function arr(v) { return String(v || "").split(/[,，、]/).map((s) => s.trim()).filter(Boolean); }
function num(v, d = 0) { const n = Number(v); return Number.isFinite(n) ? n : d; }

// 数字展示：null/undefined → 【待补充】（B5：统计不出来不许写 0）
const N = (v) => (v === null || v === undefined ? "【待补充】" : v);

function autoCounts(ws) {
  const out = {};
  const meta = { sources: {}, parsed: {} };
  // auth-matrix.json: {routes:[{auth,verdict,...}]}（真实 shape：suspicious = routes.filter(!r.auth)）
  const auth = readJson(join(ws, "auth-matrix.json"), null);
  const routes = Array.isArray(auth) ? auth : auth?.routes || auth?.entries;
  if (Array.isArray(routes)) {
    out.routes = routes.length;
    out.no_auth = routes.filter((r) => !r.auth).length;
    meta.sources.auth = "auth-matrix.json";
    meta.parsed.routes = out.routes;
    meta.parsed.no_auth = out.no_auth;
  }
  // web-sca.json: {wired:[], review:[]}
  const sca = readJson(join(ws, "web-sca.json"), null);
  if (sca && (Array.isArray(sca.wired) || Array.isArray(sca.review))) {
    out.sinks = (sca.wired?.length || 0) + (sca.review?.length || 0);
    meta.sources.sca = "web-sca.json";
    meta.parsed.sinks = out.sinks;
  }
  // file-weight.json: {files:[...]}（深读队列）
  const fw = readJson(join(ws, "file-weight.json"), null);
  const fq = fw && (Array.isArray(fw.files) ? fw.files : Array.isArray(fw.queue) ? fw.queue : null);
  if (fq) { out.deep_read = fq.length; meta.sources.file_weight = "file-weight.json"; meta.parsed.deep_read = out.deep_read; }
  // coverage-gaps.json: {gaps:[]}
  const cov = readJson(join(ws, "coverage-gaps.json"), null);
  if (cov && Array.isArray(cov.gaps)) { out.open_gap = cov.gaps.length; meta.sources.coverage = "coverage-gaps.json"; meta.parsed.open_gap = out.open_gap; }
  // findings.json: confirmed/dismissed
  const findings = loadFindings(ws);
  if (findings.length) {
    out.confirmed = findings.filter((f) => !["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"].includes(String(f.status || "").toLowerCase())).length;
    out.dismissed = findings.filter((f) => ["dismissed", "排除", "duplicate"].includes(String(f.status || "").toLowerCase())).length;
    meta.sources.findings = "findings.json";
    meta.parsed.confirmed = out.confirmed;
    meta.parsed.dismissed = out.dismissed;
  }
  meta.checked_at = nowIso();
  return { counts: out, meta };
}

function render(m) {
  const L = [];
  L.push("### 3.1 目标与入口", "");
  L.push(`本次审计目标为 ${m.target.name || "【待补充：靶标名称】"} ${m.target.version ? `（版本 ${m.target.version}）` : "（版本【待补充】）"}，技术栈为 ${m.target.stack?.length ? m.target.stack.join(" / ") : "【待补充：技术栈】"}，识别入口 ${m.target.entrypoints || m.surface.routes || "【待补充】"} 个。`);
  L.push("", "### 3.2 工具链与版本", "");
  if (m.tools.length) {
    L.push("| 工具 | 版本 | 关键参数 | 用途 |", "|---|---|---|---|");
    for (const t of m.tools) L.push(`| ${t.name} | ${t.version || "-"} | ${String(t.params || "-").replace(/\|/g, "\\|")} | ${t.purpose || "-"} |`);
  } else L.push("【待补充：工具名称+版本+关键参数】");
  L.push("", "### 3.3 攻击面与候选漏斗", "");
  L.push(`测绘得到路由 ${N(m.surface.routes)} 条、无鉴权候选 ${N(m.surface.no_auth)} 条、危险 sink ${N(m.surface.sinks)} 个，按权重深读 ${N(m.surface.deep_read)} 个文件。候选 ${N(m.funnel.candidates)} 条，确认 ${N(m.funnel.confirmed)} 条，排除 ${N(m.funnel.dismissed)} 条，待补证 ${N(m.funnel.open_gap)} 条。`);
  L.push("", "### 3.4 分赛道打法与推理链", "");
  if (m.chains.length) {
    for (const c of m.chains) L.push(`- ${c.finding}：入口 ${c.entry || "【待补充】"} → 经 ${c.hops || "?"} 跳 → sink ${c.sink || "【待补充】"}。`);
  } else L.push("【待补充：从缺陷定位到利用构造的推理链】");
  if (m.ai_workflow.length) {
    L.push("", "### 3.5 AI 辅助工作流", "");
    for (const a of m.ai_workflow) L.push(`- 模型 ${a.model || "【待补充】"}；提示词/工作流 ${a.prompt_id || "-"}；用途 ${a.purpose || "-"}；迭代 ${a.iterations || "-"} 轮。`);
  }
  if (m.problems.length) {
    L.push("", "### 3.6 问题与处理", "");
    for (const p of m.problems) L.push(`- ${p.title}：${p.solution}`);
  }
  return L.join("\n");
}

export function renderMethod(m) { return render(m); }

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const cmd = pos[1] || "show";
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node method-log.mjs <工作区> init|auto|set-target|set-surface|add-tool|add-ai|add-chain|add-problem|show|render");
    process.exit(1);
  }
  const m = load(ws);

  if (cmd === "init") {
    if (flags.name) m.target.name = String(flags.name);
    if (flags.version) m.target.version = String(flags.version);
    if (flags.stack) m.target.stack = arr(flags.stack);
    save(ws, m);
    console.log(`已初始化 ${join(ws, "method.json")}`);
    return;
  }
  if (cmd === "auto") {
    const { counts: c, meta } = autoCounts(ws);
    for (const k of ["routes", "no_auth", "sinks", "deep_read", "candidates"]) if (c[k] !== undefined) m.surface[k] = c[k];
    for (const k of ["candidates", "confirmed", "dismissed", "open_gap"]) if (c[k] !== undefined) m.funnel[k] = c[k];
    m._auto = meta;
    save(ws, m);
    writeJson(join(ws, "method-auto.json"), meta);
    console.log(`已自动统计: ${JSON.stringify(c)}`);
    console.log(`解析细节: ${join(ws, "method-auto.json")}（第三章可引用为证据）`);
    return;
  }
  if (cmd === "set-target") {
    if (flags.name) m.target.name = String(flags.name);
    if (flags.version) m.target.version = String(flags.version);
    if (flags.stack) m.target.stack = arr(flags.stack);
    if (flags.entrypoints) m.target.entrypoints = num(flags.entrypoints);
    save(ws, m); console.log("已更新 target"); return;
  }
  if (cmd === "set-surface") {
    for (const k of ["routes", "no-auth", "sinks", "deep-read", "candidates"]) {
      if (flags[k] !== undefined) m.surface[k.replace("-", "_")] = num(flags[k]);
    }
    if (flags.candidates !== undefined) m.funnel.candidates = num(flags.candidates);
    save(ws, m); console.log("已更新 surface"); return;
  }
  if (cmd === "add-tool") {
    m.tools.push({ name: String(flags.name || ""), version: String(flags.version || ""), params: String(flags.params || ""), purpose: String(flags.purpose || "") });
    save(ws, m); console.log(`已添加工具 ${flags.name}`); return;
  }
  if (cmd === "add-ai") {
    m.ai_workflow.push({ model: String(flags.model || ""), prompt_id: String(flags["prompt-id"] || ""), purpose: String(flags.purpose || ""), iterations: num(flags.iterations) });
    save(ws, m); console.log("已添加 AI 工作流"); return;
  }
  if (cmd === "add-chain") {
    m.chains.push({ finding: String(flags.finding || ""), hops: num(flags.hops), entry: String(flags.entry || ""), sink: String(flags.sink || "") });
    save(ws, m); console.log("已添加推理链"); return;
  }
  if (cmd === "add-problem") {
    m.problems.push({ title: String(flags.title || ""), solution: String(flags.solution || "") });
    save(ws, m); console.log("已添加问题"); return;
  }
  if (cmd === "render") {
    const md = render(m);
    writeFileSync(join(ws, "method.md"), `## 第三章 挖掘过程\n\n${md}\n`, "utf8");
    console.log(`已写 ${join(ws, "method.md")}`);
    return;
  }
  console.log(JSON.stringify(m, null, 2));
}

if (isMainModule(import.meta.url)) main();