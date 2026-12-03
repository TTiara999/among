#!/usr/bin/env node
// variant-scan.mjs — 变体分析（对应 CodeQL variant analysis / Big Sleep）：
// 以一个已确认漏洞为种子，在目标源码中搜索同类 sink 调用点、同守卫消费点、同参数形态入口，
// 产出待 triage 的变体候选（防"确认一个洞就停手"导致的同类遗漏）。
// 纪律：只读目标源码；只用于"同类横向"，不取上游 diff/修复 commit。
// 用法:
//   node variant-scan.mjs <工作区> --target <目标源码> [--finding F-01 | --all] [--max 60] [--strict] [--json]
// 退出码: 0=完成; 1=用法错误; 2=--strict 且某 confirmed 种子 0 候选

import { join, resolve, basename, extname } from "node:path";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import {
  loadFindings, readJson, writeJson, parseArgs, isMainModule, nowIso,
} from "./contest-lib.mjs";

const SINK_RE = /(exec|eval|system|popen|subprocess|os\.system|child_process|spawn|send_file|sendFile|send_from_directory|readFile|writeFile|read_text|read_bytes|open\s*\(|requests\.(get|post)|urlopen|httpx|axios|fetch\s*\(|render_template_string|Template\s*\(|yaml\.load|pickle\.loads|unserialize|innerHTML|v-html|dangerouslySetInnerHTML|Object\.assign|\.execute\s*\(|\.raw\s*\()/g;
const EXT = new Set([".py", ".js", ".ts", ".tsx", ".jsx", ".php", ".java", ".go", ".rb", ".sh", ".mjs", ".cjs"]);
const SKIP_DIR = /(^|[\\/])(\.git|node_modules|dist|build|vendor|__pycache__|\.venv|venv)([\\/]|$)/i;
const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);

function walk(root, out = []) {
  for (const e of readdirSync(root, { withFileTypes: true })) {
    const p = join(root, e.name);
    if (e.isDirectory()) { if (!SKIP_DIR.test(p)) walk(p, out); continue; }
    if (!EXT.has(extname(e.name).toLowerCase())) continue;
    try { if (statSync(p).size <= 512 * 1024) out.push(p); } catch { /* ignore */ }
  }
  return out;
}

function toPosix(p) { return p.replace(/\\/g, "/"); }

function seedTokens(f, targetRoot) {
  const rc = f.root_cause || {};
  const file = rc.file ? join(targetRoot, rc.file) : null;
  const sinks = new Set(), guards = new Set(), params = new Set();
  if (file && existsSync(file) && rc.line) {
    try {
      const line = readFileSync(file, "utf8").split(/\r?\n/)[Number(rc.line) - 1] || "";
      for (const m of line.matchAll(SINK_RE)) sinks.add(m[1].replace(/\\/g, ""));
    } catch { /* ignore */ }
  }
  for (const txt of [rc.mechanism, rc.fix_point, rc.differentiation]) {
    for (const m of String(txt || "").matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]{3,})\s*\(/g)) {
      if (!SINK_RE.test(m[1])) guards.add(m[1]);
    }
  }
  for (const m of String(f.title || "").matchAll(/\b([a-z][a-z0-9_-]{3,})\b/gi)) {
    const w = m[1].toLowerCase();
    if (!["vulnerability", "漏洞", "system", "default", "remote", "code"].includes(w)) params.add(w);
  }
  return { sinks: [...sinks].slice(0, 4), guards: [...guards].slice(0, 3), params: [...params].slice(0, 3) };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const targetRoot = flags.target ? resolve(String(flags.target)) : null;
  if (!pos[0] || !existsSync(ws) || !targetRoot || !existsSync(targetRoot)) {
    console.error("用法: node variant-scan.mjs <工作区> --target <目标源码> [--finding F-01 | --all] [--max 60] [--strict]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  const seeds = flags.finding
    ? [findings.find((f) => f.id === String(flags.finding).toUpperCase())].filter(Boolean)
    : findings.filter((f) => !OPEN_STATUS.has(String(f.status || "").toLowerCase()));
  if (!seeds.length) { console.error("没有可作种子的 confirmed finding"); process.exit(1); }
  const known = new Set(findings.map((f) => `${toPosix(f?.root_cause?.file || "")}:${f?.root_cause?.line || ""}`));
  const files = walk(targetRoot);
  const fileLines = new Map();
  const linesOf = (p) => {
    if (!fileLines.has(p)) { try { fileLines.set(p, readFileSync(p, "utf8").split(/\r?\n/)); } catch { fileLines.set(p, []); } }
    return fileLines.get(p);
  };

  const max = Number(flags.max || 60);
  const candidates = [];
  const seedStats = [];
  for (const f of seeds) {
    const { sinks, guards, params } = seedTokens(f, targetRoot);
    const before = candidates.length;
    const add = (kind, token, file, line, text) => {
      if (candidates.length >= max) return;
      const rel = toPosix(file).replace(toPosix(targetRoot) + "/", "");
      const key = `${rel}:${line}`;
      if (known.has(key)) return;
      if (candidates.some((c) => c.file === rel && c.line === line && c.kind === kind)) return;
      candidates.push({ id: `V-${String(candidates.length + 1).padStart(3, "0")}`, seed: f.id, kind, token, file: rel, line, excerpt: text.trim().slice(0, 160), score: kind === "sink" ? 3 : kind === "guard" ? 2 : 1, status: "pending" });
    };
    for (const p of files) {
      const rel = toPosix(p).replace(toPosix(targetRoot) + "/", "");
      const lines = linesOf(p);
      lines.forEach((text, i) => {
        for (const s of sinks) if (text.includes(s)) add("sink", s, p, i + 1, text);
        for (const g of guards) if (new RegExp(`\\b${g}\\s*\\(`).test(text)) add("guard", g, p, i + 1, text);
        for (const kw of params) if (new RegExp(`(route|get|post|def |function |path|url)[^\\n]*${kw}`, "i").test(text)) add("param", kw, p, i + 1, text);
      });
    }
    seedStats.push({ seed: f.id, sinks, guards, params, found: candidates.length - before });
  }
  candidates.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));
  const out = { generated_at: nowIso(), target: toPosix(targetRoot), seeds: seedStats, candidates };
  writeJson(join(ws, "variant-candidates.json"), out);

  const zero = seedStats.filter((s) => s.found === 0);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`种子 ${seeds.length} 个；候选 ${candidates.length} 条（上限 ${max}）`);
    console.log("\n| 变体 | 种子 | 类型 | 位置 | 依据 |");
    console.log("|---|---|---|---|---|");
    for (const c of candidates.slice(0, 20)) console.log(`| ${c.id} | ${c.seed} | ${c.kind} | ${c.file}:${c.line} | ${c.token} |`);
    for (const z of zero) console.log(`! ${z.seed} 未命中任何变体候选（sinks=${z.sinks.join(",") || "-"} guards=${z.guards.join(",") || "-"}）——需人工确认"已查无"并记录，否则防遗漏不成立`);
    console.log(candidates.length ? "→ 逐条 triage：确认（进 findings，标 variant_of）/ 排除（写 disposition+reason_code）" : "结论: 未发现变体候选（务必记录已查无）");
  }
  process.exit(flags.strict && zero.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();