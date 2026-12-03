#!/usr/bin/env node
// contest-lib.mjs — 赛制模式共享工具（零依赖）
// 供 contest-*.mjs / portfolio / cvss / report 等脚本复用。
// 纪律：只读分析；写入仅限工作区；不改目标源码。

import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync, statSync, realpathSync } from "node:fs";
import { join, dirname, resolve, basename, relative } from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scoreVector } from "./cvss31.mjs";

export const SEV_ZH = { Critical: "危急", High: "高危", Medium: "中危", Low: "低危" };
export const SEV_EN = { "严重": "Critical", "危急": "Critical", "高": "High", "高危": "High", "中": "Medium", "中危": "Medium", "低": "Low", "低危": "Low" };

export function readJson(p, fallback = null) {
  try { return JSON.parse(readFileSync(p, "utf8")); } catch { return fallback; }
}
export function writeJson(p, obj) {
  ensureDir(dirname(p));
  writeFileSync(p, JSON.stringify(obj, null, 2), "utf8");
}
export function ensureDir(d) { if (!existsSync(d)) mkdirSync(d, { recursive: true }); }
export function sha256Text(s) { return createHash("sha256").update(s, "utf8").digest("hex"); }
export function sha256File(p) { return createHash("sha256").update(readFileSync(p)).digest("hex"); }

export function walkFiles(root, filter = null) {
  const out = [];
  const rec = (d) => {
    let entries = [];
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = join(d, e.name);
      if (e.isDirectory()) rec(p);
      else if (!filter || filter(p)) out.push(p);
    }
  };
  rec(root);
  return out;
}

export function normId(id) {
  const s = String(id || "").trim();
  const m = /^F-?(\d+)$/i.exec(s);
  return m ? `F-${String(Number(m[1])).padStart(2, "0")}` : s.toUpperCase();
}

// Word 风格"字数"：CJK 字符逐个计，拉丁/数字连续串按 1 个词计，标点/空白不计。
export function cjkCount(text) {
  const s = String(text || "");
  const cjk = (s.match(/[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/g) || []).length;
  const words = (s.match(/[A-Za-z0-9]+(?:[._:/-][A-Za-z0-9]+)*/g) || []).length;
  return cjk + words;
}

export function bandOf(score) {
  const n = Number(score);
  if (!Number.isFinite(n) || n <= 0) return "不计";
  if (n >= 9.0) return "危急";
  if (n >= 7.0) return "高危";
  if (n >= 4.0) return "中危";
  return "低危";
}

export function normSeverity(s) {
  const raw = String(s || "").trim();
  if (SEV_EN[raw]) return SEV_EN[raw];
  const c = raw.charAt(0).toUpperCase() + raw.slice(1).toLowerCase();
  return ["Critical", "High", "Medium", "Low"].includes(c) ? c : "";
}

export function loadFindings(ws) {
  const p = join(ws, "findings.json");
  const j = readJson(p, []);
  const arr = Array.isArray(j) ? j : (Array.isArray(j?.findings) ? j.findings : []);
  return arr.map((f) => ({
    ...f,
    id: normId(f.id),
    severity: normSeverity(f.severity) || f.severity || "",
    cvss: f.cvss || {},
    root_cause: f.root_cause || {},
    poc: f.poc || {},
    video: f.video || {},
    novelty: f.novelty || {},
  }));
}

export function scoreOfFinding(f) {
  if (Number.isFinite(Number(f?.cvss?.score))) return Number(f.cvss.score);
  if (Number.isFinite(Number(f?.cvss_score))) return Number(f.cvss_score);
  if (f?.cvss?.vector) {
    const s = scoreVector(f.cvss.vector);
    if (Number.isFinite(s)) return s;
  }
  const sev = normSeverity(f?.severity);
  return { Critical: 9.5, High: 8.0, Medium: 5.5, Low: 3.0 }[sev] || 0;
}

export function rootCauseKey(f) {
  const rc = f?.root_cause || {};
  const norm = (v) => String(v || "").trim().toLowerCase().replace(/\\/g, "/").replace(/^\.\//, "").replace(/\s+/g, "");
  const file = norm(rc.file || f?.location_file || "");
  const fn = norm(rc.function || "");
  const fix = norm(rc.fix_point || rc.mechanism || "");
  if (file || fn || fix) return `rc:${file}::${fn}::${fix}`;
  const loc = norm(f?.location || "");
  if (loc) return `loc:${loc}`;
  return `title:${norm(f?.title || f?.id)}`;
}

export function categoryOf(f) {
  const s = `${f?.title || ""} ${f?.cwe || ""} ${f?.root_cause?.mechanism || ""}`.toLowerCase();
  if (/ssrf|服务端请求伪造/.test(s)) return "ssrf";
  if (/xss|跨站/.test(s)) return "xss";
  if (/ssti|模板注入/.test(s)) return "ssti";
  if (/path.?traversal|目录穿越|路径遍历|任意文件读/.test(s)) return "traversal";
  if (/deserial|反序列化/.test(s)) return "deserialization";
  if (/sql.?inject|sql注入/.test(s)) return "sqli";
  if (/命令注入|命令执行|代码执行|代码注入|rce|command.?inject|code.?exec|eval/.test(s)) return "injection";
  if (/越权|未授权|鉴权|授权|idor|auth|access.?control|权限|绕过|bypass|过滤器/.test(s)) return "auth";
  if (/mcp|tool.?call|prompt|agent|智能体/.test(s)) return "agent";
  if (/默认|凭证|配置|cors|重定向|信息泄露|泄露|leak|config|credential/.test(s)) return "config";
  return "other";
}

export function die(msg, code = 1) { console.error(msg); process.exit(code); }

export function run(cmd, args, opts = {}) {
  return spawnSync(cmd, args, { encoding: "utf8", ...opts });
}

export function pythonBin() {
  return process.env.AMONG_PYTHON || "python";
}

// 目录页码回填需要 python-docx + pymupdf；优先用带 fitz 的系统 Python。
export function docxPython() {
  const cands = [process.env.AMONG_DOCX_PYTHON, "D:/python/python.exe", "C:/Python313/python.exe", "/usr/bin/python3"];
  for (const c of cands) if (c && existsSync(c)) return c;
  return pythonBin();
}

let _ffprobe;
export function resolveFfprobe(explicit = null) {
  if (explicit) return explicit;
  if (_ffprobe !== undefined) return _ffprobe;
  if (process.env.FFPROBE) { _ffprobe = process.env.FFPROBE; return _ffprobe; }
  const probe = run("ffprobe", ["-version"]);
  if (probe.status === 0) { _ffprobe = "ffprobe"; return _ffprobe; }
  const candidates = [
    "D:/among-skills/ffmpeg/bin/ffprobe.exe",
    "D:/among-skills/bin/ffprobe.exe",
    "C:/ffmpeg/bin/ffprobe.exe",
    "/usr/bin/ffprobe",
    "/usr/local/bin/ffprobe",
  ];
  for (const c of candidates) if (existsSync(c)) { _ffprobe = c; return _ffprobe; }
  _ffprobe = null;
  return _ffprobe;
}

let _ffmpeg;
export function resolveFfmpeg(explicit = null) {
  if (explicit) return explicit;
  if (_ffmpeg !== undefined) return _ffmpeg;
  if (process.env.FFMPEG) { _ffmpeg = process.env.FFMPEG; return _ffmpeg; }
  const probe = run("ffmpeg", ["-version"]);
  if (probe.status === 0) { _ffmpeg = "ffmpeg"; return _ffmpeg; }
  const candidates = [
    "D:/among-skills/ffmpeg/bin/ffmpeg.exe",
    "D:/among-skills/bin/ffmpeg.exe",
    "C:/ffmpeg/bin/ffmpeg.exe",
    "/usr/bin/ffmpeg",
    "/usr/local/bin/ffmpeg",
  ];
  for (const c of candidates) if (existsSync(c)) { _ffmpeg = c; return _ffmpeg; }
  _ffmpeg = null;
  return _ffmpeg;
}

export function isUnder(child, parent) {
  const rel = relative(resolve(parent), resolve(child));
  return rel !== "" && !rel.startsWith("..") && !resolve(rel).startsWith(resolve(parent) + "..");
}

export function listDirs(d) {
  try { return readdirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name); }
  catch { return []; }
}

export function listFiles(d, re = null) {
  try {
    return readdirSync(d, { withFileTypes: true })
      .filter((e) => e.isFile() && (!re || re.test(e.name)))
      .map((e) => e.name);
  } catch { return []; }
}

export function parseArgs(argv) {
  const pos = [];
  const flags = {};
  // 已知布尔开关：其余 --key 后跟的值即使以 -- 开头也当作值（如 --params "--config p/python"）
  const BOOLEAN = new Set([
    "json", "strict", "dry-run", "skip-media", "no-docx", "allow-placeholder",
    "write", "force", "include-open", "human", "contest", "keep-staging", "help", "require-all",
    "no-overlay", "no-register", "no-pair", "allow-fullscreen", "force-version", "allow-no-chain",
    "allow-stale", "allow-empty-target", "fail-on-pending", "lint-only", "clean-staging", "all", "all-rows", "no-time", "advise", "blind", "enforce", "include-variants", "check",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 0) { flags[a.slice(2, eq)] = a.slice(eq + 1); continue; }
      const k = a.slice(2);
      const next = argv[i + 1];
      if (!BOOLEAN.has(k) && next !== undefined) { flags[k] = next; i++; }
      else flags[k] = true;
    } else pos.push(a);
  }
  return { pos, flags };
}

export function relPosix(from, to) {
  return relative(from, to).split("\\").join("/");
}

export function chapterTitles() {
  return ["第一章 概述", "第二章 漏洞成果汇总表", "第三章 挖掘过程", "第四章 工作亮点", "第五章 遇到的问题及解决方案", "第六章 总结"];
}

export function tableHeaders() {
  return ["序号", "漏洞名称", "影响版本范围", "利用前置条件", "使用效果", "漏洞成因", "PoC相对路径"];
}

export function placeholderHits(text) {
  const pats = [
    { re: /＿{2,}/g, label: "全角下划线占位" },
    { re: /_{4,}/g, label: "下划线占位" },
    { re: /\bTODO\b/gi, label: "TODO" },
    { re: /\bTBD\b/gi, label: "TBD" },
    { re: /【\s*待补充[^】]*】/g, label: "待补充标记" },
    { re: /<\s*(?:待填|填写|xxx|XXX)\s*>/g, label: "尖括号占位" },
    { re: /\bXX{2,}\b/g, label: "XX 占位" },
    { re: /示例[:：]/g, label: "示例行残留" },
  ];
  const hits = [];
  for (const p of pats) {
    const m = String(text || "").match(p.re);
    if (m) hits.push({ label: p.label, count: m.length, samples: m.slice(0, 3) });
  }
  return hits;
}

export function nowIso() { return new Date().toISOString(); }

// ── findings v2 schema lint（消费 references/findings-schema.json 的 required/enum/pattern 子集）──
export function lintFindings(findings, schema) {
  const errors = [], warnings = [];
  const items = schema?.items || {};
  const req = items.required || [];
  const STATUS_ENUM = ["confirmed", "candidate", "dismissed", "open_proof_gap", "rejected", "duplicate"];
  const NOVELTY_ENUM = ["not_public", "suspected_public", "unknown"];
  const CVSS_RE = /^AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/;
  const list = Array.isArray(findings) ? findings : [];
  list.forEach((f, i) => {
    const id = f?.id || `#${i + 1}`;
    for (const r of req) {
      const v = f?.[r];
      const empty = v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0);
      if (empty) errors.push(`${id}: 缺必填 ${r}`);
    }
    if (f?.id && !/^F-\d{2,}$/.test(String(f.id))) errors.push(`${id}: id 应为 F-NN 形态`);
    if (f?.status && !STATUS_ENUM.includes(String(f.status))) errors.push(`${id}: status 非法（${f.status}）`);
    if (f?.novelty?.result && !NOVELTY_ENUM.includes(String(f.novelty.result))) errors.push(`${id}: novelty.result 非法（${f.novelty.result}）`);
    const rc = f?.root_cause || {};
    if (f?.root_cause && (!rc.file || !rc.mechanism)) errors.push(`${id}: root_cause 缺 file/mechanism`);
    if (f?.poc && !f.poc.path) errors.push(`${id}: poc.path 缺（跑 findings-sync --target 赛题N 分配编号）`);
    const vec = f?.cvss?.vector;
    if (vec && !CVSS_RE.test(String(vec).replace(/^CVSS:3\.[01]\//i, ""))) errors.push(`${id}: cvss.vector 非法`);
    const sc = Number(f?.cvss?.score);
    if (f?.cvss?.score != null && (!Number.isFinite(sc) || sc < 0 || sc > 10)) errors.push(`${id}: cvss.score 越界`);
    if (Array.isArray(f?.preconditions) && !f.preconditions.length) errors.push(`${id}: preconditions 空数组`);
    if (typeof f?.preconditions === "string" && !f.preconditions.trim()) errors.push(`${id}: preconditions 为空串`);
    // 质量告警（不阻断，但最终会被 report/consistency 兜住）
    if (!f?.version_range) warnings.push(`${id}: 缺 version_range`);
    if (!f?.effect) warnings.push(`${id}: 缺 effect`);
    if (!f?.preconditions) warnings.push(`${id}: 缺 preconditions`);
    if (!rc.differentiation) warnings.push(`${id}: 缺 root_cause.differentiation（防同根因合并）`);
    if (!f?.discovery_path) warnings.push(`${id}: 缺 discovery_path（第三章因果链）`);
    if (!f?.video?.path) warnings.push(`${id}: 缺 video.path`);
  });
  return { errors, warnings };
}

// 复核包稳定哈希：只覆盖事实字段（不含 generated_at），同一证据重复生成不失效
export function reviewPacketHash(p) {
  return sha256Text(JSON.stringify({ finding: p.finding, dimension: p.dimension, blind: !!p.blind, observable: p.observable }));
}

// ── 复核分级与配额（review court）──
export function reviewTier(f) {
  const score = Number(f?.cvss?.score) || 0;
  const t = `${f?.title || ""} ${f?.root_cause?.mechanism || ""}`;
  if (score >= 9 || /RCE|远程代码执行|远程命令执行|认证绕过|沙箱逃逸|反序列化/.test(t)) return "A";
  if (score >= 7) return "B";
  if (score >= 4) return "C";
  return "D";
}

export const REVIEW_DIMENSIONS = ["cvss", "novelty", "root_cause", "repro", "evidence", "adversary"];

export function reviewRequirements(tier) {
  if (tier === "A") return { cvss: 2, novelty: 2, root_cause: 2, repro: 2, evidence: 1, adversary: 1 };
  if (tier === "B") return { cvss: 2, novelty: 1, root_cause: 1, repro: 1, evidence: 0, adversary: 1 };
  if (tier === "C") return { cvss: 1, novelty: 0, root_cause: 0, repro: 1, evidence: 0, adversary: 0 };
  return { cvss: 1, novelty: 0, root_cause: 0, repro: 0, evidence: 0, adversary: 0 };
}

// 产物输入哈希（新鲜度链：下游比对 findings/method 是否变化）
export function inputsHash(ws) {
  const out = { generated_at: nowIso() };
  try { out.findings_sha256 = sha256File(join(ws, "findings.json")); } catch { out.findings_sha256 = null; }
  try { out.method_sha256 = sha256File(join(ws, "method.json")); } catch { out.method_sha256 = null; }
  return out;
}

// Windows junction/大小写安全的主模块判定（skills 目录可能是指向 D: 的链接）
export function isMainModule(metaUrl) {
  try {
    const self = realpathSync(fileURLToPath(metaUrl));
    const arg = process.argv[1] ? realpathSync(process.argv[1]) : "";
    return !!arg && resolve(arg).toLowerCase() === resolve(self).toLowerCase();
  } catch {
    try {
      return basename(process.argv[1] || "").toLowerCase() === basename(fileURLToPath(metaUrl)).toLowerCase();
    } catch { return false; }
  }
}