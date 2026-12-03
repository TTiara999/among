#!/usr/bin/env node
// novelty-search.mjs — 0day 公开性联网初筛（保守三态；只做"确认后核验"，不用于发现）
// 设计纪律：
//   - 输入只能是已确认 finding 的 id（禁止输入产品名反查漏洞，避免滑向 CVE 库定位）
//   - 输出只三态：not_public / suspected_public / unknown；suspected_public 仍交人工定案（不自动剔除）
//   - 所有查询与命中落 novelty.json + novelty-search.json（申诉材料 / 第三章方法论素材）
// 引擎：bailian（`bl search web --query`，model 模式）→ 缺失时自动退化 manual（输出查询计划，人/会话执行后回填）
// 用法:
//   node novelty-search.mjs <工作区> --finding F-01 [--engine auto|bailian|manual] [--dry-run] [--force] [--json]
//   node novelty-search.mjs <工作区> --all [--engine ...]
// 退出码: 0=完成（含 unknown/缺引擎）；2=用法错误

import { join, resolve, dirname, basename } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import {
  loadFindings, readJson, writeJson, parseArgs, normId, isMainModule, nowIso,
} from "./contest-lib.mjs";

const SKIP = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
const NEG = /(未发现|没有找到|无相关|暂无|未检索到|not found|no public|no known|no matching)/i;
const REF_RE = /CVE-\d{4}-\d{4,}|GHSA-[\w-]{8,}|https?:\/\/[^\s)"]+/gi;
const DATE_RE = /(20\d{2})[-/年.](\d{1,2})[-/月.](\d{1,2})/g;
const START_DAY = "2026-12-07"; // 赛制口径：截至开赛当日未公开

function blAvailable() {
  if (process.env.BAILIAN_CLI && existsSync(process.env.BAILIAN_CLI)) return process.env.BAILIAN_CLI;
  const r = spawnSync("bl", ["--version"], { encoding: "utf8", timeout: 8000 });
  return r.status === 0 ? "bl" : null;
}

function buildQueries(f, method) {
  const product = method?.target?.name || f.product || "";
  const version = String(f.version_range || method?.target?.version || "").split(/[;；]/)[0].trim();
  const comp = String(f?.root_cause?.file || "").split("/").slice(0, 2).join("/") || "";
  const titleCore = String(f.title || "").replace(/漏洞$/, "").slice(0, 40);
  const typeWords = (String(f.title || "") + " " + String(f?.root_cause?.mechanism || ""))
    .match(/RCE|远程命令执行|命令执行|代码执行|路径遍历|目录穿越|任意文件读取|越权|未授权|SSRF|XSS|SQL注入|反序列化|模板注入/g) || [];
  const type = [...new Set(typeWords)].join(" ");
  const qs = [];
  if (product && version) qs.push(`"${product}" "${version}" ${type || "漏洞"}`);
  if (product) qs.push(`"${product}" security advisory ${version || ""}`.trim());
  if (comp) qs.push(`"${comp}" ${type || "vulnerability"} advisory`);
  if (product) qs.push(`site:github.com "${product}" (poc OR exploit OR vulnerability)`);
  if (titleCore) qs.push(`"${titleCore}"`);
  return [...new Set(qs)].slice(0, 5);
}

function runBailian(bin, query) {
  const r = spawnSync(bin, ["search", "web", "--query", query], { encoding: "utf8", timeout: 60000 });
  const out = `${r.stdout || ""}${r.stderr || ""}`.trim();
  return { ok: r.status === 0, out: out.slice(0, 4000), status: r.status };
}

function analyze(replies) {
  const all = replies.map((r) => r.out).join("\n");
  const refs = [...new Set(all.match(REF_RE) || [])].filter((x) => !/^https?:\/\/(www\.)?(baidu|bing|google)\./i.test(x));
  const dates = [];
  for (const m of all.matchAll(DATE_RE)) {
    const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
    if (y >= 2000 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31) dates.push(`${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")}`);
  }
  const negatives = replies.filter((r) => NEG.test(r.out)).length;
  const allNegative = replies.length > 0 && negatives === replies.length;
  let result, confidence;
  if (refs.length && dates.some((d) => d < START_DAY)) { result = "suspected_public"; confidence = "high"; }
  else if (refs.length) { result = "suspected_public"; confidence = "medium"; }
  else if (allNegative) { result = "not_public"; confidence = "medium"; }
  else { result = "unknown"; confidence = "low"; }
  return {
    result, confidence, refs: refs.slice(0, 8), dates: [...new Set(dates)].slice(0, 8),
    published_before_start: dates.some((d) => d < START_DAY),
    note: refs.length ? "命中引用，需人工确认是否同根因/同版本" : allNegative ? "引擎均报未发现，建议再查 CNVD 与厂商公告" : "信息不足，交人工复核",
  };
}

function writePlan(ws, rows) {
  const md = ["# 公开性检索计划（novelty-search · manual）", ""];
  md.push("> 引擎不可用或未配置；按下列查询在 CNVD / NVD / 厂商公告 / GitHub Advisory / GitHub code search 中检索，", "> 然后用 `novelty-log.mjs set --finding F-XX --result ... --sources ...` 回填。", "");
  for (const r of rows) {
    md.push(`## ${r.id} ${r.title}`, "", `建议结论（未检索前）: unknown`, "", "查询：");
    for (const q of r.queries) md.push(`- \`${q}\``);
    md.push("", "来源清单：CNVD / NVD / 厂商 Security Advisory / GitHub Security Advisory / GitHub code search / 搜索引擎", "");
  }
  writeFileSync(join(ws, "novelty-search-plan.md"), md.join("\n") + "\n", "utf8");
  return join(ws, "novelty-search-plan.md");
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node novelty-search.mjs <工作区> --finding F-01 | --all [--engine auto|bailian|manual] [--dry-run] [--force] [--json]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  const method = readJson(join(ws, "method.json"), null);
  const noveltyPath = join(ws, "novelty.json");
  const novelty = readJson(noveltyPath, { policy: {}, findings: {} });
  novelty.findings = novelty.findings || {};
  const ids = flags.finding ? [normId(flags.finding)] : flags.all ? findings.filter((f) => !SKIP.has(String(f.status || "").toLowerCase())).map((f) => f.id) : [];
  if (!ids.length) { console.error("需要 --finding F-XX 或 --all"); process.exit(1); }

  const engine = String(flags.engine || "auto");
  const bl = engine === "manual" ? null : blAvailable();
  const dry = !!flags["dry-run"];
  const rows = [];
  const ledger = [];

  for (const id of ids) {
    const f = findings.find((x) => x.id === id);
    if (!f) { rows.push({ id, error: "findings.json 中不存在" }); continue; }
    const queries = buildQueries(f, method);
    const row = { id, title: f.title, queries, engine: bl ? "bailian" : "manual", result: "unknown", confidence: "low", refs: [], replies: [] };
    if (dry || !bl) { rows.push(row); continue; }
    const replies = [];
    for (const q of queries) {
      const r = runBailian(bl, q);
      replies.push({ query: q, ok: r.ok, out: r.out });
      if (!r.ok && /command not found|ENOENT/i.test(r.out)) break;
    }
    const a = analyze(replies);
    row.result = a.result; row.confidence = a.confidence; row.refs = a.refs; row.published_before_start = a.published_before_start;
    row.replies = replies.map((x) => ({ ok: x.ok, out: x.out.slice(0, 800) }));
    row.note = a.note;
    rows.push(row);
  }

  // 写 novelty.json（人工已定案的不覆盖，除非 --force）
  let changed = 0;
  for (const r of rows) {
    if (r.error) continue;
    const prev = novelty.findings[r.id] || {};
    const isHuman = prev.source && !String(prev.source).startsWith("auto:") && prev.confidence === "human";
    if (isHuman && !flags.force) { r.skipped = "人工已定案（--force 覆盖）"; continue; }
    novelty.findings[r.id] = {
      ...prev,
      result: r.result,
      confidence: r.confidence,
      source: r.engine === "bailian" ? "auto:bailian" : "auto:manual-plan",
      searched_at: nowIso(),
      queries: [...new Set([...(prev.queries || []), ...r.queries])],
      matched_refs: r.refs || [],
      published_before_start: !!r.published_before_start,
      note: r.note || prev.note || "",
    };
    changed++;
  }
  writeJson(noveltyPath, novelty);
  writeJson(join(ws, "novelty-search.json"), { searched_at: nowIso(), engine: bl ? "bailian" : "manual", rows });

  let plan = null;
  if (!bl || dry) plan = writePlan(ws, rows.filter((r) => !r.error));

  if (flags.json) console.log(JSON.stringify({ changed, plan, rows }, null, 2));
  else {
    console.log(`引擎: ${bl ? "bailian (bl search web)" : "manual（未找到 bl，已输出检索计划）"}${dry ? " / dry-run" : ""}`);
    for (const r of rows) {
      if (r.error) { console.log(`✗ ${r.id}: ${r.error}`); continue; }
      console.log(`- ${r.id}: ${r.result}（${r.confidence}）${r.refs?.length ? " refs=" + r.refs.slice(0, 3).join(",") : ""}${r.skipped ? " [跳过]" : ""}`);
      if (r.result === "suspected_public") console.log(`    需人工定案：确认公开 → 换洞；误报 → novelty-log set --finding ${r.id} --result not_public`);
      if (r.result === "unknown") console.log(`    信息不足：补查 CNVD/厂商公告后用 novelty-log set 定案`);
    }
    if (plan) console.log(`检索计划: ${plan}`);
    console.log(`已写 ${noveltyPath}（${changed} 条更新）`);
  }
}

if (isMainModule(import.meta.url)) main();