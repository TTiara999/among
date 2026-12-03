#!/usr/bin/env node
// novelty-log.mjs — 0day 公开性门（确认后核验，不是发现手段）
// 赛制：提交的漏洞须为 0day（截至开赛当日未公开披露、无公开 PoC、未入 CNVD/CVE）；公开漏洞不计分。
// 纪律：本门只在 finding 确认后运行，输出仅三态（not_public / suspected_public / unknown），
//       不把 CVE 细节回灌发现流程；发现仍只从目标源码代码审计来。
// 用法:
//   node novelty-log.mjs <工作区> init
//   node novelty-log.mjs <工作区> set --finding F-01 --result not_public --sources "NVD,CNVD,厂商公告" --note "检索日期..." [--query "..."]
//   node novelty-log.mjs <工作区> check [--strict] [--json]
//   node novelty-log.mjs <工作区> list
// 退出码: 0=通过; 2=缺记录/疑似公开（--strict 时 unknown 也失败）

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import { loadFindings, readJson, writeJson, nowIso, parseArgs, normId, isMainModule } from "./contest-lib.mjs";

const RESULTS = ["not_public", "suspected_public", "unknown"];
const RESULT_ZH = { not_public: "未见公开", suspected_public: "疑似公开", unknown: "未确认" };

function fileOf(ws) { return join(ws, "novelty.json"); }

function load(ws) {
  const j = readJson(fileOf(ws), null);
  return j && typeof j === "object" ? { policy: j.policy || {}, findings: j.findings || {} } : { policy: {}, findings: {} };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const cmd = pos[1] || "check";
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node novelty-log.mjs <工作区> init|set|check|list [--finding F-01 --result not_public --sources ...]");
    process.exit(1);
  }
  const db = load(ws);

  if (cmd === "init") {
    db.policy = {
      rule: "赛制 5.2(1)：截至开赛当日未公开披露、无公开 PoC、未收录 CNVD/CVE 才算 0day。",
      scope: "仅在 finding 确认后核验；不用于发现定位。",
      results: RESULTS,
    };
    writeJson(fileOf(ws), db);
    console.log(`已初始化 ${fileOf(ws)}`);
    return;
  }

  if (cmd === "set") {
    const id = normId(flags.finding);
    const result = String(flags.result || "").trim();
    if (!id || !RESULTS.includes(result)) {
      console.error(`需要 --finding F-XX --result ${RESULTS.join("|")}`);
      process.exit(1);
    }
    const sources = String(flags.sources || "").split(/[,，、]/).map((s) => s.trim()).filter(Boolean);
    const prev = db.findings[id] || {};
    db.findings[id] = {
      result,
      checked_at: nowIso(),
      sources,
      queries: flags.query ? [...(prev.queries || []), String(flags.query)] : (prev.queries || []),
      note: flags.note ? String(flags.note) : prev.note || "",
      history: [...(prev.history || []), { result, checked_at: nowIso(), sources }],
    };
    writeJson(fileOf(ws), db);
    console.log(`已记录 ${id}: ${RESULT_ZH[result]}`);
    return;
  }

  if (cmd === "list") {
    const rows = Object.entries(db.findings);
    if (!rows.length) { console.log("暂无记录"); return; }
    for (const [id, r] of rows) console.log(`${id}\t${RESULT_ZH[r.result] || r.result}\t${r.checked_at}\t${(r.sources || []).join(",")}`);
    return;
  }

  // check
  const findings = loadFindings(ws);
  if (!findings.length) { console.error("findings.json 为空"); process.exit(1); }
  const errors = [], warnings = [], rows = [];
  for (const f of findings) {
    const st = String(f.status || "").toLowerCase();
    if (["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"].includes(st)) continue;
    const rec = db.findings[f.id];
    let status = "OK";
    if (!rec) { status = "缺记录"; errors.push(`${f.id} 缺公开性记录（确认后必须核验）`); }
    else if (rec.result === "suspected_public") { status = "疑似公开"; errors.push(`${f.id} 疑似公开：该洞不计分，换洞或补证`); }
    else if (rec.result === "unknown") { status = "未确认"; warnings.push(`${f.id} 公开性未确认：建议补查或降为 buffer`); }
    else if (!rec.checked_at || !(rec.sources || []).length) { status = "记录不全"; errors.push(`${f.id} 记录缺 checked_at/sources`); }
    rows.push({ id: f.id, title: f.title, result: rec?.result || "-", checked_at: rec?.checked_at || "-", sources: rec?.sources || [], status });
  }
  const out = { checked_at: nowIso(), findings: rows, errors, warnings };
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log("| 洞 | 公开性 | 核验时间 | 来源 | 结论 |");
    console.log("|---|---|---|---|---|");
    for (const r of rows) console.log(`| ${r.id} | ${RESULT_ZH[r.result] || r.result} | ${r.checked_at} | ${r.sources.join(",") || "-"} | ${r.status} |`);
    for (const e of errors) console.log(`✗ ${e}`);
    for (const w of warnings) console.log(`! ${w}`);
  }
  process.exit(errors.length ? 2 : (flags.strict && warnings.length ? 2 : 0));
}

if (isMainModule(import.meta.url)) main();