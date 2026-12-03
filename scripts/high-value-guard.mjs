#!/usr/bin/env node
// high-value-guard.mjs — 高分洞防遗失门（双重复核的机器执行层）
// 原则：高分洞（默认 CVSS ≥7.0）不允许被 EV/排序/名额静默淘汰——只能在三态中有明确归属：
//   selected（计分）/ buffer（补位）/ dropped（人工签字放弃：decision+reason+by+at）
// 同时要求高分洞具备双人复核记录（review.by / cvss_verified / evidence_verified / root_cause_verified）。
// 用法: node high-value-guard.mjs <工作区> [--min-score 7] [--strict] [--json]
// 退出码: 0=全部有归属; 2=存在未归属高分洞（或 --strict 时复核缺失）

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, readJson, writeJson, parseArgs, isMainModule, nowIso, bandOf, rootCauseKey,
} from "./contest-lib.mjs";

const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node high-value-guard.mjs <工作区> [--min-score 7] [--strict] [--json]");
    process.exit(1);
  }
  const minScore = Number(flags["min-score"] || 7);
  const strict = !!flags.strict;
  const findings = loadFindings(ws);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const selected = new Set((pf?.selected || []).map((x) => x.id));
  const buffer = new Set((pf?.buffer || []).map((x) => x.id));
  // 同根因变体：其簇的 chosen 在 selected/buffer 时视为"已合并"（不重复占名额，但不算遗失）
  const slotByKey = new Map();
  for (const c of pf?.clusters || []) {
    if (selected.has(c.chosen)) slotByKey.set(c.key, `merged→${c.chosen}（计分）`);
    else if (buffer.has(c.chosen)) slotByKey.set(c.key, `merged→${c.chosen}（buffer）`);
  }
  const exp = readJson(join(ws, "experiment-results.json"), null);
  const expMap = new Map((Array.isArray(exp?.findings) ? exp.findings : []).map((r) => [String(r.id).toUpperCase(), String(r.verdict || "")]));
  const novelty = readJson(join(ws, "novelty.json"), null)?.findings || {};

  const rows = [];
  let unaccounted = 0, reviewMissing = 0;
  for (const f of findings) {
    const score = scoreOfFinding(f);
    if (score < minScore) continue;
    if (["dismissed", "duplicate", "rejected", "排除"].includes(String(f.status || "").toLowerCase())) continue;
    const key = rootCauseKey(f);
    const slot = selected.has(f.id) ? "selected" : buffer.has(f.id) ? "buffer" : (slotByKey.get(key) || "none");
    const d = f.disposition || {};
    const droppedOk = slot !== "none" || (d.decision === "dropped" && d.reason_code && d.reason && d.by && d.at);
    if (!droppedOk) unaccounted++;
    const rv = f.review || {};
    const reviewOk = !!(rv.by && rv.at && rv.cvss_verified && rv.evidence_verified && rv.root_cause_verified);
    const nres = novelty[f.id]?.result || f?.novelty?.result || "";
    const pr = (() => {
      const v = expMap.get(String(f.id).toUpperCase());
      if (!v) return 0.6;
      if (/影响成立/.test(v)) return 1.0;
      if (/未成立|证据不足|对照污染|不可复现/.test(v)) return 0.3;
      return 0.6;
    })();
    const atRisk = pr < 0.8 || nres !== "not_public";
    if (!reviewOk) reviewMissing++;
    rows.push({
      id: f.id, title: f.title, score: Number(score.toFixed(1)), band: bandOf(score), slot,
      novelty: nres || "-", p_repro: pr, at_risk: atRisk,
      disposition: slot === "none" ? (d.decision ? `${d.decision}[${d.reason_code || "缺原因码"}]: ${d.reason || "缺 reason"}` : "未归属（无 disposition）") : "-",
      review_ok: reviewOk, review: rv,
    });
  }
  rows.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));

  const gaps = [];
  if (unaccounted) gaps.push(`${unaccounted} 个高分洞（≥${minScore}）未归属：必须在 selected/buffer，或写 disposition{decision:"dropped",reason,by,at}`);
  if (reviewMissing) gaps.push(`${reviewMissing} 个高分洞缺双人复核记录 review{by,at,cvss_verified,evidence_verified,root_cause_verified}`);
  for (const r of rows) if (r.at_risk && r.slot !== "none") gaps.push(`${r.id}（${r.score}）高分但在险：novelty=${r.novelty} / P_repro=${r.p_repro}——优先补实验或公开性定案，别让它掉出 5+buffer`);

  const out = { checked_at: nowIso(), min_score: minScore, high_value: rows.length, unaccounted, review_missing: reviewMissing, rows, gaps };
  writeJson(join(ws, "high-value-guard.json"), out);

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`高分洞（≥${minScore}）${rows.length} 个；未归属 ${unaccounted}；缺复核 ${reviewMissing}`);
    console.log("\n| 洞 | CVSS | 归属 | 公开性 | P_r | 在险 | 复核 | 归属说明 |");
    console.log("|---|---|---|---|---|---|---|---|");
    for (const r of rows) console.log(`| ${r.id} | ${r.score} | ${r.slot} | ${r.novelty} | ${r.p_repro} | ${r.at_risk ? "⚠" : "-"} | ${r.review_ok ? "✓" : "缺"} | ${r.disposition} |`);
    for (const g of gaps) console.log(`! ${g}`);
    console.log(unaccounted ? "结论: 有高分洞被静默淘汰——禁止提交" : "结论: 高分洞全部有明确归属");
  }
  process.exit(unaccounted || (strict && reviewMissing) ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();