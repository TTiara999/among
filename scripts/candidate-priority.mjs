#!/usr/bin/env node
// candidate-priority.mjs — 得分优先的"下一个打哪个"队列（E6）
// 排序: EV = P_novelty × P_repro × CVSS × C_chain，并对"缺簇类别"给覆盖加成（×1.3）
// 用途: 每轮确认后回答"下一小时投给哪个候选"，避免在同一类别堆变体、或追低期望高分洞
// 用法: node candidate-priority.mjs <工作区> [--top 10] [--json]
// 退出码: 0=正常

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, rootCauseKey, categoryOf, readJson,
  parseArgs, isMainModule,
} from "./contest-lib.mjs";

const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "rejected", "duplicate", "排除", "待确认"]);

function pNovelty(r) { return r === "suspected_public" ? 0 : (!r || r === "unknown" ? 0.5 : 1.0); }
function pRepro(expMap, f) {
  const v = expMap.get(String(f.id).toUpperCase());
  if (!v) return 0.6;
  if (/影响成立/.test(v)) return 1.0;
  if (/未成立|证据不足|对照污染|不可复现/.test(v)) return 0.3;
  return 0.6;
}
function chainMult(f) {
  const e = Number(f?.chain_multiplier);
  if (Number.isFinite(e) && e > 0) return Math.min(1.5, Math.max(1, e));
  return 1 + 0.2 * Math.min(2, Math.max(0, Number(f?.chain?.unlocks || 0)));
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) { console.error("用法: node candidate-priority.mjs <工作区> [--top 10] [--json]"); process.exit(1); }
  const top = Number(flags.top || 10);
  const findings = loadFindings(ws).filter((f) => !["dismissed", "duplicate", "rejected", "排除"].includes(String(f.status || "").toLowerCase()));
  const novelty = readJson(join(ws, "novelty.json"), null)?.findings || {};
  const exp = readJson(join(ws, "experiment-results.json"), null);
  const expMap = new Map((Array.isArray(exp?.findings) ? exp.findings : []).map((r) => [String(r.id).toUpperCase(), String(r.verdict || "")]));
  const radar = readJson(join(ws, "cluster-radar.json"), null);
  const missing = new Set(radar?.missing_categories || []);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const inSlot = new Set([...(pf?.selected || []), ...(pf?.buffer || [])].map((x) => x.id));

  const rows = findings.map((f) => {
    const nres = novelty[f.id]?.result || f?.novelty?.result || "";
    const pn = pNovelty(nres), pr = pRepro(expMap, f), cm = chainMult(f);
    const score = scoreOfFinding(f);
    const cat = categoryOf(f);
    const confirmed = !OPEN_STATUS.has(String(f.status || "").toLowerCase()) && String(f.status || "").toLowerCase() !== "candidate";
    const base = pn * pr * score * cm;
    const bonus = missing.has(cat) ? 1.3 : 1.0;
    const ev = base * bonus;
    const actions = [];
    if (!confirmed) actions.push("确认（攻击/对照断言）");
    if (nres !== "not_public") actions.push("公开性核验（novelty-search）");
    if (pr < 1) actions.push("复现/实验（repeat-3）");
    if (score < 9 && /\b(auth|injection|ssrf|traversal)\b/.test(cat)) actions.push("升级链（+CVSS）");
    if (!inSlot) actions.push("争取计入 5+buffer 槽");
    return {
      id: f.id, title: f.title, status: f.status || "", category: cat, missing_category: missing.has(cat),
      score: Number(score.toFixed(1)), p_novelty: pn, p_repro: pr, chain_mult: cm,
      base_ev: Number(base.toFixed(2)), coverage_bonus: bonus, ev: Number(ev.toFixed(2)),
      in_slot: inSlot.has(f.id), cluster_key: rootCauseKey(f), actions,
    };
  }).sort((a, b) => b.ev - a.ev || b.score - a.score);

  const out = { generated_at: new Date().toISOString(), missing_categories: [...missing], rows: rows.slice(0, top) };
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`缺簇类别: ${missing.size ? [...missing].join(", ") : "无"}（覆盖加成 ×1.3）`);
    console.log("\n| # | 洞 | 状态 | 类别 | CVSS | P_n | P_r | C | EV | 槽 | 下一步 |");
    console.log("|---|---|---|---|---|---|---|---|---|---|---|");
    out.rows.forEach((r, i) => console.log(`| ${i + 1} | ${r.id} | ${r.status || "-"} | ${r.category}${r.missing_category ? "★" : ""} | ${r.score} | ${r.p_novelty} | ${r.p_repro} | ${r.chain_mult} | ${r.ev} | ${r.in_slot ? "✓" : "-"} | ${r.actions.join(" → ")} |`));
    console.log("\n★ = 缺簇类别（优先补，避免同根因/同类过度集中）");
  }
}

if (isMainModule(import.meta.url)) main();