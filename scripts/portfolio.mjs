#!/usr/bin/env node
// portfolio.mjs — 赛制组合器（得分优先 EV 版）：根因聚类 + 同簇合并 + 选 5+2
// 赛制：每靶最多提交 10 个，只计最高 5 个 0day；同一处缺陷变体合并为 1 条，占 1 个名额。
// 排序目标：期望得分最大化（不做时间/截止衰减）
//   EV = P_novelty × P_repro × CVSS × C_chain
//   P_novelty: not_public=1.0 / unknown=0.5 / suspected_public=0（剔除）
//   P_repro:   影响成立=1.0 / 未实验=0.6 / 不成立或证据不足=0.3
//   C_chain:   1.0 普通 / 1.2 解锁 ≥1 个独立根因簇 / 1.4 解锁 ≥2 个（gateway 洞）
// 选择规则：每簇取 EV 最高者 → 簇按 EV 降序 → 前 5 计分 + 后 1~2 buffer（buffer 同样配四件套）
// 用法:
//   node portfolio.mjs <工作区> [--top 5] [--buffer 2] [--report-score 8] [--include-open] [--strict] [--json]
// 退出码: 0=正常; 2=根因簇不足/存在疑似公开（--strict 时）

import { join, resolve } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, rootCauseKey, categoryOf, bandOf,
  writeJson, parseArgs, isMainModule, readJson, nowIso,
} from "./contest-lib.mjs";

const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);

function pNovelty(result) {
  if (result === "suspected_public") return 0;
  if (result === "unknown" || !result) return 0.5;
  return 1.0;
}

function pRepro(expMap, f) {
  const v = expMap.get(String(f.id).toUpperCase());
  if (!v) return 0.6;
  if (/影响成立/.test(v)) return 1.0;
  if (/未成立|证据不足|对照污染|不可复现/.test(v)) return 0.3;
  return 0.6;
}

function chainMult(f) {
  const explicit = Number(f?.chain_multiplier);
  if (Number.isFinite(explicit) && explicit > 0) return Math.min(1.5, Math.max(1, explicit));
  const unlocks = Number(f?.chain?.unlocks || 0);
  return 1 + 0.2 * Math.min(2, Math.max(0, unlocks));
}

// E8 报告实分回灌：4（完整性）+3（方法）+3（关联性）
function estimateReportScore(ws, explicit) {
  if (explicit != null) return { score: Number(explicit), source: "flag" };
  const val = readJson(join(ws, "report-validation.json"), null);
  if (!val) return { score: 8, source: "default（无 report-validation.json）" };
  const chapters = val.chapters || [];
  const found = chapters.filter((c) => c.found).length;
  const headerOk = val.table?.header_ok ? 1 : 0;
  const noPlaceholder = (val.placeholders || []).length === 0 ? 1 : 0;
  const noErrors = (val.errors || []).length === 0 ? 1 : 0;
  const completeness = 4 * ((found / 6) * 0.4 + headerOk * 0.2 + noPlaceholder * 0.2 + noErrors * 0.2);
  const m = readJson(join(ws, "method.json"), null);
  let method = 0;
  if (m) {
    if ((m.tools || []).length) method += 0.6;
    if (m.surface?.routes != null) method += 0.6;
    if (m.funnel?.confirmed != null) method += 0.6;
    if ((m.ai_workflow || []).length) method += 0.6;
    if ((m.chains || []).length) method += 0.6;
  }
  method = Math.min(3, method);
  const cons = readJson(join(ws, "consistency.json"), null);
  const relevance = !cons ? 1.5 : (cons.errors || []).length === 0 ? 3 : 0;
  const total = Math.max(0, Math.min(10, completeness + method + relevance));
  return { score: Number(total.toFixed(1)), source: "report-validation+method+consistency", parts: { completeness: Number(completeness.toFixed(1)), method: Number(method.toFixed(1)), relevance: Number(relevance.toFixed(1)) } };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node portfolio.mjs <工作区> [--top 5] [--buffer 2] [--include-open] [--strict] [--json]");
    process.exit(1);
  }
  const top = Number(flags.top || 5);
  const buffer = Number(flags.buffer || 2);
  const includeOpen = !!flags["include-open"];
  const strict = !!flags.strict;

  const all = loadFindings(ws);
  if (!all.length) { console.error("findings.json 为空"); process.exit(1); }
  const noveltyDb = readJson(join(ws, "novelty.json"), null);
  const noveltyOf = (f) => noveltyDb?.findings?.[f.id]?.result || f?.novelty?.result || "";
  const exp = readJson(join(ws, "experiment-results.json"), null);
  const expMap = new Map((Array.isArray(exp?.findings) ? exp.findings : []).map((r) => [String(r.id).toUpperCase(), String(r.verdict || "")]));
  const report = estimateReportScore(ws, flags["report-score"] != null ? flags["report-score"] : null);

  const CODE = { dismissed: "false_positive", duplicate: "duplicate", "排除": "false_positive", "待确认": "unreproducible", candidate: "low_value", rejected: "false_positive", open_proof_gap: "unreproducible" };
  const excluded = [];
  const usable = [];
  for (const f of all) {
    const st = String(f.status || "").toLowerCase();
    if (!includeOpen && OPEN_STATUS.has(st)) {
      excluded.push({ id: f.id, title: f.title, reason: `状态 ${f.status}`, code: f?.disposition?.reason_code || CODE[st] || `status:${st}` });
      continue;
    }
    const nres = String(noveltyOf(f));
    if (nres === "suspected_public") { excluded.push({ id: f.id, title: f.title, reason: "公开性门判定疑似公开（人工定案后重跑）", code: "public" }); continue; }
    const score = scoreOfFinding(f);
    const pn = pNovelty(nres);
    const pr = pRepro(expMap, f);
    const cm = chainMult(f);
    const ev = pn * pr * score * cm;
    usable.push({ ...f, _score: score, _cat: categoryOf(f), _key: rootCauseKey(f), _pn: pn, _pr: pr, _cm: cm, _ev: Number(ev.toFixed(2)) });
  }

  // 按根因簇聚合：簇内取 EV 最高者（同分再看 CVSS）
  const map = new Map();
  for (const f of usable) {
    if (!map.has(f._key)) map.set(f._key, []);
    map.get(f._key).push(f);
  }
  const clusters = [];
  for (const [key, arr] of map) {
    const sorted = [...arr].sort((a, b) => b._ev - a._ev || b._score - a._score);
    const chosen = sorted[0];
    clusters.push({
      key,
      category: chosen._cat,
      title: chosen.title,
      chosen: chosen.id,
      chosen_score: Number(chosen._score.toFixed(1)),
      chosen_band: bandOf(chosen._score),
      chosen_ev: chosen._ev,
      novelty_p: chosen._pn,
      repro_p: chosen._pr,
      chain_mult: chosen._cm,
      ids: sorted.map((x) => x.id),
      variants: sorted.slice(1).map((x) => ({ id: x.id, score: Number(x._score.toFixed(1)), ev: x._ev })),
      vector: chosen?.cvss?.vector || "",
    });
  }
  clusters.sort((a, b) => (b.chosen_ev - a.chosen_ev) || (b.chosen_score - a.chosen_score) || a.chosen.localeCompare(b.chosen));

  const selected = clusters.slice(0, top);
  const bufferList = clusters.slice(top, top + buffer);
  const vulnPoints = selected.reduce((s, c) => s + c.chosen_score, 0);
  const evPoints = selected.reduce((s, c) => s + c.chosen_ev, 0);
  const categories = [...new Set(selected.map((c) => c.category))];
  const variantRows = clusters.reduce((s, c) => s + c.variants.length, 0);

  const gaps = [];
  if (clusters.length < top) gaps.push(`根因簇只有 ${clusters.length} 个，不足 ${top} 个计分名额——继续找不同缺陷位置的洞，不要交同根因变体`);
  if (categories.length < 3) gaps.push(`计分簇只覆盖 ${categories.length} 类攻击面（${categories.join("/")}）——建议补鉴权/注入/遍历等不同类别，分散风险`);
  if (variantRows > 0) gaps.push(`有 ${variantRows} 条同根因变体：合并后各占 1 个名额，提交它们不会增加计分洞数`);
  for (const c of selected) if (!c.vector) gaps.push(`${c.chosen} 缺 CVSS 向量——先跑 cvss31.mjs 定级`);
  if (bufferList.length === 0) gaps.push(`buffer 为空：建议留 1 条补位（被拒时顶上，需配齐四件套含报告行）`);

  const out = {
    generated_at: nowIso(),
    target: flags.target || null,
    policy: { top, buffer, include_open: includeOpen, ranking: "EV = P_novelty × P_repro × CVSS × C_chain" },
    stats: {
      findings_total: all.length,
      usable: usable.length,
      clusters: clusters.length,
      selected: selected.length,
      buffer: bufferList.length,
      variant_rows_merged: variantRows,
      categories: categories.length,
      vuln_points: Number(vulnPoints.toFixed(1)),
      ev_points: Number(evPoints.toFixed(1)),
      report_points_estimate: report.score,
      report_estimate_source: report.source,
      report_estimate_parts: report.parts || null,
      total_estimate: Number((vulnPoints + report.score).toFixed(1)),
    },
    selected: selected.map((c) => ({
      id: c.chosen, score: c.chosen_score, band: c.chosen_band, category: c.category, title: c.title,
      cluster_key: c.key, ev: c.chosen_ev, novelty_p: c.novelty_p, repro_p: c.repro_p, chain_mult: c.chain_mult,
      variants: c.variants,
    })),
    buffer: bufferList.map((c) => ({ id: c.chosen, score: c.chosen_score, category: c.category, title: c.title, ev: c.chosen_ev, novelty_p: c.novelty_p, repro_p: c.repro_p })),
    clusters,
    excluded,
    gaps,
  };
  writeJson(join(ws, "portfolio.json"), out);

  const md = [];
  md.push(`# 组合器 · ${flags.target || "当前靶"}`, "");
  md.push(`- 发现 ${all.length} 条，可用 ${usable.length} 条，聚成 **${clusters.length} 个根因簇**`);
  md.push(`- 计分选 ${selected.length} 条，buffer ${bufferList.length} 条；同根因变体合并 ${variantRows} 条`);
  md.push(`- 预估：漏洞 ${out.stats.vuln_points}（EV ${out.stats.ev_points}）+ 报告 ${report.score}（${report.source}）= **${out.stats.total_estimate} 分**`);
  md.push("", "| 序号 | 选中洞 | CVSS | EV | P_n | P_r | C | 类别 | 同簇变体 | 标题 |", "|---|---|---|---|---|---|---|---|---|---|");
  selected.forEach((c, i) => md.push(`| ${i + 1} | ${c.chosen} | ${c.chosen_score.toFixed(1)} | ${c.chosen_ev.toFixed(1)} | ${c.novelty_p} | ${c.repro_p} | ${c.chain_mult} | ${c.category} | ${c.variants.map((v) => v.id).join(",") || "-"} | ${c.title} |`));
  if (bufferList.length) {
    md.push("", "**Buffer（补位，配齐四件套含报告行）**", "", "| 洞 | CVSS | EV | 类别 | 标题 |", "|---|---|---|---|---|");
    for (const c of bufferList) md.push(`| ${c.chosen} | ${c.chosen_score.toFixed(1)} | ${c.chosen_ev.toFixed(1)} | ${c.category} | ${c.title} |`);
  }
  if (excluded.length) {
    md.push("", "**未参与组合**", "", "| 洞 | 原因码 | 原因 |", "|---|---|---|");
    for (const e of excluded) md.push(`| ${e.id} | ${e.code} | ${e.reason} |`);
  }
  if (gaps.length) { md.push("", "## 缺口", ""); for (const g of gaps) md.push(`- ${g}`); }
  md.push("", "> 排序依据：EV = P(公开性)×P(复现)×CVSS×C(连锁)，目标为最大化期望得分（无时间衰减）。");
  writeFileSync(join(ws, "portfolio.md"), md.join("\n") + "\n", "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(md.join("\n"));
    console.error(`\n已写 ${join(ws, "portfolio.json")} / portfolio.md`);
  }

  const hard = gaps.filter((g) => g.includes("疑似公开") || g.includes("根因簇只有"));
  process.exit(strict && hard.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();