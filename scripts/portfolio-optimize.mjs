#!/usr/bin/env node
// portfolio-optimize.mjs — 赛制 10 槽位组合器（5 计分 + 5 保险；前 6 个根因不同）
// 规则依据：每题最多提交 10 个，只计最高 5 个 0day；单洞 CVSS 3.1 最高 10 分；
//          同缺陷变体合并为 1 条；root_key = file + function + fix_point。
// 选择目标：先保证 5 个计分位；再用 5 个高置信保险位兜底；前 6 个必须 root_key 不同。
// 排序：CVSS 降序 → 0day 层级（A not_public / B suspect）→ 证据层级（E3/E2/E1）。
// 用法:
//   node portfolio-optimize.mjs <工作区> [--top 5] [--slots 10] [--min-distinct 6]
//        [--include-open] [--strict] [--target 赛题N] [--json]
// 输出: portfolio-optimized.json / PORTFOLIO-OPTIMIZED.md
// 退出码: 0=正常; 2=--strict 且计分位/前 6 不同根因不足

import { join, resolve } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, rootCauseKey, categoryOf, bandOf,
  writeJson, parseArgs, isMainModule, nowIso,
} from "./contest-lib.mjs";

const OPEN = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);

function noveltyTier(f) {
  const r = String(f?.novelty?.result || f?.novelty || "").toLowerCase();
  if (["suspected_public", "public", "known", "已公开", "公开"].includes(r)) return "known";
  if (["not_public", "未公开", "not-public"].includes(r)) return "A";
  if (String(f?.disposition?.reason_code || "").toLowerCase() === "public") return "known";
  return "B";
}

function evidenceTier(f) {
  const p = String(f?.poc?.path || "");
  const s = `${f?.verification || ""} ${f?.evidence || ""} ${f?.status || ""}`.toLowerCase();
  if (p && /dynamic|动态|执行|pass|实测|复现/.test(s)) return "E3";
  if (p) return "E2";
  return "E1";
}

function shortKey(key) {
  return String(key || "").replace(/^rc:/, "").split("::").filter(Boolean).slice(0, 2).join("::").slice(0, 90);
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node portfolio-optimize.mjs <工作区> [--top 5] [--slots 10] [--min-distinct 6] [--include-open] [--strict] [--target 赛题N] [--json]");
    process.exit(1);
  }
  const top = Number(flags.top || 5);
  const slots = Number(flags.slots || 10);
  const minDistinct = Number(flags["min-distinct"] || 6);
  const includeOpen = !!flags["include-open"];
  const strict = !!flags.strict;

  const all = loadFindings(ws);
  if (!all.length) { console.error("findings.json 为空"); process.exit(1); }

  const excluded = [];
  const usable = [];
  for (const f of all) {
    const st = String(f.status || "").toLowerCase();
    if (OPEN.has(st) && !includeOpen) {
      excluded.push({ id: f.id, reason: `状态 ${f.status}（未确认，不占槽位）` });
      continue;
    }
    const tier = noveltyTier(f);
    if (tier === "known") {
      excluded.push({ id: f.id, reason: "已收录/疑似公开（novelty=known）" });
      continue;
    }
    const score = scoreOfFinding(f);
    if (!(score > 0)) {
      excluded.push({ id: f.id, reason: "CVSS 为 0 或无有效向量" });
      continue;
    }
    usable.push({
      ...f, _score: score, _tier: tier, _ev: evidenceTier(f),
      _key: rootCauseKey(f), _cat: categoryOf(f),
    });
  }

  // 根因聚类：同 root_key 只留 CVSS 最高代表；变体进 variants，不占不同根因名额。
  const tierRank = { A: 0, B: 1, known: 2 };
  const evRank = { E3: 0, E2: 1, E1: 2 };
  const map = new Map();
  for (const f of usable) {
    if (!map.has(f._key)) map.set(f._key, []);
    map.get(f._key).push(f);
  }
  const clusters = [];
  for (const [key, arr] of map) {
    const sorted = [...arr].sort((a, b) => (b._score - a._score) || (tierRank[a._tier] - tierRank[b._tier]));
    const chosen = sorted[0];
    clusters.push({
      root_key: key, short_key: shortKey(key), category: chosen._cat,
      chosen: chosen.id, score: Number(chosen._score.toFixed(1)), band: bandOf(chosen._score),
      tier: chosen._tier, evidence: chosen._ev, title: chosen.title,
      variants: sorted.slice(1).map((x) => ({ id: x.id, score: Number(x._score.toFixed(1)), evidence: x._ev })),
    });
  }
  clusters.sort((a, b) => (b.score - a.score) || (tierRank[a.tier] - tierRank[b.tier]) || (evRank[a.evidence] - evRank[b.evidence]) || a.chosen.localeCompare(b.chosen));

  // 先放所有不同根因簇，再用变体补位（变体只作保险，不计入“不同根因”）。
  const chosenList = clusters.map((c) => ({ ...c, is_variant: false }));
  if (chosenList.length < slots) {
    const variantPool = [];
    for (const c of clusters) for (const v of c.variants) variantPool.push({ ...v, root_key: c.root_key, short_key: c.short_key, category: c.category, title: c.title, is_variant: true, tier: c.tier, band: c.band });
    variantPool.sort((a, b) => b.score - a.score);
    for (const v of variantPool) {
      if (chosenList.length >= slots) break;
      chosenList.push(v);
    }
  }

  const selected = chosenList.slice(0, top);
  const buffer = chosenList.slice(top, slots);
  const selectedRows = selected.map((x, i) => ({ rank: i + 1, slot: "scoring", ...x }));
  const bufferRows = buffer.map((x, i) => ({ rank: top + i + 1, slot: "buffer", ...x }));
  const distinctFirst6 = new Set(chosenList.slice(0, minDistinct).map((x) => x.root_key).filter(Boolean)).size;
  const distinctSelected = new Set(selected.map((x) => x.root_key).filter(Boolean)).size;
  const categories = [...new Set(selected.map((x) => x.category))];
  const variantsMerged = clusters.reduce((s, c) => s + c.variants.length, 0);
  const top5Points = selected.reduce((s, x) => s + Number(x.score || 0), 0);

  const gaps = [];
  const suspectCount = selected.filter((x) => x.tier === "B").length;
  if (suspectCount) gaps.push(`${suspectCount} 条计分候选为 B 层（novelty 未核验）——提交前跑 novelty-log 定案`);
  if (selected.length < top) gaps.push(`计分位只有 ${selected.length} 条，不足 ${top} 条——继续找不同根因洞`);
  if (distinctFirst6 < minDistinct) gaps.push(`前 ${minDistinct} 个槽位只有 ${distinctFirst6} 个不同根因——不要用同根因变体充数`);
  if (chosenList.length < slots) gaps.push(`可用槽位只有 ${chosenList.length} 条，不足 ${slots}——多重筛选后仍不足才不填满`);
  if (categories.length < 3) gaps.push(`计分洞只覆盖 ${categories.length} 类攻击面（${categories.join("/")}）——建议补鉴权/注入/文件等不同类别`);
  for (const x of selected) if (!x.score) gaps.push(`${x.chosen || x.id} 缺 CVSS 分数`);

  const out = {
    generated_at: nowIso(),
    target: flags.target || null,
    policy: { top, slots, min_distinct: minDistinct, include_open: includeOpen, ranking: "CVSS desc -> novelty A/B -> evidence E3/E2/E1" },
    stats: {
      findings_total: all.length,
      usable: usable.length,
      clusters: clusters.length,
      chosen: chosenList.length,
      selected: selected.length,
      buffer: buffer.length,
      variants_merged: variantsMerged,
      distinct_first6: distinctFirst6,
      distinct_selected: distinctSelected,
      categories: categories.length,
      top5_points: Number(top5Points.toFixed(1)),
      excluded: excluded.length,
    },
    selected: selectedRows,
    buffer: bufferRows,
    clusters,
    excluded,
    gaps,
  };
  writeJson(join(ws, "portfolio-optimized.json"), out);

  const md = [];
  md.push(`# 10 槽位组合 · ${flags.target || "当前靶"}`, "");
  md.push(`- 发现 ${all.length} 条，可用 ${usable.length} 条，聚成 **${clusters.length} 个根因簇**`);
  md.push(`- 选择 ${chosenList.length} 条：计分 ${selected.length} + 保险 ${buffer.length}；前 ${minDistinct} 槽不同根因 **${distinctFirst6}** 个`);
  md.push(`- 同根因变体合并 ${variantsMerged} 条；计分洞 CVSS 合计 **${top5Points.toFixed(1)}**`);
  md.push("", "| 排名 | 槽位 | 洞 | CVSS | 0day | 证据 | 根因键 | 变体 | 标题 |", "|---|---|---|---|---|---|---|---|---|");
  for (const x of [...selectedRows, ...bufferRows]) {
    md.push(`| ${x.rank} | ${x.slot} | ${x.chosen || x.id}${x.is_variant ? "（变体）" : ""} | ${Number(x.score).toFixed(1)} | ${x.tier} | ${x.evidence} | ${x.short_key || "-"} | ${(x.variants || []).map((v) => v.id).join(",") || "-"} | ${x.title} |`);
  }
  if (excluded.length) {
    md.push("", "**未参与组合**", "", "| 洞 | 原因 |", "|---|---|");
    for (const e of excluded) md.push(`| ${e.id} | ${e.reason} |`);
  }
  if (gaps.length) { md.push("", "## 缺口", ""); for (const g of gaps) md.push(`- ${g}`); }
  md.push("", "> 规则：5 个计分位只取最高 CVSS；前 6 槽必须 root_key 不同；变体只作保险，不占“不同根因”名额。");
  writeFileSync(join(ws, "PORTFOLIO-OPTIMIZED.md"), md.join("\n") + "\n", "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(md.join("\n"));
    console.error(`\n已写 ${join(ws, "portfolio-optimized.json")} / PORTFOLIO-OPTIMIZED.md`);
  }
  process.exit(strict && (selected.length < top || distinctFirst6 < minDistinct) ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();