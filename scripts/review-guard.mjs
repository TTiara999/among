#!/usr/bin/env node
// review-guard.mjs — 复核覆盖门：按 tier 校验维度×独立人数×盲审×分歧仲裁
// 用法: node review-guard.mjs <工作区> [--enforce] [--json]
// 退出码: 0=覆盖达标（或非 enforce 模式）; 2=--enforce 且有缺口

import { join, resolve } from "node:path";
import { existsSync, readFileSync } from "node:fs";
import {
  loadFindings, readJson, writeJson, parseArgs, isMainModule, nowIso,
  reviewTier, reviewRequirements, REVIEW_DIMENSIONS, scoreOfFinding, reviewPacketHash,
} from "./contest-lib.mjs";

const OPEN = new Set(["dismissed", "open_review_gap"]);

function packetOk(ws, r) {
  if (!r.packet_file) return false;
  const p = join(ws, r.packet_file.replace(/^[\\/]+/, ""));
  if (!existsSync(p)) return false;
  try {
    const pk = JSON.parse(readFileSync(p, "utf8"));
    return reviewPacketHash(pk) === r.packet_sha256;
  } catch { return false; }
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) { console.error("用法: node review-guard.mjs <工作区> [--enforce] [--json]"); process.exit(1); }
  const findings = loadFindings(ws);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const inSlot = new Set([...(pf?.selected || []), ...(pf?.buffer || [])].map((x) => x.id));
  const rows = [];
  let gaps = 0;

  for (const f of findings) {
    const st = String(f.status || "").toLowerCase();
    if (OPEN.has(st) || ["candidate"].includes(st)) continue;
    const tier = reviewTier(f);
    const req = reviewRequirements(tier);
    const enforceThis = tier === "A" || tier === "B" || inSlot.has(f.id);
    if (!enforceThis) continue;
    const reviews = (f.reviews || []).filter((r) => packetOk(ws, r));
    const byDim = {};
    for (const r of reviews) {
      byDim[r.dimension] = byDim[r.dimension] || [];
      byDim[r.dimension].push(r);
    }
    const missing = [];
    const detail = {};
    for (const dim of REVIEW_DIMENSIONS) {
      const need = req[dim] || 0;
      if (!need) continue;
      const got = byDim[dim] || [];
      const names = new Set(got.map((r) => r.reviewer?.name)).size;
      const blind = got.some((r) => r.blind);
      detail[dim] = { need, got: names, blind };
      if (names < need) missing.push(`${dim} ${names}/${need}`);
      if ((dim === "cvss" || dim === "novelty") && tier === "A" && !blind) missing.push(`${dim} 缺盲审`);
      if (dim === "cvss" && tier === "B" && !blind) missing.push(`${dim} 缺盲审`);
    }
    // 分歧：任一 disagree 且无仲裁覆盖 → 未决
    const disagreements = (f.reviews || []).filter((r) => r.verdict === "disagree");
    const adjudications = f.adjudications || [];
    const unadjudicated = disagreements.filter((r) => !adjudications.some((a) => (a.triggers || []).includes(r.review_id)));
    const reviewerNames = new Set((f.reviews || []).map((r) => r.reviewer?.name));
    const adjBad = adjudications.filter((a) => reviewerNames.has(a.arbiter?.name));
    if (unadjudicated.length) missing.push(`分歧未仲裁 ${unadjudicated.length} 条`);
    if (adjBad.length) missing.push(`仲裁者参与了复核 ${adjBad.length} 条`);

    if (missing.length) gaps++;
    rows.push({ id: f.id, tier, score: Number(scoreOfFinding(f).toFixed(1)), in_slot: inSlot.has(f.id), detail, missing, unresolved_disagreements: unadjudicated.length });
  }

  const out = { checked_at: nowIso(), findings: rows.length, gaps, rows };
  writeJson(join(ws, "review-coverage.json"), out);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`需复核 finding: ${rows.length}；缺口: ${gaps}`);
    console.log("\n| 洞 | tier | CVSS | 槽 | 覆盖/缺口 |");
    console.log("|---|---|---|---|---|");
    for (const r of rows) {
      const cov = Object.entries(r.detail).map(([d, v]) => `${d}:${v.got}/${v.need}${v.blind ? "B" : ""}`).join(" ");
      console.log(`| ${r.id} | ${r.tier} | ${r.score} | ${r.in_slot ? "✓" : "-"} | ${cov}${r.missing.length ? " ✗ " + r.missing.join("；") : " ✓"} |`);
    }
    console.log(gaps ? "结论: 复核覆盖不足（--enforce 时阻断）" : "结论: 复核覆盖达标");
  }
  process.exit(flags.enforce && gaps ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();