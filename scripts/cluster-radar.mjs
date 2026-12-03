#!/usr/bin/env node
// cluster-radar.mjs — 根因簇雷达（E3）：分类别统计簇覆盖，缺类红灯，防 D4 才发现只有 4 簇
// 用法: node cluster-radar.mjs <工作区> [--strict] [--json]
// 退出码: 0=正常; 2=簇不足 5 类（--strict 时）

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import {
  loadFindings, rootCauseKey, categoryOf, scoreOfFinding, readJson, writeJson,
  parseArgs, isMainModule, nowIso,
} from "./contest-lib.mjs";

const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
const PRIORITY = ["auth", "injection", "ssrf", "traversal", "xss", "config", "deserialization", "sqli", "ssti"];
const LABEL = { auth: "鉴权/越权", injection: "代码/命令注入", ssrf: "SSRF", traversal: "路径遍历", xss: "XSS", config: "配置/凭证", deserialization: "反序列化", sqli: "SQL 注入", ssti: "模板注入", other: "其他" };

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node cluster-radar.mjs <工作区> [--strict] [--json]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const selectedIds = new Set((pf?.selected || []).map((x) => x.id));
  const bufferIds = new Set((pf?.buffer || []).map((x) => x.id));

  const confirmed = findings.filter((f) => !OPEN_STATUS.has(String(f.status || "").toLowerCase()));
  const clusters = new Map(); // key -> {id, score, cat}
  for (const f of confirmed) {
    const k = rootCauseKey(f);
    const cur = clusters.get(k);
    const score = scoreOfFinding(f);
    if (!cur || score > cur.score) clusters.set(k, { id: f.id, score, cat: categoryOf(f) });
  }
  const byCat = {};
  for (const c of clusters.values()) {
    byCat[c.cat] = byCat[c.cat] || { clusters: 0, selected: 0, ids: [] };
    byCat[c.cat].clusters++;
    byCat[c.cat].ids.push(c.id);
    if (selectedIds.has(c.id) || bufferIds.has(c.id)) byCat[c.cat].selected++;
  }
  const rows = PRIORITY.map((cat) => ({
    category: cat, label: LABEL[cat] || cat,
    clusters: byCat[cat]?.clusters || 0,
    selected: byCat[cat]?.selected || 0,
    ids: byCat[cat]?.ids || [],
    missing: !(byCat[cat]?.clusters),
  }));
  const extra = Object.keys(byCat).filter((c) => !PRIORITY.includes(c)).map((cat) => ({ category: cat, label: LABEL[cat] || cat, clusters: byCat[cat].clusters, selected: byCat[cat].selected, ids: byCat[cat].ids, missing: false }));
  const all = [...rows, ...extra];
  const totalClusters = clusters.size;
  const selectedClusters = [...clusters.values()].filter((c) => selectedIds.has(c.id) || bufferIds.has(c.id)).length;
  const missingTop = rows.filter((r) => r.clusters === 0).map((r) => r.label);

  const gaps = [];
  if (totalClusters < 5) gaps.push(`根因簇 ${totalClusters}/5：还差 ${5 - totalClusters} 个不同缺陷位置的洞`);
  if (selectedClusters < 5) gaps.push(`计分+buffer 仅覆盖 ${selectedClusters} 簇（需 5 计分 + 1 buffer）`);
  if (missingTop.length) gaps.push(`未覆盖的攻击面: ${missingTop.slice(0, 5).join("、")}——优先补这些类别，别在同一类里堆变体`);

  const out = { generated_at: nowIso(), target: pf?.target || null, total_clusters: totalClusters, selected_clusters: selectedClusters, categories: all.filter((r) => r.clusters > 0), missing_categories: missingTop, gaps };
  writeJson(join(ws, "cluster-radar.json"), out);

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`根因簇 ${totalClusters} 个（计分+buffer 覆盖 ${selectedClusters}）`);
    console.log("\n| 类别 | 簇 | 计分/buffer | 洞 | 状态 |");
    console.log("|---|---|---|---|---|");
    for (const r of all) {
      if (!r.clusters && !PRIORITY.slice(0, 5).includes(r.category)) continue;
      console.log(`| ${r.label} | ${r.clusters} | ${r.selected} | ${r.ids.join(",") || "-"} | ${r.missing ? "缺" : "✓"} |`);
    }
    for (const g of gaps) console.log(`! ${g}`);
    console.log(totalClusters >= 5 && selectedClusters >= 5 ? "结论: 簇覆盖达标" : "结论: 簇不足，优先补缺类");
  }
  process.exit(flags.strict && totalClusters < 5 ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();