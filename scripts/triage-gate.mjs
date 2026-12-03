#!/usr/bin/env node
// triage-gate.mjs — 新洞质量门（对应 SonarQube "新代码零新问题"）
// 规则：finalize 时不允许存在"未处置"的候选/待确认；每条要么有归宿，要么有带原因码的处置。
// 消费：findings.json 的 candidate/open_proof_gap + variant-candidates.json 的 pending
// 用法: node triage-gate.mjs <工作区> [--include-variants] [--strict] [--json]
// 退出码: 0=清零; 2=存在积压

import { join, resolve } from "node:path";
import { existsSync } from "node:fs";
import { loadFindings, readJson, writeJson, parseArgs, isMainModule, nowIso } from "./contest-lib.mjs";

const CODES = ["false_positive", "duplicate", "out_of_scope", "low_value", "unreproducible", "public"];

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node triage-gate.mjs <工作区> [--include-variants] [--strict] [--json]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  const backlog = [];
  for (const f of findings) {
    const st = String(f.status || "").toLowerCase();
    if (!["candidate", "open_proof_gap", "待确认"].includes(st)) continue;
    const d = f.disposition || {};
    const resolved = d.decision && CODES.includes(String(d.reason_code)) && d.reason && d.by && d.at;
    if (!resolved) backlog.push({ kind: "finding", id: f.id, status: f.status, reason: "候选/待确认未处置（缺 disposition 或原因码）" });
  }

  const variants = readJson(join(ws, "variant-candidates.json"), null);
  if (flags["include-variants"] && variants?.candidates) {
    for (const v of variants.candidates) {
      if (v.status && v.status !== "pending") continue;
      const d = v.disposition || {};
      const resolved = d.decision && CODES.includes(String(d.reason_code)) && d.reason && d.by && d.at;
      if (!resolved) backlog.push({ kind: "variant", id: v.id, seed: v.seed, file: `${v.file}:${v.line}`, reason: "变体候选未 triage（确认/排除/签字）" });
    }
  }

  const codes = {};
  for (const f of findings) {
    const c = f?.disposition?.reason_code;
    if (c && CODES.includes(c)) codes[c] = (codes[c] || 0) + 1;
  }

  const out = { checked_at: nowIso(), backlog: backlog.length, rows: backlog, disposition_codes: codes };
  writeJson(join(ws, "triage-gate.json"), out);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`未处置候选/待确认: ${backlog.length}`);
    for (const b of backlog) console.log(`✗ [${b.kind}] ${b.id} ${b.file || b.status || ""} — ${b.reason}`);
    console.log(`处置原因码分布: ${Object.entries(codes).map(([k, v]) => `${k}=${v}`).join(" ") || "无"}`);
    console.log(backlog.length ? "结论: 有积压——新洞必须当场 triage（确认/排除/签字）" : "结论: 候选已清零");
  }
  process.exit(backlog.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();