#!/usr/bin/env node
// review-adjudicate.mjs — 复核分歧仲裁（仲裁者不得参与过该 finding 的任何复核）
// 用法: node review-adjudicate.mjs <工作区> --finding F-01 --arbiter arbiter-1 --session S --model M \
//        --ruling uphold|overturn|downgrade --rationale "..." [--trigger RV-0001] [--json]
// 退出码: 0=已记录; 2=拒绝（无分歧/仲裁者参与复核/缺理由）

import { join, resolve } from "node:path";
import { existsSync, readFileSync, writeFileSync, renameSync, appendFileSync } from "node:fs";
import { readJson, writeJson, parseArgs, isMainModule, nowIso, sha256Text } from "./contest-lib.mjs";

const RULINGS = ["uphold", "overturn", "downgrade"];

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const id = String(flags.finding || "").toUpperCase();
  const arbiter = String(flags.arbiter || "");
  const ruling = String(flags.ruling || "");
  const rationale = String(flags.rationale || "");
  if (!pos[0] || !existsSync(ws) || !id || !arbiter || !RULINGS.includes(ruling) || rationale.length < 10) {
    console.error("用法: review-adjudicate.mjs <ws> --finding F-01 --arbiter X --session S --model M --ruling uphold|overturn|downgrade --rationale '...' [--trigger RV-0001]");
    process.exit(1);
  }
  const p = join(ws, "findings.json");
  const raw = readJson(p, null);
  const arr = Array.isArray(raw) ? raw : raw?.findings;
  const f = (arr || []).find((x) => String(x.id).toUpperCase() === id);
  if (!f) { console.error(`findings 中找不到 ${id}`); process.exit(2); }
  if (String(f.owner || "") === arbiter) { console.error("拒绝：仲裁者不能是 owner"); process.exit(2); }
  if ((f.reviews || []).some((r) => r.reviewer?.name === arbiter)) { console.error("拒绝：仲裁者参与过该 finding 的复核"); process.exit(2); }

  const disagreements = (f.reviews || []).filter((r) => r.verdict === "disagree");
  if (!disagreements.length) { console.error("拒绝：该 finding 没有 disagree，无需仲裁"); process.exit(2); }
  const triggers = flags.trigger
    ? [String(flags.trigger)]
    : disagreements.filter((r) => !(f.adjudications || []).some((a) => (a.triggers || []).includes(r.review_id))).map((r) => r.review_id);
  if (!triggers.length) { console.error("拒绝：所有分歧已仲裁"); process.exit(2); }
  for (const t of triggers) {
    if (!disagreements.some((r) => r.review_id === t)) { console.error(`拒绝：trigger ${t} 不是该 finding 的 disagree 复核`); process.exit(2); }
  }

  f.adjudications = f.adjudications || [];
  const adj = {
    adjudication_id: `AJ-${String(f.adjudications.length + 1).padStart(4, "0")}`,
    triggers, ruling, rationale,
    arbiter: { kind: String(flags.kind || "agent"), name: arbiter, session_id: flags.session ? String(flags.session) : null, model: flags.model ? String(flags.model) : null },
    decided_at: nowIso(),
  };
  f.adjudications.push(adj);
  const tmp = p + ".tmp";
  writeFileSync(tmp, JSON.stringify(raw, null, 2), "utf8");
  renameSync(tmp, p);

  const ledger = join(ws, "review-ledger.jsonl");
  let prev = "GENESIS";
  if (existsSync(ledger)) {
    const lines = readFileSync(ledger, "utf8").trim().split(/\r?\n/).filter(Boolean);
    if (lines.length) { try { prev = JSON.parse(lines[lines.length - 1]).hash; } catch { /* ignore */ } }
  }
  const entry = { at: nowIso(), type: "adjudication", finding: id, adjudication: adj.adjudication_id, ruling, triggers, prev, hash: "" };
  entry.hash = sha256Text(`${entry.prev}|${JSON.stringify({ ...entry, hash: undefined })}`);
  appendFileSync(ledger, JSON.stringify(entry) + "\n", "utf8");
  writeJson(join(ws, "reviews", id, `${adj.adjudication_id}.json`), adj);

  if (flags.json) console.log(JSON.stringify(adj, null, 2));
  else console.log(`✓ ${adj.adjudication_id} ${id} ruling=${ruling}（triggers ${triggers.join(",")}）`);
}

if (isMainModule(import.meta.url)) main();