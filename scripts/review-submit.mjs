#!/usr/bin/env node
// review-submit.mjs — 提交一条独立复核结论（校验身份独立性、盲审包哈希、observed 结构）
// 用法:
//   node review-submit.mjs <工作区> --finding F-01 --dimension cvss \
//     --reviewer reviewer-a --kind agent --session sess_x --model M \
//     --verdict agree --observed '{"vector":"AV:N/...","score":9.8}' \
//     --packet reviews/F-01/cvss.blind.packet.json [--blind] [--notes "..."] [--owner R1]
// 退出码: 0=接受; 2=拒绝（身份/哈希/结构/重复）

import { join, resolve, dirname } from "node:path";
import { existsSync, readFileSync, appendFileSync, writeFileSync, renameSync } from "node:fs";
import {
  readJson, writeJson, parseArgs, isMainModule, nowIso, sha256Text, reviewPacketHash,
} from "./contest-lib.mjs";
import { reviewTier } from "./contest-lib.mjs";

const DIMS = ["cvss", "novelty", "root_cause", "repro", "evidence", "adversary"];
const VERDICTS = ["agree", "disagree", "insufficient"];

function packetHash(packet) { return reviewPacketHash(packet); }

function validateObserved(dim, o) {
  const errs = [];
  if (!o || typeof o !== "object") return ["--observed 必须是 JSON 对象"];
  if (dim === "cvss") {
    if (!o.vector || !/^AV:/.test(String(o.vector))) errs.push("cvss.observed 需 vector（AV:...）");
    if (!Number.isFinite(Number(o.score))) errs.push("cvss.observed 需数值 score");
  } else if (dim === "repro") {
    if (!Number.isFinite(Number(o.exit_code))) errs.push("repro.observed 需 exit_code");
    if (!o.output || String(o.output).trim().length < 4) errs.push("repro.observed 需 output 摘要");
  } else if (dim === "novelty") {
    if (!["not_public", "suspected_public", "unknown"].includes(String(o.result))) errs.push("novelty.observed.result 非法");
    if (!Array.isArray(o.refs) && !o.query) errs.push("novelty.observed 需 refs[] 或 query");
  } else if (dim === "root_cause") {
    if (typeof o.independent !== "boolean") errs.push("root_cause.observed 需 independent:true/false");
    if (!o.rationale || String(o.rationale).length < 10) errs.push("root_cause.observed 需 rationale(≥10 字)");
  } else if (dim === "evidence") {
    if (typeof o.matches !== "boolean") errs.push("evidence.observed 需 matches:true/false");
    if (!o.evidence_sha256) errs.push("evidence.observed 需 evidence_sha256");
  } else if (dim === "adversary") {
    if (!o.strongest_rejection || String(o.strongest_rejection).length < 10) errs.push("adversary.observed 需 strongest_rejection(≥10 字)");
  }
  return errs;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const id = String(flags.finding || "").toUpperCase();
  const dim = String(flags.dimension || "");
  const reviewer = String(flags.reviewer || "");
  const kind = String(flags.kind || "agent");
  const session = String(flags.session || "");
  const model = String(flags.model || "");
  const verdict = String(flags.verdict || "");
  const packetPath = flags.packet ? resolve(String(flags.packet)) : null;
  if (!pos[0] || !existsSync(ws) || !id || !DIMS.includes(dim) || !reviewer || !VERDICTS.includes(verdict) || !packetPath || !existsSync(packetPath)) {
    console.error("用法: review-submit.mjs <ws> --finding F-01 --dimension cvss --reviewer X --kind agent --session S --model M --verdict agree|disagree|insufficient --observed '<json>' --packet <packet.json> [--owner R1]");
    process.exit(1);
  }
  const findingsPath = join(ws, "findings.json");
  const raw = readJson(findingsPath, null);
  const arr = Array.isArray(raw) ? raw : raw?.findings;
  const f = (arr || []).find((x) => String(x.id).toUpperCase() === id);
  if (!f) { console.error(`findings 中找不到 ${id}`); process.exit(2); }
  if (flags.owner) f.owner = String(flags.owner);
  if (!f.owner) { console.error("缺 owner：复核独立性无法校验。先用 --owner R1 记录靶主，再提交复核。"); process.exit(2); }
  if (String(f.owner) === reviewer) { console.error("拒绝：reviewer 不能是 owner（作者自审）"); process.exit(2); }

  const packet = JSON.parse(readFileSync(packetPath, "utf8"));
  if (String(packet.finding).toUpperCase() !== id || packet.dimension !== dim) { console.error("拒绝：复核包与 finding/维度不匹配"); process.exit(2); }
  const h = packetHash(packet);
  if (h !== packet.packet_sha256) { console.error("拒绝：复核包哈希不匹配（包被改动）"); process.exit(2); }

  let observed;
  try { observed = JSON.parse(String(flags.observed || "{}")); } catch { console.error("--observed 不是合法 JSON"); process.exit(2); }
  const verrs = validateObserved(dim, observed);
  if (verrs.length) { console.error(`拒绝：observed 结构不完整\n- ${verrs.join("\n- ")}`); process.exit(2); }

  f.reviews = f.reviews || [];
  if (f.reviews.some((r) => r.dimension === dim && r.reviewer?.name === reviewer)) {
    console.error(`拒绝：${reviewer} 已在 ${dim} 维度复核过 ${id}（同一人不能填两个名额）`); process.exit(2);
  }
  f.review_policy = f.review_policy || { tier: reviewTier(f) };

  const reviewId = `RV-${String(f.reviews.length + 1).padStart(4, "0")}`;
  const rec = {
    review_id: reviewId, dimension: dim, verdict,
    reviewer: { kind, name: reviewer, session_id: session || null, model: model || null },
    blind: !!flags.blind || !!packet.blind,
    packet_sha256: h, packet_file: packetPath.replace(ws + (process.platform === "win32" ? "\\" : "/"), ""),
    observed, notes: flags.notes ? String(flags.notes) : "",
    submitted_at: nowIso(),
  };
  f.reviews.push(rec);

  const tmp = findingsPath + ".tmp";
  writeFileSync(tmp, JSON.stringify(raw, null, 2), "utf8");
  renameSync(tmp, findingsPath);

  // 追加哈希链 ledger（append-only）
  const ledger = join(ws, "review-ledger.jsonl");
  let prev = "GENESIS";
  if (existsSync(ledger)) {
    const lines = readFileSync(ledger, "utf8").trim().split(/\r?\n/).filter(Boolean);
    if (lines.length) { try { prev = JSON.parse(lines[lines.length - 1]).hash; } catch { /* ignore */ } }
  }
  const entry = { at: nowIso(), finding: id, dimension: dim, reviewer, verdict, packet_sha256: h, observed_sha256: sha256Text(JSON.stringify(observed)), prev, hash: "" };
  entry.hash = sha256Text(`${entry.prev}|${JSON.stringify({ ...entry, hash: undefined })}`);
  appendFileSync(ledger, JSON.stringify(entry) + "\n", "utf8");

  writeJson(join(ws, "reviews", id, `${dim}.review.json`), rec);
  console.log(`✓ ${reviewId} ${id}/${dim} ${verdict}（reviewer ${reviewer}，blind=${rec.blind}）`);
  if (verdict === "disagree") console.log("  → 进入仲裁：review-adjudicate.mjs --finding " + id);
}

if (isMainModule(import.meta.url)) main();