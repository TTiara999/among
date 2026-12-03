#!/usr/bin/env node
// review-packet.mjs — 生成独立复核包（盲审可选），供 reviewer 子代理/复核人使用
// 证据包只含"可观察事实"：代码位置与摘录、PoC/录屏哈希、前置条件与效果、实验断言；
// --blind 会剔除作者的 CVSS 向量/分值、公开性结论、根因差异说明与作者结论。
// 用法: node review-packet.mjs <工作区> --finding F-01 --dimension cvss|novelty|root_cause|repro|evidence|adversary [--blind] [--target <源码>] [--json]
// 产物: reviews/<F-XX>/<dimension>.<blind|open>.packet.json（含 packet_sha256）

import { join, resolve, dirname } from "node:path";
import { existsSync, readFileSync, mkdirSync } from "node:fs";
import {
  loadFindings, readJson, writeJson, parseArgs, isMainModule, nowIso, sha256Text, sha256File, reviewPacketHash,
} from "./contest-lib.mjs";

const DIMS = ["cvss", "novelty", "root_cause", "repro", "evidence", "adversary"];

function excerpt(target, rc, span = 3) {
  if (!target || !rc?.file || !rc?.line) return null;
  const p = join(target, rc.file);
  if (!existsSync(p)) return null;
  try {
    const lines = readFileSync(p, "utf8").split(/\r?\n/);
    const i = Number(rc.line) - 1;
    const from = Math.max(0, i - 1), to = Math.min(lines.length, i + span);
    return { file: rc.file, line: rc.line, lines: lines.slice(from, to).map((t, k) => ({ n: from + k + 1, text: t.slice(0, 200) })) };
  } catch { return null; }
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const dim = String(flags.dimension || "");
  const id = String(flags.finding || "").toUpperCase();
  if (!pos[0] || !existsSync(ws) || !DIMS.includes(dim) || !id) {
    console.error(`用法: node review-packet.mjs <工作区> --finding F-01 --dimension ${DIMS.join("|")} [--blind] [--target <源码>]`);
    process.exit(1);
  }
  const f = loadFindings(ws).find((x) => x.id === id);
  if (!f) { console.error(`findings 中找不到 ${id}`); process.exit(1); }
  const blind = !!flags.blind;
  const target = flags.target ? resolve(String(flags.target)) : null;
  const novelty = readJson(join(ws, "novelty.json"), null)?.findings?.[id] || f.novelty || {};
  const exp = readJson(join(ws, "experiment-results.json"), null);
  const expRow = (exp?.findings || []).find((r) => String(r.id).toUpperCase() === id) || null;

  const packet = {
    finding: id,
    dimension: dim,
    blind,
    generated_at: nowIso(),
    observable: {
      title: f.title,
      version_range: f.version_range || null,
      preconditions: f.preconditions || null,
      effect: f.effect || null,
      root_cause_location: { file: f?.root_cause?.file || null, function: f?.root_cause?.function || null, line: f?.root_cause?.line || null },
      code_excerpt: excerpt(target, f.root_cause),
      poc: f?.poc?.path ? { path: f.poc.path, lang: f.poc.lang || null, sha256: safeSha(join(ws, f.poc.path)) } : null,
      video: f?.video?.path ? { path: f.video.path, sha256: f.video.sha256 || safeSha(join(ws, f.video.path)) } : null,
      experiment: expRow ? { verdict: expRow.verdict || null, gaps: expRow.gaps || [] } : null,
    },
    author_claims: blind ? null : {
      cvss: f.cvss || null,
      novelty: novelty.result || null,
      root_cause_mechanism: f?.root_cause?.mechanism || null,
      differentiation: f?.root_cause?.differentiation || null,
      effect_claim: f.effect || null,
    },
    instructions: {
      cvss: "只根据证据独立给出 CVSS 3.1 向量与分值，并逐指标写依据；不得查看作者向量。",
      novelty: "独立检索后给出 not_public/suspected_public/unknown 与引用；不得查看作者结论。",
      root_cause: "判断根因位置、守卫与修复点，并与同靶其他条目比较是否独立。",
      repro: "在干净快照独立重跑 PoC，记录 exit code、关键输出与是否复现声称效果。",
      evidence: "核对录屏/日志与声称效果是否一致，记录证据哈希。",
      adversary: "以评审视角写出最强拒稿理由（非 0day/同根因/不可复现/夸大/证据不符）。",
    },
  };
  const body = JSON.stringify(packet, null, 2);
  packet.packet_sha256 = reviewPacketHash(packet);
  const dir = join(ws, "reviews", id);
  mkdirSync(dir, { recursive: true });
  const out = join(dir, `${dim}.${blind ? "blind" : "open"}.packet.json`);
  writeJson(out, packet);
  if (flags.json) console.log(JSON.stringify({ packet: out, packet_sha256: packet.packet_sha256 }, null, 2));
  else console.log(`已生成 ${out}\npacket_sha256: ${packet.packet_sha256}\n请交给独立 reviewer（不同 session/模型）；盲审包已剔除作者结论。`);
}

function safeSha(p) { try { return existsSync(p) ? sha256File(p) : null; } catch { return null; } }

if (isMainModule(import.meta.url)) main();