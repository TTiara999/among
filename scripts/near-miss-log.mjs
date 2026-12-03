#!/usr/bin/env node
// near-miss-log.mjs — 近失事件台账（对应 postmortem/Kaizen）：被 EV 挤出、误合并、误判公开、证据不符等
// 用途：把"差点漏掉"变成模式卡与门规则的输入，而不是靠记忆。
// 用法:
//   node near-miss-log.mjs <工作区> add --type ev_demoted|wrong_merge|wrong_public|evidence_mismatch|missed_variant --finding F-01 --note "..." [--by R1]
//   node near-miss-log.mjs <工作区> list [--json]
// 退出码: 0=正常; 1=用法错误

import { join, resolve } from "node:path";
import { existsSync, readFileSync, appendFileSync } from "node:fs";
import { parseArgs, isMainModule, nowIso, writeJson } from "./contest-lib.mjs";

const TYPES = ["ev_demoted", "wrong_merge", "wrong_public", "evidence_mismatch", "missed_variant"];

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const cmd = pos[1] || "list";
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node near-miss-log.mjs <工作区> add --type ... --finding F-01 --note '...' | list [--json]");
    process.exit(1);
  }
  const p = join(ws, "near-miss.jsonl");
  if (cmd === "add") {
    const type = String(flags.type || "");
    if (!TYPES.includes(type) || !flags.finding || !flags.note) {
      console.error(`需要 --type ${TYPES.join("|")} --finding F-XX --note "..."`);
      process.exit(1);
    }
    const rec = { at: nowIso(), type, finding: String(flags.finding).toUpperCase(), note: String(flags.note), by: flags.by ? String(flags.by) : null };
    appendFileSync(p, JSON.stringify(rec) + "\n", "utf8");
    console.log(`已记录近失: ${rec.finding} ${type}`);
    return;
  }
  const rows = existsSync(p) ? readFileSync(p, "utf8").split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean) : [];
  const byType = {};
  for (const r of rows) byType[r.type] = (byType[r.type] || 0) + 1;
  const out = { total: rows.length, by_type: byType, rows };
  writeJson(join(ws, "near-miss.json"), out);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`近失事件 ${rows.length}`);
    for (const r of rows) console.log(`- ${r.at} [${r.type}] ${r.finding} ${r.note}${r.by ? `（${r.by}）` : ""}`);
    if (!rows.length) console.log("（暂无；被 EV 挤出/误合并/误判公开/证据不符时应登记）");
  }
}

if (isMainModule(import.meta.url)) main();