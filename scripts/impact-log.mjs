#!/usr/bin/env node
// impact-log.mjs — 影响升级/联动尝试的追加日志（只追加 · 自动 hash 链 · 2026-12-02 · 零依赖）
// 解决"日志靠手写会漂移"：字段校验 + 目录约定 + prev_hash/hash 自动串联。
// 用法:
//   node impact-log.mjs <工作区> append --finding F-01 --level IM2 --action "..." --result success \
//        [--observable "..."] [--evidence path] [--target url] [--version x] [--payload-ref path] [--dry-run] [--json]
//   node impact-log.mjs <工作区> append --chain CH-01 --hop 2 --action "..." --result success ...
// 输出:
//   --finding → logs/impact/F-XX/attempts.jsonl
//   --chain   → logs/chain/CH-XX/session.jsonl
// 只追加，不覆盖；失败/阴性结果也写入（保留天花板证据）。
// 退出码: 0=成功; 1=参数/写入错误; 2=用法错误
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { ensureDir, sha256Text, parseArgs, isMainModule, nowIso } from "./contest-lib.mjs";

const RESULTS = new Set(["success", "failed", "blocked", "not_attempted"]);
const IM_LEVELS = new Set(["IM0", "IM1", "IM2", "IM3", "IM4", "IM5"]);

function usage() {
  console.error(`用法:
  node impact-log.mjs <工作区> append --finding F-01 --level IM2 --action "..." --result success [--observable "..."] [--evidence path] [--target url] [--version x] [--payload-ref path] [--dry-run] [--json]
  node impact-log.mjs <工作区> append --chain CH-01 --hop 2 --action "..." --result success [...]`);
}

function tailState(file) {
  if (!existsSync(file)) return { exists: false, lines: 0, last: null, malformed: false };
  const lines = readFileSync(file, "utf8").split(/\r?\n/).filter((l) => l.trim());
  if (!lines.length) return { exists: true, lines: 0, last: null, malformed: false };
  try {
    const o = JSON.parse(lines[lines.length - 1]);
    if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error("不是对象");
    return { exists: true, lines: lines.length, last: o, malformed: false };
  } catch {
    return { exists: true, lines: lines.length, last: null, malformed: true };
  }
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = pos[0] ? resolve(pos[0]) : "";
  const cmd = pos[1] || "append";
  if (!ws || !existsSync(ws)) { usage(); process.exit(2); }
  if (cmd !== "append") { usage(); process.exit(2); }

  const finding = String(flags.finding || "").toUpperCase();
  const chain = String(flags.chain || "").toUpperCase();
  if (!!finding === !!chain) { console.error("--finding 与 --chain 必须二选一"); process.exit(1); }
  if (finding && !/^F-\d{2,}$/.test(finding)) { console.error("--finding 应为 F-NN"); process.exit(1); }
  if (chain && !/^CH-\d{2,}$/.test(chain)) { console.error("--chain 应为 CH-NN"); process.exit(1); }

  const level = flags.level ? String(flags.level).toUpperCase() : "";
  if (level && !IM_LEVELS.has(level)) { console.error(`--level 应为 IM0~IM5（收到 ${level}）`); process.exit(1); }
  if (finding && !level) { console.error("finding 日志必须给 --level IMx（阶梯需要级别）"); process.exit(1); }

  const action = String(flags.action || "").trim();
  if (!action) { console.error("缺 --action（做了什么）"); process.exit(1); }
  const result = String(flags.result || "").toLowerCase();
  if (!RESULTS.has(result)) { console.error(`--result 应为 ${[...RESULTS].join("/")}（收到 ${result || "空"}）`); process.exit(1); }

  const hop = flags.hop !== undefined ? Number(flags.hop) : undefined;
  if (hop !== undefined && (!Number.isInteger(hop) || hop < 1)) { console.error("--hop 应为 ≥1 的整数"); process.exit(1); }

  const file = finding
    ? join(ws, "logs", "impact", finding, "attempts.jsonl")
    : join(ws, "logs", "chain", chain, "session.jsonl");
  const tail = tailState(file);
  if (tail.malformed) {
    console.error(`拒绝追加：${file} 最后一行不是合法 JSON（先修复/另存，禁止覆盖历史日志）`);
    process.exit(1);
  }
  const prevHash = tail.last?.hash ? String(tail.last.hash) : "GENESIS";

  const rec = {
    ts: nowIso(),
    finding: finding || undefined,
    chain: chain || undefined,
    hop,
    level: level || undefined,
    action,
    target: flags.target || undefined,
    version: flags.version || undefined,
    payload_ref: flags["payload-ref"] || undefined,
    result,
    observable: flags.observable || undefined,
    evidence: flags.evidence || undefined,
    prev_hash: prevHash,
  };
  for (const k of Object.keys(rec)) if (rec[k] === undefined) delete rec[k];
  const hash = "sha256:" + sha256Text(`${prevHash}\n${JSON.stringify(rec)}`);
  rec.hash = hash;

  if (flags["dry-run"]) {
    console.log(JSON.stringify(rec, null, 2));
    return;
  }
  ensureDir(dirname(file));
  appendFileSync(file, JSON.stringify(rec) + "\n", "utf8");
  if (flags.json) console.log(JSON.stringify(rec, null, 2));
  else console.log(`[+] ${finding ? `logs/impact/${finding}/attempts.jsonl` : `logs/chain/${chain}/session.jsonl`} ← ${finding || chain} ${level || ""} ${result} (${hash.slice(0, 20)}…)`);
}

if (isMainModule(import.meta.url)) main();