#!/usr/bin/env node
// poc-run.mjs — PoC 试跑（证明"提交物中的 PoC 可以运行"）
// 只证可运行、不充当危害证据（危害证据是录屏）。在授权靶场内执行。
// 用法:
//   node poc-run.mjs <工作区> --lab http://靶标 --package <成果根目录> \
//        [--finding F-01] [--timeout 60] [--json]
// 行为: 在 PoC 目录内执行 run.sh（无则直接跑脚本），设 TARGET/URL 环境变量；记录 exit code 与输出摘要。
// 退出码: 0=全部试跑且 exit 0; 2=有 PoC 运行失败/缺失; 1=用法错误

import { join, resolve, basename } from "node:path";
import { existsSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { loadFindings, scoreOfFinding, readJson, parseArgs, normId, isMainModule, nowIso, run } from "./contest-lib.mjs";

function tryRun(cmd, args, cwd, env, timeoutSec) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", timeout: timeoutSec * 1000, env: { ...process.env, ...env } });
  return {
    cmd: `${cmd} ${args.join(" ")}`,
    code: r.status,
    signal: r.signal || null,
    out: `${r.stdout || ""}${r.stderr || ""}`.slice(-600),
    timed_out: r.signal === "SIGTERM" || r.status === null,
  };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const pkg = flags.package ? resolve(String(flags.package)) : ws;
  if (!pos[0] || !existsSync(ws) || !flags.lab) {
    console.error("用法: node poc-run.mjs <工作区> --lab http://靶标 [--package 成果根目录] [--finding F-01] [--timeout 60] [--json]");
    process.exit(1);
  }
  const lab = String(flags.lab);
  const timeout = Number(flags.timeout || 60);
  const findings = loadFindings(ws);
  const only = flags.finding ? [normId(flags.finding)] : null;
  const rows = [];
  let bad = 0;
  for (const f of findings) {
    if (only && !only.includes(f.id)) continue;
    const st = String(f.status || "").toLowerCase();
    if (["dismissed", "duplicate", "rejected", "排除"].includes(st)) continue;
    const rel = f?.poc?.path;
    if (!rel) { rows.push({ id: f.id, ok: false, reason: "findings 缺 poc.path" }); bad++; continue; }
    const dir = join(pkg, rel, "..");
    const dirAbs = resolve(pkg, rel, "..");
    const file = basename(rel);
    if (!existsSync(join(dirAbs, file))) { rows.push({ id: f.id, ok: false, reason: `包内无 ${rel}` }); bad++; continue; }
    const env = { TARGET: lab, URL: lab, LAB: lab };
    let res;
    if (existsSync(join(dirAbs, "run.sh"))) res = tryRun("bash", ["run.sh"], dirAbs, env, timeout);
    else if (/\.sh$/i.test(file)) res = tryRun("bash", [file], dirAbs, env, timeout);
    else res = tryRun(process.platform === "win32" ? "python" : "python3", [file], dirAbs, env, timeout);
    rows.push({ id: f.id, title: f.title, poc: rel, ...res, ok: res.code === 0 });
    if (res.code !== 0) bad++;
  }
  const out = { checked_at: nowIso(), lab, timeout, ran: rows.length, failed: bad, rows };
  try { writeFileSync(join(ws, "poc-run-log.json"), JSON.stringify(out, null, 2), "utf8"); } catch { /* ignore */ }
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    for (const r of rows) console.log(`${r.ok ? "✓" : "✗"} ${r.id}  ${r.poc || ""}  exit=${r.code ?? "?"}${r.timed_out ? " (超时)" : ""}`);
    if (rows.length) console.log(`输出摘要见 ${join(ws, "poc-run-log.json")}`);
    console.log(bad ? `结论: ${bad} 个 PoC 运行失败` : "结论: 全部 PoC 可运行");
  }
  process.exit(bad ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();