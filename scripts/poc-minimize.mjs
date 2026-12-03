#!/usr/bin/env node
// poc-minimize.mjs — 从 steps.json 生成最小复现脚本（对应 ClusterFuzz testcase minimization 的简化版）
// 只保留触发链必需请求，输出单文件 curl/bash，供复核包与复现使用。
// 用法: node poc-minimize.mjs <steps.json> [--out minimal.sh] [--json]
// 退出码: 0=生成; 1=用法错误; 2=steps.json 无 http 步骤（仅提示，不阻断）

import { resolve, join, dirname } from "node:path";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { parseArgs, isMainModule } from "./contest-lib.mjs";

export function minimize(steps) {
  const http = (steps.steps || []).filter((s) => (s.type || "http") === "http" && s.method && s.path);
  const lines = ["#!/usr/bin/env bash", "# 最小复现脚本（由 poc-minimize 从 steps.json 生成）", "set -euo pipefail",
    'TARGET="${TARGET:?用法: TARGET=http://靶标 bash minimal.sh}"', ""];
  for (const s of http) {
    const url = `${s.path.startsWith("http") ? s.path : `\${TARGET}${s.path.startsWith("/") ? "" : "/"}${s.path}`}`;
    const hdrs = Object.entries(s.headers || {}).map(([k, v]) => `  -H ${JSON.stringify(`${k}: ${v}`)} \\`).join("\n");
    const body = s.body != null ? `  --data-raw ${JSON.stringify(typeof s.body === "string" ? s.body : JSON.stringify(s.body))} \\` : "";
    lines.push(`# step ${s.id || ""} ${s.method} ${s.path}`.trim());
    lines.push(`curl -sS -X ${s.method} "${url}" \\`);
    if (hdrs) lines.push(hdrs);
    if (body) lines.push(body);
    lines.push("  -w '\\nHTTP %{http_code}\\n'");
    lines.push("");
  }
  return { httpSteps: http.length, script: lines.join("\n") };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const file = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(file)) { console.error("用法: node poc-minimize.mjs <steps.json> [--out minimal.sh] [--json]"); process.exit(1); }
  let steps;
  try { steps = JSON.parse(readFileSync(file, "utf8")); } catch { console.error("steps.json 解析失败"); process.exit(1); }
  const { httpSteps, script } = minimize(steps);
  const out = flags.out ? resolve(String(flags.out)) : join(dirname(file), "minimal.sh");
  writeFileSync(out, script, "utf8");
  if (flags.json) console.log(JSON.stringify({ httpSteps, out, script }, null, 2));
  else {
    console.log(`HTTP 步骤 ${httpSteps} 个 → ${out}`);
    if (!httpSteps) console.log("! 没有 http 步骤（tcp/smtp 类不适用；保留原 PoC）");
  }
  process.exit(httpSteps ? 0 : 2);
}

if (isMainModule(import.meta.url)) main();