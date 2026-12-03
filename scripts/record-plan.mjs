#!/usr/bin/env node
// record-plan.mjs — 录屏队列（从 findings 生成待录清单 + 可直接执行的 record-video 命令）
// 目的：避免"录完发现漏了某洞"或"不知道哪条还没录"，把录屏变成流水线的一步。
// 用法:
//   node record-plan.mjs <工作区> --package <成果根目录> --target-url http://... --version "1.2.3" \
//        [--duration 180] [--all] [--json]
//   --all 连已存在视频的也列出（默认只列缺失/失效的）
// 退出码: 0=正常（无论是否还有待录）; 1=用法错误

import { join, resolve, dirname } from "node:path";
import { existsSync, writeFileSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, readJson, writeJson, parseArgs, normId, isMainModule,
} from "./contest-lib.mjs";

function videoRelOf(f) {
  if (f?.video?.path) return f.video.path;
  const poc = String(f?.poc?.path || "");
  const m = /^(.*?)\/?PoC\/PoC(\d+)\//i.exec(poc);
  if (m) return `${m[1] ? m[1] + "/" : ""}验证录屏/漏洞${m[2]}.mp4`;
  return `验证录屏/${f.id}.mp4`;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node record-plan.mjs <工作区> --package <成果根目录> --target-url URL --version 1.2.3 [--duration 180] [--all]");
    process.exit(1);
  }
  const pkg = flags.package ? resolve(String(flags.package)) : ws;
  const targetUrl = String(flags["target-url"] || "");
  const version = String(flags.version || "");
  const duration = Number(flags.duration || 180);
  const includeAll = !!flags.all;

  const findings = loadFindings(ws);
  // 默认只排"计分 + buffer"（portfolio 存在时）；--all-rows 才包含全部确认洞
  const pf = readJson(join(ws, "portfolio.json"), null);
  const inScope = pf ? new Set([...(pf.selected || []), ...(pf.buffer || [])].map((x) => normId(x.id))) : null;
  const rows = [];
  for (const f of findings) {
    const st = String(f.status || "").toLowerCase();
    if (["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"].includes(st)) continue;
    if (inScope && !flags["all-rows"] && !inScope.has(f.id)) continue;
    const rel = videoRelOf(f);
    const abs = join(pkg, rel);
    const exists = existsSync(abs);
    if (exists && !includeAll) continue;
    rows.push({
      id: f.id,
      title: f.title,
      score: scoreOfFinding(f),
      poc_run: f?.poc?.run || `（缺 poc.run）`,
      poc_path: f?.poc?.path || "",
      video_rel: rel,
      video_abs: abs,
      video_exists: exists,
      duration,
      command: `node scripts/record-video.mjs "${ws}" --finding ${f.id} --package "${pkg}" --out "${abs}" --target-url "${targetUrl}" --version "${version}" --duration ${duration}`,
    });
  }
  rows.sort((a, b) => b.score - a.score);

  const out = { generated_at: new Date().toISOString(), workspace: ws, package: pkg, target_url: targetUrl, version, pending: rows.length, rows };
  writeJson(join(ws, "record-plan.json"), out);

  const md = ["# 录屏队列", "", `目标地址: ${targetUrl || "（未提供）"}  `, `版本: ${version || "（未提供）"}  `, `待录: ${rows.length} 条`, ""];
  md.push("| # | 洞 | CVSS | PoC | 输出 | 已存在 |", "|---|---|---|---|---|---|");
  rows.forEach((r, i) => md.push(`| ${i + 1} | ${r.id} ${r.title} | ${r.score.toFixed(1)} | ${r.poc_run} | ${r.video_rel} | ${r.video_exists ? "是（--all 列出）" : "否"} |`));
  md.push("", "## 命令", "");
  for (const r of rows) md.push("```bash", r.command, "```", "");
  md.push("> 录制前先把 PoC 跑到 `--repeat 3` 稳定；录完自动校验并回写 findings。");
  writeFileSync(join(ws, "record-plan.md"), md.join("\n") + "\n", "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`待录 ${rows.length} 条；计划: ${join(ws, "record-plan.md")}`);
    for (const r of rows) console.log(`- ${r.id} ${r.score.toFixed(1)}  ${r.video_rel}  ← ${r.poc_run}`);
    if (!rows.length) console.log("（全部已有视频；加 --all 可强制重列）");
  }
  // --fail-on-pending: 有待录即失败（contest-deliverables / contest-finalize 消费）
  if (flags["fail-on-pending"] && rows.length) {
    console.error(`✗ 仍有 ${rows.length} 条待录（record-plan）；先录完再进装配。`);
    process.exit(2);
  }
}

if (isMainModule(import.meta.url)) main();