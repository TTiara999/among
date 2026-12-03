#!/usr/bin/env node
// contest-deliverables.mjs — 赛制交付总门（9 项 + A7 多靶遍历 + B7 strict 默认 + B11 实验背书）
// 1) CVSS 向量齐全 2) 根因组合 ≥5（strict） 3) 公开性门（strict） 4) 会话 JSONL+哈希链
// 5) 录屏可解析/命名配对 6) 报告 6 章+7 字段/字数/格式 7) 报告↔证据一致
// 8) PoC lint（语法/说明/配对） 9) 成果包命名/四类件/链/round-trip
// 用法:
//   node contest-deliverables.mjs <审计工作区> --package <成果根目录> [--docx <report.docx>] \
//        [--team ... --unit ... --date ...] [--json] [--strict]
//   node contest-deliverables.mjs --workspaces-dir audit --package <成果根目录> ...（多靶遍历）
// 退出码: 0=通过; 2=有硬缺口

import { join, resolve, dirname, basename } from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { run, writeJson, parseArgs, isMainModule, listDirs, listFiles, readJson, loadFindings } from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

function sh(script, args) {
  const r = run(process.execPath, [join(HERE, script), ...args], { encoding: "utf8" });
  const label = args.filter((a) => !a.startsWith("--") && !existsSync(a)).join(" ").slice(0, 30);
  return { name: `${script.replace(/\.mjs$/, "")}${label ? " " + label : ""}`, code: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() };
}

// B11: experiment-results.json 的"影响成立"须覆盖计分洞（报告 3.6 声称断言已过的机器背书）
function experimentGate(ws) {
  const p = join(ws, "experiment-results.json");
  if (!existsSync(p)) {
    return { name: "实验结果覆盖", code: 0, stdout: "! 无 experiment-results.json——第三章 3.6 断言声明无机器背书（建议跑 impact-check --contest）", stderr: "" };
  }
  const j = readJson(p, null);
  const rows = Array.isArray(j?.findings) ? j.findings : [];
  const byId = new Map(rows.map((r) => [String(r.id).toUpperCase(), r.verdict]));
  const ids = (readJson(join(ws, "portfolio.json"), null)?.selected || []).map((s) => String(s.id).toUpperCase());
  const bad = ids.filter((id) => {
    const v = byId.get(id);
    return v === undefined || !/影响成立/.test(String(v));
  });
  if (bad.length) return { name: "实验结果覆盖", code: 2, stdout: `✗ 计分洞未闭环: ${bad.join(",")}`, stderr: "" };
  return { name: "实验结果覆盖", code: 0, stdout: `✓ ${ids.length} 条计分洞均影响成立`, stderr: "" };
}

function targetOf(ws) {
  for (const x of loadFindings(ws)) {
    const m = /^(赛题\s*\d+)\//.exec(String(x?.poc?.path || ""));
    if (m) return m[1];
  }
  const m = /(赛题\s*\d+)/.exec(basename(ws));
  return m ? m[1] : null;
}

function workspaceSteps(ws, pkg, docxOverride, strict) {
  const steps = [];
  const t = targetOf(ws);
  steps.push(sh("cvss31.mjs", [ws, "--require-all"]));
  steps.push(sh("novelty-log.mjs", [ws, "check", "--strict"]));
  steps.push(sh("portfolio.mjs", [ws, "--strict"]));
  steps.push(sh("triage-gate.mjs", [ws, "--include-variants"]));
  steps.push(sh("review-guard.mjs", [ws, ...(strict ? ["--enforce"] : [])]));
  if (existsSync(join(ws, "auth-matrix.json"))) steps.push(sh("coverage-matrix.mjs", [ws]));
  steps.push(experimentGate(ws));
  if (t) {
    steps.push(sh("poc-lint.mjs", [join(pkg, t)]));
    steps.push(sh("record-plan.mjs", [ws, "--package", pkg, "--fail-on-pending"]));
  }
  const docx = docxOverride || join(ws, "report.docx");
  if (existsSync(docx)) steps.push(sh("report-check.mjs", [docx]));
  steps.push(sh("consistency-check.mjs", [ws, "--docx", docx, "--package", pkg]));
  for (const s of steps) if (t) s.name = `[${t}] ${s.name}`;
  return { steps, target: t };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const pkg = flags.package ? resolve(String(flags.package)) : resolve(pos[0] || ".");
  const team = flags.team ? String(flags.team) : "队伍编号";
  const unit = flags.unit ? String(flags.unit) : "参赛单位";
  const date = flags.date ? String(flags.date) : new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const steps = [];
  let wsRoot;

  if (flags["workspaces-dir"]) {
    // A7: 遍历所有含 findings.json 的工作区
    wsRoot = resolve(String(flags["workspaces-dir"]));
    if (!existsSync(wsRoot)) { console.error(`workspaces-dir 不存在: ${wsRoot}`); process.exit(1); }
    const wss = listDirs(wsRoot).filter((d) => existsSync(join(wsRoot, d, "findings.json")));
    if (!wss.length) { console.error(`${wsRoot} 下没有含 findings.json 的工作区`); process.exit(1); }
    for (const d of wss) {
      const ws = join(wsRoot, d);
      const { steps: wsSteps } = workspaceSteps(ws, pkg, flags.docx ? join(ws, String(flags.docx)) : null, !!flags.strict);
      steps.push(...wsSteps);
    }
  } else {
    const ws = resolve(pos[0] || ".");
    if (!pos[0] || !existsSync(ws)) {
      console.error("用法: node contest-deliverables.mjs <审计工作区> --package <成果根目录> | --workspaces-dir <目录> --package <成果根目录>");
      process.exit(1);
    }
    wsRoot = ws;
    const docx = flags.docx ? resolve(String(flags.docx)) : join(ws, "report.docx");
    const { steps: wsSteps } = workspaceSteps(ws, pkg, docx, !!flags.strict);
    steps.push(...wsSteps);
  }

  // 全局：每靶会话链 + 录屏配对 + 打包门
  for (const t of listDirs(pkg).filter((d) => /^赛题\s*\d+$/.test(d))) {
    const sd = join(pkg, t, "AI会话记录");
    for (const f of existsSync(sd) ? listFiles(sd, /\.jsonl$/i) : []) {
      const r = run(process.execPath, [join(HERE, "session-chain.mjs"), join(sd, f)], { encoding: "utf8" });
      steps.push({ name: `[${t}] 会话 ${f}`, code: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() });
    }
    if (existsSync(join(pkg, t, "验证录屏"))) {
      const r = run(process.execPath, [join(HERE, "video-check.mjs"), "--dir", join(pkg, t)], { encoding: "utf8" });
      steps.push({ name: `[${t}] 录屏配对`, code: r.status, stdout: (r.stdout || "").trim(), stderr: (r.stderr || "").trim() });
    }
  }
  steps.push(sh("contest-pack.mjs", [pkg, "--team", team, "--unit", unit, "--date", date, "--dry-run", ...(flags.strict ? ["--strict"] : []), ...(flags["min-targets"] ? ["--min-targets", String(flags["min-targets"])] : [])]));

  const hard = steps.filter((s) => s.code !== 0);
  const out = { checked_at: new Date().toISOString(), package: pkg, strict: !!flags.strict, steps: steps.map((s) => ({ name: s.name, code: s.code })), hard_failures: hard.map((s) => ({ name: s.name, stderr: s.stderr.slice(0, 500), stdout: s.stdout.slice(0, 500) })) };
  writeJson(join(wsRoot, "contest-deliverables.json"), out);

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    for (const s of steps) console.log(`${s.code === 0 ? "✓" : "✗"} [${s.code}] ${s.name}`);
    if (hard.length) {
      console.log(`\n结论: ${hard.length} 项硬缺口`);
      for (const h of hard) console.log(`- ${h.name}: ${(h.stderr || h.stdout).split("\n")[0]}`);
    } else console.log("\n结论: 赛制交付门全部通过");
  }
  process.exit(hard.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();