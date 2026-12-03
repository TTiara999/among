#!/usr/bin/env node
// contest-plan.mjs — 赛制时间闸门 + 进度看板（C2）
// 用法:
//   node contest-plan.mjs init --deadline 2026-12-11T18:00 --reserve 0.25 [--workdir .]
//   node contest-plan.mjs status --package <成果根目录> [--workspaces-dir audit] [--workdir .]
// 闸门: 70% NOTICE / 85% URGENT（停止开新洞）/ 95% CRITICAL / deadline-reserve 到点（只装配）
//       D5 12:00 预提交提示（按 deadline 当天）
// 退出码: 0=正常; 2=已进入 CRITICAL/装配期仍开新洞; 1=用法错误

import { join, resolve, dirname } from "node:path";
import { existsSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  readJson, writeJson, parseArgs, isMainModule, listDirs, loadFindings, scoreOfFinding, run,
} from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const PLAN = "contest-plan.json";

function loadPlan(workdir) {
  const p = join(workdir, PLAN);
  if (!existsSync(p)) { console.error(`未初始化：先 contest-plan.mjs init --deadline <ISO> [--reserve 0.25]`); process.exit(1); }
  return readJson(p, {});
}

function targetOf(ws) {
  for (const x of loadFindings(ws)) {
    const m = /^(赛题\s*\d+)\//.exec(String(x?.poc?.path || ""));
    if (m) return m[1];
  }
  const m = /(赛题\s*\d+)/.exec(String(ws).split(/[\\/]/).pop());
  return m ? m[1] : null;
}

function pct(now, start, deadline) {
  const total = deadline - start;
  if (total <= 0) return 100;
  return Math.max(0, Math.min(100, ((now - start) / total) * 100));
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const cmd = pos[0] || "status";
  const workdir = flags.workdir ? resolve(String(flags.workdir)) : process.cwd();

  if (cmd === "init") {
    if (!flags.deadline) { console.error("init 需要 --deadline 2026-12-11T18:00"); process.exit(1); }
    const deadline = new Date(String(flags.deadline));
    if (isNaN(deadline.getTime())) { console.error("--deadline 非法 ISO 时间"); process.exit(1); }
    const plan = {
      created_at: new Date().toISOString(),
      start: new Date().toISOString(),
      deadline: deadline.toISOString(),
      reserve: Number(flags.reserve || 0.25),
      rules: ["70% NOTICE", "85% URGENT 停止开新洞", "95% CRITICAL", "deadline-reserve 只装配", "D5 12:00 预提交"],
    };
    writeJson(join(workdir, PLAN), plan);
    console.log(`已建 ${join(workdir, PLAN)}：deadline ${plan.deadline} / reserve ${plan.reserve * 100}%`);
    return;
  }

  // status
  const plan = loadPlan(workdir);
  const start = new Date(plan.start).getTime();
  const deadline = new Date(plan.deadline).getTime();
  const now = Date.now();
  const p = pct(now, start, deadline);
  const totalMs = deadline - start;
  const assemblyAt = deadline - totalMs * (Number(plan.reserve) || 0.25);

  const lines = [];
  const alerts = [];
  if (p >= 95) alerts.push("CRITICAL: 已到 95%——只做修复缺口，不做任何新工作");
  else if (p >= 85) alerts.push("URGENT: 已到 85%——停止开新洞，转装配（报告/录屏/打包）");
  else if (p >= 70) alerts.push("NOTICE: 已到 70%——开始收口每靶根因组合");
  if (now >= assemblyAt) alerts.push(`装配期: 已过 deadline-reserve 点（${new Date(assemblyAt).toLocaleString("zh-CN")}）——只装配不挖洞`);
  const dDay = new Date(deadline);
  if (dDay.getDate() === new Date(now).getDate() && dDay.getMonth() === new Date(now).getMonth()) {
    const noon = new Date(dDay); noon.setHours(12, 0, 0, 0);
    if (now >= noon.getTime()) lines.push("12:00 预提交窗口已到——先交一版完整包，下午只做验证后替换");
  }

  // 每靶进度
  const pkg = flags.package ? resolve(String(flags.package)) : null;
  const rows = [];
  if (pkg && existsSync(pkg)) {
    const wss = flags["workspaces-dir"] ? resolve(String(flags["workspaces-dir"])) : null;
    const wsByTarget = new Map();
    if (wss && existsSync(wss)) {
      for (const d of listDirs(wss)) {
        const ws = join(wss, d);
        if (existsSync(join(ws, "findings.json"))) {
          const t = targetOf(ws);
          if (t) wsByTarget.set(t, ws);
        }
      }
    }
    for (const t of listDirs(pkg).filter((d) => /^赛题\s*\d+$/.test(d))) {
      const ws = wsByTarget.get(t);
      const pf = ws ? readJson(join(ws, "portfolio.json"), null) : null;
      const findings = ws ? loadFindings(ws) : [];
      const selected = pf?.selected?.length ?? 0;
      const clusters = pf?.stats?.clusters ?? null;
      let radar = null;
      if (ws && existsSync(join(ws, "findings.json"))) {
        try { run(process.execPath, [join(HERE, "cluster-radar.mjs"), ws], { encoding: "utf8" }); radar = readJson(join(ws, "cluster-radar.json"), null); } catch { /* ignore */ }
      }
      const missingCats = radar?.missing_categories?.length ?? null;
      const ev = pf?.stats?.ev_points ?? null;
      const reportPts = pf?.stats?.report_points_estimate ?? null;
      const totalPts = ev != null && reportPts != null ? Number((ev + reportPts).toFixed(1)) : null;
      const pocs = countFiles(join(pkg, t, "PoC"), /^PoC/i, /\.(py|sh)$/i);
      const videos = countFiles(join(pkg, t, "验证录屏"), null, /\.mp4$/i);
      const report = existsSync(join(pkg, t, `${t}漏洞挖掘报告（初赛）.docx`));
      const sessions = countFiles(join(pkg, t, "AI会话记录"), null, /\.jsonl$/i);
      rows.push({ target: t, findings: findings.length, selected, clusters, missing_cats: missingCats, ev, report_pts: reportPts, total_pts: totalPts, pocs, videos, report, sessions, floor: !!(selected >= 1 && report && videos >= 1) });
    }
  }

  // 得分/覆盖预警（基于 rows）
  if (p >= 50 && rows.some((r) => (r.clusters ?? 0) < 3)) alerts.push("URGENT: 已过半程但存在 <3 根因簇的靶——按 cluster-radar 缺类优先补");
  if (p >= 70 && rows.some((r) => !r.floor)) alerts.push("URGENT: 存在未达地板的靶（≥1 计分洞 + 报告 + 录屏）——先补地板再谈深度");

  const out = {
    now: new Date().toISOString(), deadline: plan.deadline, progress_pct: Number(p.toFixed(1)),
    reserve_ratio: plan.reserve, assembly_at: new Date(assemblyAt).toISOString(),
    alerts, targets: rows,
  };
  writeJson(join(workdir, "contest-plan-status.json"), out);

  console.log(`进度 ${p.toFixed(1)}%（deadline ${plan.deadline}，装配点 ${new Date(assemblyAt).toLocaleString("zh-CN")}）`);
  for (const a of alerts) console.log(`!! ${a}`);
  for (const l of lines) console.log(`>> ${l}`);
  if (rows.length) {
    console.log("\n| 靶 | findings | 计分 | 根因簇 | 缺类 | EV | 报告 | 合计 | PoC | 录屏 | 报告件 | 会话 | 地板 |");
    console.log("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for (const r of rows) console.log(`| ${r.target} | ${r.findings} | ${r.selected} | ${r.clusters ?? "-"} | ${r.missing_cats ?? "-"} | ${r.ev ?? "-"} | ${r.report_pts ?? "-"} | ${r.total_pts ?? "-"} | ${r.pocs} | ${r.videos} | ${r.report ? "✓" : "缺"} | ${r.sessions} | ${r.floor ? "✓" : "✗"} |`);
    const noFloor = rows.filter((r) => !r.floor);
    if (noFloor.length) console.log(`\n✗ ${noFloor.map((r) => r.target).join(", ")} 未达地板（≥1 计分洞 + 报告 + ≥1 录屏）`);
  }
  process.exit(alerts.some((a) => a.includes("URGENT") || a.includes("CRITICAL") || a.includes("装配期")) ? 2 : 0);
}

function countFiles(dir, dirRe, fileRe) {
  try {
    let n = 0;
    for (const e of listDirs(dir)) {
      if (dirRe && !dirRe.test(e)) continue;
      const sub = join(dir, e);
      for (const f of countList(sub)) if (!fileRe || fileRe.test(f)) n++;
    }
    for (const f of countList(dir)) if (!fileRe || fileRe.test(f)) n++;
    return n;
  } catch { return 0; }
}
function countList(d) {
  try { return readdirSync(d, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name); } catch { return []; }
}

if (isMainModule(import.meta.url)) main();