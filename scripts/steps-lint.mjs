#!/usr/bin/env node
// steps-lint.mjs — PoC 实验计划前置 lint（零依赖 Node ≥18 · 只读 · 2026-11-18 改进 P0 · 2026-11-19 借鉴 strix P0-3/P2-12）
// 用法: node steps-lint.mjs <steps.json | 工作区目录> [--strict]
// 规则（源自 TiddlyWiki5 审计自省：契约晚读 + 非幂等断言 = 整轮采集作废）:
//   L1 claim/assert 齐备；High/Critical 必须有内容级断言(expect_body/expect_not_body)
//   L2 状态污染：基线/阴性步若指向攻击步(PUT/POST/DELETE)将创建/改变的同路径状态 → --repeat 下必败
//   L3 URL 含 %25 双编码 → 先做 URL 规范化模拟（new URL 序列化会重编码 %，仅单层解码）
//   L4 assert.step 必须能对应到 steps（名称或 1 起始序号）
//   L5 存在写操作但无第二实例(不同 port/host)对照 → 建议阴性实例（info）
//   L6 渲染链完整性门（借鉴 strix 报告必填字段）: XSS/渲染类 claim 必须附 hops[] ≥5 层
//      （入口→存储→parser→widget 属性赋值→DOM sink），每 hop 带 file:line——缺层禁止采集
// 退出码: 0=无 ERROR; 1=有 ERROR(--strict 时 WARN 也=1); 2=用法错误
// 导出: lintSpec(spec, rel) → {errors[], warns[], infos[]}——repro-runner 采集前内置调用（调用时机不靠自觉）
import { readFileSync, readdirSync, existsSync, statSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const pathOf = (u) => { try { return new URL(u).pathname; } catch { return String(u); } };

// hop 合法性: 对象 {file,line} 或字符串 "file:line"（行号正整数）
const hopOk = (h) => {
  if (h && typeof h === "object") return !!h.file && Number.isInteger(h.line) && h.line >= 1;
  return typeof h === "string" && /[\w./-]+:\d+/.test(h);
};
const RENDER_CLAIM = /xss|跨站|渲染|render|模板注入|ssti/i;

// 单 spec lint（纯函数，供 CLI 与 repro-runner 共用）
export function lintSpec(spec, rel = "steps.json") {
  const errors = [], warns = [], infos = [];
  if (!spec || !spec.finding || !Array.isArray(spec.steps)) return { errors, warns, infos };
  const steps = spec.steps;
  // L1
  if (!spec.claim || !spec.claim.severity || !spec.claim.impact) errors.push("L1 缺 claim{severity,impact}");
  if (!Array.isArray(spec.assert) || !spec.assert.length) errors.push("L1 缺 assert[]（impact-check 契约）");
  else {
    const sev = String((spec.claim || {}).severity || "");
    if (/high|critical|高|严重/i.test(sev)) {
      const contentful = spec.assert.some(a => a.group === "attack" && (a.expect_body != null || a.expect_not_body != null));
      if (!contentful) errors.push("L1 High/Critical 缺内容级攻击断言(expect_body/expect_not_body)");
    }
    // L4
    for (const a of spec.assert) {
      const hit = steps.some((s, i) => s.name === a.step || String(i + 1) === String(a.step));
      if (!hit) errors.push(`L4 assert ${a.id || "?"} 的 step「${a.step}」不存在于 steps`);
    }
  }
  // L2 状态污染
  const mutators = steps.filter(s => /PUT|POST|DELETE|PATCH/i.test(s.method || ""));
  for (const s of steps) {
    const isControl = /基线|阴性|baseline|negative/i.test(s.name || "") ||
      (spec.assert || []).some(a => a.step === s.name && /baseline|negative/i.test(a.group || ""));
    if (!isControl) continue;
    const p = pathOf(s.url);
    const clash = mutators.find(m => pathOf(m.url) === p);
    const ctrlExpect = String(s.expect_status) === "404" || s.expect_not_body != null ||
      (spec.assert || []).some(a => a.step === s.name && (a.expect_not_body != null || String(a.expect_status) === "404"));
    if (clash && ctrlExpect) {
      warns.push(`L2 状态污染：对照步「${s.name}」与写步「${clash.name}」同路径 ${p}，--repeat 第2轮起必败；改指向对照实例或无关页面`);
    }
  }
  // L3 双编码
  for (const s of steps) if (/%25/i.test(s.url || "")) warns.push(`L3 「${s.name}」含 %25 双编码：先 node -e 模拟 new URL().pathname 重编码行为再入 steps`);
  // L5 阴性实例
  if (mutators.length) {
    const hosts = new Set(steps.map(s => { try { const u = new URL(s.url); return u.host; } catch { return ""; } }));
    if (hosts.size < 2) infos.push("L5 存在写操作但仅单实例：建议并行加固配置阴性实例（local-lab 双实例模式）");
  }
  // L6 渲染链完整性门（XSS 类首版载荷被沙箱拦截的失败轮源于只追到模板层）
  const claimHay = `${(spec.claim || {}).impact || ""} ${(spec.claim || {}).type || ""} ${spec.title || ""}`;
  if (RENDER_CLAIM.test(claimHay)) {
    const hops = spec.hops || (spec.claim || {}).hops;
    if (!Array.isArray(hops) || hops.length < 5) {
      errors.push(`L6 渲染链完整性门：XSS/渲染类声称必须追完 入口→存储→parser→widget→DOM sink 五层才允许写载荷——hops[] 需 ≥5 项（当前 ${Array.isArray(hops) ? hops.length : 0}），每项 {file,line} 或 "file:line"`);
    } else {
      const bad = hops.filter(h => !hopOk(h)).length;
      if (bad) errors.push(`L6 hops[] 有 ${bad} 项缺 file:line（每 hop 必须可点开核对，两行截图不构成根因分析）`);
    }
  }
  return { errors, warns, infos };
}

// ── CLI（仅直接执行时运行；被 import 时不触发） ──
// realpath 双侧比较: .zcode 可能是 junction（argv 路径 vs 模块真实路径不一致）
const isMain = process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  const args = process.argv.slice(2);
  const strict = args.includes("--strict");
  const target = args.find(a => !a.startsWith("--"));
  if (!target || !existsSync(target)) { console.error("用法: node steps-lint.mjs <steps.json|工作区> [--strict]"); process.exit(2); }

  const files = [];
  if (statSync(target).isDirectory()) {
    for (const d of ["poc", "experiment"]) {
      const base = join(target, d);
      if (!existsSync(base)) continue;
      for (const f of readdirSync(base)) if (f.endsWith(".json")) files.push(join(base, f));
    }
  } else files.push(target);

  let errors = 0, warns = 0;
  const report = (lvl, file, msg) => { console.log(`[${lvl}] ${file}: ${msg}`); if (lvl === "ERROR") errors++; if (lvl === "WARN") warns++; };

  for (const file of files) {
    let spec;
    try { spec = JSON.parse(readFileSync(file, "utf8")); } catch { continue; }
    if (!spec || !spec.finding || !Array.isArray(spec.steps)) continue;
    const rel = file.replace(/\\/g, "/").split("/").slice(-2).join("/");
    const r = lintSpec(spec, rel);
    for (const m of r.errors) report("ERROR", rel, m);
    for (const m of r.warns) report("WARN", rel, m);
    for (const m of r.infos) report("INFO", rel, m);
    if (!r.errors.length && !r.warns.length) console.log(`[PASS] ${rel}`);
  }
  console.log(`\n[steps-lint] ERROR=${errors} WARN=${warns}`);
  process.exit(errors || (strict && warns) ? 1 : 0);
}