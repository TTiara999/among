#!/usr/bin/env node
// severity-calc.mjs — 加权定级机器计算（借鉴 strix: CVSS 由指标计算, 不许模型自报分数 · 2026-11-19 P0-4）
// 实现 references/report-template.md 的加权公式（VulnHunter-White 式）:
//   score = 可达性(前台入口 +1 / 仅后台 -1)
//         + 影响  (RCE +4 / 敏感数据 +2 / 反射XSS等 +1)
//         + 复杂度(单请求可达 +1 / 依赖特殊环境 -2)
//         + 防护  (无防护 +2 / 部分防护 0 / 已防护 -2)
//   ≥5 Critical · 3~4 High · 1~2 Medium · ≤0 Low
// 纪律: 本计算只是静态初判——最终等级以 Step 5.5 实验证据为准（impact-check 反向校验）。
// 用法:
//   工作区模式: node severity-calc.mjs <工作区>
//     读 findings.json 每条的 metrics{reachability,impact,complexity,protection} → severity-calc.json
//     （impact-check 消费: 计算等级 vs 发现表等级偏差 → 拍板缺口; 无 metrics 的条目标"未计算"不报错）
//   单条模式: node severity-calc.mjs --reachability front --impact rce --complexity simple --protection none
//     枚举别名: reachability: front/前台/未授权=+1, back/后台/仅后台=-1, neutral=0
//               impact: rce/代码执行/命令执行=+4, data/敏感数据/数据泄露/越权=+2, minor/反射xss/有限=+1
//               complexity: simple/单请求=+1, env/特殊环境/多步=-2
//               protection: none/无防护=+2, partial/部分防护=0, full/已防护=-2
//     也接受直接数值（如 --impact 4）
// 退出码: 0=正常; 1=用法/指标错误; 2=工作区不存在
import { readFileSync, existsSync, renameSync, writeFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ENUMS = {
  reachability: { front: 1, "前台": 1, "前台入口": 1, "未授权": 1, back: -1, "后台": -1, "仅后台": -1, neutral: 0, "中性": 0 },
  // impact=0 合法（2026-11-19 P1 文档化）: 非敏感运营统计/纯设计风险等"公式下限高估"场景（数值 fallback 已支持 0）；
  // 声明低于计算值一档须 findings.json metrics_note 书面理由（impact-check 消费为已拍板态，不重复亮缺口）
  impact: { rce: 4, "代码执行": 4, "命令执行": 4, "rce/代码执行": 4, data: 2, "敏感数据": 2, "数据泄露": 2, "越权": 2, "全量数据": 2, minor: 1, "反射xss": 1, "有限": 1, "信息泄露": 1 },
  complexity: { simple: 1, "单请求": 1, "单请求可达": 1, env: -2, "特殊环境": -2, "多步": -2, "依赖特殊环境": -2 },
  protection: { none: 2, "无防护": 2, partial: 0, "部分防护": 0, "部分": 0, full: -2, "已防护": -2, "有防护": -2 },
};
const LABELS = {
  reachability: { 1: "前台入口(+1)", "-1": "仅后台(-1)", 0: "中性(0)" },
  impact: { 4: "RCE(+4)", 2: "敏感数据(+2)", 1: "反射XSS等(+1)" },
  complexity: { 1: "单请求可达(+1)", "-2": "依赖特殊环境(-2)" },
  protection: { 2: "无防护(+2)", 0: "部分防护(0)", "-2": "已防护(-2)" },
};

// 单指标解析: 枚举别名 → 数值; 也接受直接数值
export function parseMetric(dim, val) {
  if (val == null || val === "") return null;
  if (typeof val === "number" && Number.isFinite(val)) return val;
  const s = String(val).trim().toLowerCase();
  if (ENUMS[dim][s] !== undefined) return ENUMS[dim][s];
  const n = Number(s);
  if (Number.isFinite(n)) return n;
  return undefined; // 无法识别
}

// 计算单条: metrics → {score, tier, trace} 或 {error}
export function computeSeverity(metrics) {
  const dims = ["reachability", "impact", "complexity", "protection"];
  const vals = {};
  for (const d of dims) {
    const v = parseMetric(d, metrics ? metrics[d] : null);
    if (v === undefined) return { error: `指标 ${d} 无法识别: "${metrics[d]}"（可用枚举见脚本头注, 或直接给数值）` };
    if (v === null) return { error: `缺指标 ${d}` };
    vals[d] = v;
  }
  const score = vals.reachability + vals.impact + vals.complexity + vals.protection;
  const tier = score >= 5 ? "Critical" : score >= 3 ? "High" : score >= 1 ? "Medium" : "Low";
  const trace = dims.map((d) => `${d}=${LABELS[d][vals[d]] ?? vals[d]}`).join(" + ") + ` = ${score} → ${tier}`;
  return { score, tier, trace, metrics: vals };
}

// realpath 双侧比较: .zcode 可能是 junction（argv 路径 vs 模块真实路径不一致）
const isMain = process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  const args = process.argv.slice(2);
  const arg = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : null; };
  // 位置参数 = 不被任何 --flag 消费的首个非旗标值（枚举值 front/rce 等不是工作区）
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--")) { i++; continue; }
    positional.push(args[i]);
  }
  const ws = positional[0];

  if (ws) {
    // ── 工作区模式 ──
    const WS = resolve(ws);
    if (!existsSync(WS)) { console.error("工作区不存在"); process.exit(2); }
    let findings = [];
    try { findings = JSON.parse(readFileSync(join(WS, "findings.json"), "utf8")); } catch {}
    if (!Array.isArray(findings) || !findings.length) {
      console.error("[severity-calc] findings.json 为空——先确认发现再定级");
      process.exit(1);
    }
    const results = [];
    for (const f of findings) {
      const id = String(f.id || "?").toUpperCase();
      if (!f.metrics) { results.push({ id, skipped: true, note: "未提供 metrics（静态初判可后补; 最终等级以实验证据为准）" }); continue; }
      const r = computeSeverity(f.metrics);
      if (r.error) { results.push({ id, error: r.error }); console.error(`  ✗ ${id}: ${r.error}`); continue; }
      results.push({ id, ...r, declared: f.severity || null });
      const mismatch = f.severity && String(f.severity).toLowerCase() !== r.tier.toLowerCase();
      console.log(`  ${mismatch ? "⚠" : "✓"} ${id}: ${r.trace}${mismatch ? `（发现表声明 ${f.severity}——偏差需拍板）` : ""}`);
    }
    const tmp = join(WS, "severity-calc.json.tmp");
    writeFileSync(tmp, JSON.stringify({ generated: new Date().toISOString(), formula: "score=可达性+影响+复杂度+防护; ≥5 Critical/3~4 High/1~2 Medium/≤0 Low; 静态初判, 最终以实验证据为准", findings: results }, null, 2));
    renameSync(tmp, join(WS, "severity-calc.json"));
    const computed = results.filter((r) => r.tier).length;
    console.log(`[severity-calc] ${computed}/${findings.length} 条已计算 → severity-calc.json（impact-check 将核对计算值 vs 声明值）`);
    process.exit(results.some((r) => r.error) ? 1 : 0);
  }

  // ── 单条模式 ──
  const metrics = { reachability: arg("reachability"), impact: arg("impact"), complexity: arg("complexity"), protection: arg("protection") };
  if (Object.values(metrics).every((v) => v == null)) {
    console.error("用法: node severity-calc.mjs <工作区> | --reachability front --impact rce --complexity simple --protection none");
    process.exit(1);
  }
  const r = computeSeverity(metrics);
  if (r.error) { console.error(`[severity-calc] ${r.error}`); process.exit(1); }
  console.log(`[severity-calc] ${r.trace}`);
  console.log(`  静态初判: ${r.tier}（最终等级以 Step 5.5 实验证据为准）`);
}