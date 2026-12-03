#!/usr/bin/env node
// 赛事交付物核对器 —— 对照赛制逐项检查产出完整性, 缺什么给补齐路径
// 赛制依据: writeup 提交格式（references/ctf-playbook.md §五 · 核心三信息点制 N1-N6）:
//           根因分析(调用链逐 hop) / PoC / 危害证明(必要截图已插入) / 修复建议(一句话级)
//           默认交付 evidence/ + md/word/pdf 三格式; 无题目信息/元信息块重述; 审计型无 Flag;
//           poc 仅内部复现依据不进交付（N6 · 2026-11-19）; 其他产物仅显式索取
// 用法: node deliverables-check.mjs <审计工作区目录> [--target <目标源码目录>]
//       node deliverables-check.mjs <审计工作区目录> --contest --package <成果根目录> [--team ... --unit ... --date ...]
//       （--contest 委托 contest-deliverables.mjs：CVSS/根因组合/公开性/会话链/录屏/报告/一致性/打包 9 项门）
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { spawnSync } from "node:child_process";

const args = process.argv.slice(2);

// 赛制模式委托：--contest → contest-deliverables.mjs（9 项赛制硬门）
if (args.includes("--contest")) {
  const rest = args.filter((a) => a !== "--contest");
  const r = spawnSync(process.execPath, [join(dirname(resolve(process.argv[1])), "contest-deliverables.mjs"), ...rest], { stdio: "inherit" });
  process.exit(r.status ?? 0);
}
const WS = args[0];
if (!WS || !existsSync(WS)) { console.error("用法: node deliverables-check.mjs <审计工作区> [--target <源码目录>]"); process.exit(1); }
const tIdx = args.indexOf("--target");
const TARGET = tIdx >= 0 ? args[tIdx + 1] : null;
const minIdx = args.indexOf("--min");
const MIN_FINDINGS = minIdx >= 0 ? parseInt(args[minIdx + 1], 10) || 1 : 1; // 数量门槛可配置，默认 1（宁缺毋滥，不硬卡 ≥5）
const repIdx = args.indexOf("--report");
const REPORT_PATH = repIdx >= 0 ? args[repIdx + 1] : null; // 可指向工作区外的实际交付报告（如 writeup-report/<赛题>/report.md）

const check = (label, ok, hint) => ({ label, ok, hint });
const items = [];
const has = (p) => existsSync(join(WS, p));
const list = (d) => { try { return readdirSync(join(WS, d)); } catch { return []; } };

// 结构化 findings.json 优先（severity 兼容中英文），notes.md 正则仅作兜底
const SEV_ZH = { "严重": "Critical", "危急": "Critical", "高": "High", "高危": "High", "中": "Medium", "中危": "Medium", "低": "Low", "低危": "Low" };
const normSev = (s) => { s = String(s || "").trim(); if (SEV_ZH[s]) return SEV_ZH[s]; const c = s.charAt(0).toUpperCase() + s.slice(1).toLowerCase(); return ["Critical", "High", "Medium", "Low"].includes(c) ? c : "Low"; };
let findingsJson = [];
try { findingsJson = JSON.parse(readFileSync(join(WS, "findings.json"), "utf8")); if (!Array.isArray(findingsJson)) findingsJson = []; } catch {}
const sevFromJson = { Critical: 0, High: 0, Medium: 0, Low: 0 };
for (const f of findingsJson) sevFromJson[normSev(f.severity)]++;

// ── ① 漏洞发现（数量） ──
const notes = has("notes.md") ? readFileSync(join(WS, "notes.md"), "utf8") : "";
const findings = (notes.match(/^\| F-\d+/gm) || []).length;
items.push(check(
  `① 漏洞发现清单（notes.md, 当前 ${findings} 条）`,
  findings > 0,
  findings > 0 ? "已有发现表" : "跑 audit-pipeline 后逐条确认填入 findings 表"
));

// ── ② 内部复现依据（N6 · 2026-11-19: poc 仅走通逻辑, steps.json/脚本存在即过门, 不进交付、不要求 poc 截图/说明文档） ──
const pocs = list("poc").filter((f) => /\.(py|mjs|js|sh|php|json)$/.test(f));
items.push(check(
  `② 内部复现依据（poc/ ${pocs.length} 个脚本/steps.json，不进交付）`,
  pocs.length > 0,
  pocs.length ? "逻辑走通即可（供 repro-runner 采集 evidence）；不为 PoC 单独截图/写文档" : "steps.json 或复现脚本放入 poc/（内部工作文件，harness-gen.mjs 可生成）"
));

// ── ③ writeup 报告（兼容 CTF 型与审计型提交格式） ──
// 报告可在 report/ 子目录或工作区根（report.md / writeup*.md）
const reports = [
  ...list("report").filter((f) => f.endsWith(".md")).map((f) => ({ label: join("report", f), path: join(WS, "report", f) })),
  ...list(".").filter((f) => /^(report|writeup).*\.md$/i.test(f)).map((f) => ({ label: f, path: join(WS, f) })),
];
if (REPORT_PATH && existsSync(REPORT_PATH)) reports.push({ label: REPORT_PATH, path: REPORT_PATH });
let repOk = false, repDetail = [];
for (const { label: rf, path: rp } of reports) {
  const c = readFileSync(rp, "utf8");
  const parts = [];
  // 核心三信息点制（N1-N6）：根因调用链/PoC/危害证明+必要截图；兼容旧审计型与 CTF 型关键词
  for (const [kw, name] of [["根因|调用链|hop", "根因分析"], ["file:line|:[0-9]+", "漏洞定位"], ["利用过程|复现步骤|复现", "利用/复现"], ["复现脚本|PoC|poc/", "复现脚本"], ["危害证明|实害|证据截图|Flag|发现清单", "危害证明/Flag"], ["修复建议", "修复建议"], ["!\\[.*\\]\\(.*png|截图|图 ", "截图插入"]]) {
    if (new RegExp(kw).test(c)) parts.push(name);
  }
  if (parts.length >= 6) repOk = true;
  repDetail.push(`${rf}: ${parts.join("/") || "空"}`);
}
items.push(check(
  `③ writeup 报告（report/ ${reports.length} 份: ${repDetail[0] || "无"}）`,
  repOk,
  repOk ? "格式齐备" : "用 report-pack.mjs --writeup 生成（核心三: 根因逐 hop/PoC/危害证明+必要截图插入; 默认 md/word/pdf 三格式; 无重述/无元信息块/审计型无 Flag）"
));

// ── ④ 零改动证明 ──
const pristine = has("pristine-manifest.json");
let pristineVerified = false;
if (pristine && TARGET) {
  try {
    const { spawnSync } = await import("node:child_process");
    const SCRIPTS = resolve(process.argv[1], "..");
    const r = spawnSync(process.execPath, [join(SCRIPTS, "pristine-check.mjs"), TARGET, "--verify", join(WS, "pristine-manifest.json")], { encoding: "utf8" });
    pristineVerified = (r.stdout || "").includes("完全一致");
  } catch {}
}
items.push(check(
  `④ 零改动证明（${pristine ? (pristineVerified ? "已验证一致 ✔" : "有基线未验证") : "缺基线"}）`,
  pristineVerified,
  `node scripts/pristine-check.mjs <目标> --verify ${join(WS, "pristine-manifest.json").replace(/\\/g, "/")}`
));

// ── ⑨ 覆盖台账（coverage-check 产物, 借鉴 strix: 负空间可验证——查了什么/排除了什么/还剩什么开口） ──
// （2026-11-19 前置到 ⑦ 之前：静态边界声明态依赖覆盖门）
let covOk = false, covDetail = "缺 coverage-gaps.json";
try {
  const cg = JSON.parse(readFileSync(join(WS, "coverage-gaps.json"), "utf8"));
  const gs = Array.isArray(cg.gaps) ? cg.gaps : [];
  const st = cg.stats || {};
  covDetail = `缺口 ${gs.length} · 路由闭合 ${st.routes_closed ?? "?"}/${st.routes_suspicious ?? "?"} · 深读 ${st.queue_read ?? "?"}/${st.queue_total ?? "?"} · sink ${st.sinks_closed ?? "?"}/${st.sinks_total ?? "?"} · parked ${st.parked_closed ?? "?"}/${st.parked_total ?? "?"}`;
  covOk = gs.length === 0;
} catch {}
items.push(check(
  `⑨ 覆盖台账（${covDetail}）`,
  covOk,
  "测绘三件套+web-sca --json 建台账 → node scripts/coverage-check.mjs <工作区> —— 路由/sink/parked 逐条三态闭合, 深读登记, 开口明示"
));

// ── ⑦ 实验结果（Step 5.5: 复现成功 ≠ 影响成立, impact-check 产物） ──
// 2026-11-19 借鉴 strix P0-3: 收尾硬门默认开启——全部影响成立 且 零缺口（声称范围/定级偏差等缺口同样阻塞交付）
let expOk = false, expDetail = "缺 experiment-results.json";
try {
  const er = JSON.parse(readFileSync(join(WS, "experiment-results.json"), "utf8"));
  const rs = Array.isArray(er.findings) ? er.findings : [];
  const okN = rs.filter((r) => r.verdict === "影响成立").length;
  const gapN = rs.reduce((t, r) => t + ((r.gaps || []).length), 0);
  expDetail = `影响成立 ${okN}/${rs.length} · 缺口 ${gapN}`;
  expOk = rs.length > 0 && okN === rs.length && gapN === 0;
} catch {}
// ── 静态边界声明态（2026-11-19 P1：无靶场静态审计的诚实机器态；2026-11-22 Fix4 收紧） ──
// lab-unavailable.json 须含 {reason, probe, probed_at} 三件（probe=实际探测命令/输出证据，防口头声明逃票）
// + High/Critical 全有复现计划与 src-chain 证据 + 覆盖门⑨过
// → ⑦⑧ 显示"边界已声明"而非 ❌；质量门⑥与覆盖门⑨不豁免；防"空 evidence 混过"与"假实验凑门"两方向
// 注意: src-chain 必产 ≠ 工具运行截图可免——边界态豁免的是"动态工具截图"，须 probe 实证靶场不可达才成立
let boundary = false, boundaryDetail = "";
try {
  const lab = JSON.parse(readFileSync(join(WS, "lab-unavailable.json"), "utf8"));
  if (lab && lab.reason && lab.probe && lab.probed_at) {
    const hi = findingsJson.filter((f) => /critical|high/i.test(f.severity || ""));
    const planOk = hi.length > 0 && hi.every((f) => pocs.some((p) => p.toUpperCase().includes(String(f.id).toUpperCase())));
    const srcOk = hi.every((f) => {
      const d = join(WS, "evidence", String(f.id));
      return existsSync(d) && readdirSync(d).some((n) => /src-chain.*\.png$/i.test(n));
    });
    boundary = planOk && srcOk;
    boundaryDetail = `静态边界已声明(探针${String(lab.probed_at).slice(0, 10)}): ${String(lab.reason).slice(0, 50)} · High/Critical 复现计划${planOk ? "✓" : "✗"} · src-chain${srcOk ? "✓" : "✗"}（靶场恢复后补动态闭合）`;
  }
} catch {}
items.push(check(
  `⑦ 实验结果（${expDetail}${boundary && !expOk ? " · " + boundaryDetail : ""}）`,
  expOk || (boundary && covOk),
  expOk ? "攻击/对照断言闭合" : boundary ? "边界态：靶场恢复后跑 impact-check 补动态闭合；当前等级为静态初判+证据纪律降级值" : "node scripts/impact-check.mjs <工作区> —— 攻击/对照组断言闭合、Critical/High 内容级证据、零缺口; 未成立的发现降级或补实验"
));

// ── ⑧ 装配缺口（report-pack 产物 pack-gaps.json, 借鉴 strix: 硬门不依赖是否记得带 --strict） ──
let packOk = false, packDetail = "缺 pack-gaps.json";
try {
  const pg = JSON.parse(readFileSync(join(WS, "pack-gaps.json"), "utf8"));
  const gs = Array.isArray(pg.gaps) ? pg.gaps : [];
  packDetail = `装配缺口 ${gs.length}`;
  packOk = gs.length === 0;
} catch {}
items.push(check(
  `⑧ 装配核对（${packDetail}${boundary && !packOk ? " · 边界态: 缺口为未执行实验/非 High 证据待靶场补" : ""}）`,
  packOk || (boundary && covOk),
  packOk ? "装配零缺口" : boundary ? "边界态：靶场恢复后补证据重跑 report-pack" : "node scripts/report-pack.mjs <工作区> --target <源码> —— 证据引用/N4 阶段门/零改动逐洞核对, 补齐缺口后重跑"
));


// ── ⑥ 质量 × 严重度标准（赛制评分: 危害程度优先，数量门槛可配置 --min，默认 1，不硬卡 ≥5） ──
// 优先用结构化 findings.json；为空时兜底解析 notes.md 中文 severity 表
let sevCount = { ...sevFromJson };
let total = findingsJson.length;
if (total === 0) {
  sevCount = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const m of notes.matchAll(/^\| F-\d+\s*\|[^|]*\|[^|]*\|\s*(严重|高|中|低)\s*\|/gm)) sevCount[normSev(m[1])]++;
  total = sevCount.Critical + sevCount.High + sevCount.Medium + sevCount.Low;
}
const qWeight = { Critical: 4, High: 3, Medium: 2, Low: 1 };
const qualityScore = Object.entries(sevCount).reduce((t, [k, v]) => t + qWeight[k] * v, 0);
const dualOk = total >= MIN_FINDINGS && (sevCount.Critical + sevCount.High) >= 1;

// ── ⑤ 提交物打包清单 ──
// 无人值守裁决模式（2026-11-19 P2）: notes「拍板记录」节 = AI 代行拍板的机器可验证据
const unattended = /##\s*拍板记录/.test(notes);
items.push(check(
  `⑤ 提交物齐全（notes + evidence + report(md/word/pdf) + 内部复现依据 + 证明 + 实验零缺口/边界态 + 装配零缺口/边界态 + 覆盖零缺口 + 双重标准达标${unattended ? " · 无人值守拍板记录✓" : ""}）`,
  findings > 0 && pocs.length > 0 && repOk && pristine && (expOk || (boundary && covOk)) && (packOk || (boundary && covOk)) && covOk && dualOk,
  "全部 ✅ 后即可按赛事要求提交"
));
items.push(check(
  `⑥ 质量×严重度标准（共 ${total} 条: Critical×${sevCount.Critical} High×${sevCount.High} Medium×${sevCount.Medium} Low×${sevCount.Low} · 质量分 ${qualityScore} · 门槛 --min ${MIN_FINDINGS}）`,
  dualOk,
  dualOk ? "严重/高保底，质量导向达标（数量门槛可调，宁缺毋滥）" : `需 ≥${MIN_FINDINGS} 条且至少 1 条 Critical/High：用 multi-pass.mjs 多镜头深挖高危害洞，勿以低危凑数`
));

console.log("═".repeat(58));
console.log("  赛事交付物核对（对应赛制: 发现/复现/writeup/零改动/实验结果/数量×严重度）");
console.log("═".repeat(58));
let pass = 0;
for (const it of items) {
  console.log(`  ${it.ok ? "[✅]" : "[❌]"} ${it.label}`);
  if (!it.ok) console.log(`        → 补齐: ${it.hint}`);
  if (it.ok) pass++;
}
// N6 默认三格式提示（非硬门）: md 为单源装配, word/pdf 由 docx-editor-cn 转换
const docxN = list("report").filter((f) => f.endsWith(".docx")).length;
const pdfN = list("report").filter((f) => f.endsWith(".pdf")).length;
console.log(`  ℹ 默认交付三格式: md ${reports.length} · word ${docxN} · pdf ${pdfN}${docxN && pdfN ? " ✔" : " —— word/pdf 待转换: node ~/.zcode/skills/docx-editor-cn/scripts/new_doc.js report/writeup-draft.md report/writeup.docx --pdf"}`);
console.log(`\n  ${pass}/${items.length} 项就绪${pass === items.length ? " —— 可以提交 🏁" : " —— 按提示补齐后复核"}`);
process.exit(pass === items.length ? 0 : 1);
