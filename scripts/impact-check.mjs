#!/usr/bin/env node
// impact-check.mjs — 实验结果核对器（Step 5.5 落地 · 零依赖 Node ≥18 · 只写工作区）
// 回答的问题: 复现成功 ≠ 影响成立——实验是否真的证明了「声称等级 + 声称影响」?
// 用法: node impact-check.mjs <工作区> [--strict]
// 输入契约:
//   1 发现表: findings.json（[{id,title,severity,...}]）优先, notes.md「| F-XX |」表兜底
//   2 实验计划: poc/ 或 experiment/ 下 *.json（repro-runner steps 契约 + 两个新字段）:
//     "claim":  {"severity":"Critical","preconditions":"未授权","impact":"读取任意文件内容"}
//     "assert": [{"id":"A1","group":"attack","desc":"读到靶文件内容","step":"攻击-读文件",
//                 "expect_body":"IMPACT-CANARY-7f3a"},
//                {"id":"B1","group":"baseline","desc":"正常请求无泄露","step":"基线-读自身",
//                 "expect_not_body":"IMPACT-CANARY-7f3a"}]
//     group: attack=攻击组(影响必须出现) / baseline|negative=对照组(影响必须不出现)
//     step: 步骤名或 1 起始序号; 断言字段与 repro-runner 的 expect_body/expect_not_body/expect_status 对应
//   3 实验记录: evidence/F-XX/SUMMARY.md（或 --repeat 的 runK/SUMMARY.md, 取最大轮次）
//   4 截图: evidence/F-XX/**.png（含 runK/）——视觉类影响(XSS/渲染/界面)必须有像素截图;
//     N9 机器门（2026-11-22）: High/Critical 危害证明须 ≥1 张真实工具运行截图（tool-* 命名 +
//     provenance 非编辑器输出文件视图），非视觉类不豁免（对齐散文"危害证明无豁免"）;
//     逃生舱: lab-unavailable.json 须含 reason+probe+probed_at 探针证据方可豁免（Fix 4）;
//     其余每洞建议 1 张"决定性瞬间"(攻击组影响成立时刻/canary 命中/基线攻击对比)
// 判定规则:
//   - 影响成立 = 全部 attack 断言 ✓ 且全部 baseline 断言 ✓（两组缺一不可）
//   - Critical/High 必须有内容级断言(expect_body/expect_not_body)——仅状态码不足以定级
//   - 视觉类影响缺像素截图 → 证据不足（文本断言承载不了"弹窗/渲染/越权界面"类声称）
//   - claim.severity 与发现表等级不一致 → 亮出拍板（降级或补实验, 不许报告带病定级）
//   - 定级偏差（2026-11-19 P0-4）: severity-calc.json 加权计算等级 vs 发现表声明 → 拍板缺口
//     （借鉴 strix: 分数由指标计算不许自报; 计算只是初判, 最终以实验证据为准）
// 产物: EXPERIMENT.md（实验结果表, 可整段进报告 §3.5）+ experiment-results.json（供 report-pack 消费）
// 退出码: 0=无缺口; 1=有缺口(--strict 时); 用法错误=2
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const WS = resolve(args[0] || ".");
if (!args[0] || !existsSync(WS)) { console.error("用法: node impact-check.mjs <工作区> [--strict]"); process.exit(2); }
const strict = args.includes("--strict");
const read = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
const SEV_ZH = { "严重": "Critical", "危急": "Critical", "高": "High", "高危": "High", "中": "Medium", "中危": "Medium", "低": "Low", "低危": "Low" };
const normSev = (s) => { s = String(s || "").trim(); if (SEV_ZH[s]) return SEV_ZH[s]; const c = s.charAt(0).toUpperCase() + s.slice(1).toLowerCase(); return ["Critical", "High", "Medium", "Low"].includes(c) ? c : ""; };

// ── 赛制模式（A9 · 2026-12-01）: --contest 时证据形态改为"录屏 + 公开性 + CVSS"，N9 工具截图门跳过 ──
const CONTEST = process.argv.includes("--contest");
const VIDEO_OF = (() => {
  try {
    const j = JSON.parse(read(join(WS, "findings.json")));
    const arr = Array.isArray(j) ? j : (j.findings || []);
    return new Map(arr.map((f) => [String(f.id || "").toUpperCase(), String(f?.video?.path || "")]));
  } catch { return new Map(); }
})();


// 赛制档：录屏文件存在性（相对工作区或其上级成果包）
function videoExists(ws, rel) {
  if (!rel) return false;
  const cands = [join(ws, rel), join(ws, "..", rel), join(process.cwd(), rel)];
  return cands.some((p) => existsSync(p));
}

// ── 1. 发现表 ──
let findings = [];
try {
  const j = JSON.parse(read(join(WS, "findings.json")));
  if (Array.isArray(j)) findings = j.map((f) => ({ id: String(f.id || "").toUpperCase(), title: f.title || "", severity: normSev(f.severity), severity_hardened: normSev(f.severity_hardened) || null, preconditions: f.preconditions || null, metrics_note: f.metrics_note || null }));
} catch {}
if (!findings.length) {
  for (const l of read(join(WS, "notes.md")).split("\n")) {
    if (!/^\|\s*F-\d+/i.test(l)) continue;
    const c = l.split("|").map((x) => x.trim());
    findings.push({ id: (c[1] || "").toUpperCase(), title: c[2] || "", severity: normSev(c[4]) });
  }
}

// ── 1.5 加权定级计算值（severity-calc.mjs 产物, 借鉴 strix: 分数由指标计算不许自报 · P0-4） ──
const calcById = {};
try {
  const sc = JSON.parse(read(join(WS, "severity-calc.json")));
  if (sc && Array.isArray(sc.findings)) for (const r of sc.findings) if (r.tier) calcById[String(r.id).toUpperCase()] = r;
} catch {}

// ── 2. 实验计划（poc/ 与 experiment/ 下含 finding+steps 的 JSON）──
const specs = [];
for (const d of ["poc", "experiment"]) {
  const base = join(WS, d);
  if (!existsSync(base)) continue;
  for (const f of readdirSync(base)) {
    if (!f.endsWith(".json")) continue;
    try {
      const s = JSON.parse(read(join(base, f)));
      if (s && s.finding && Array.isArray(s.steps)) specs.push({ file: join(d, f), spec: s });
    } catch {}
  }
}
// ── 3. 证据判定解析（repro-runner SUMMARY.md 的 ✓/✗）──
// 注意: SUMMARY 标题保留原始步骤名（含中文）——按序号+原名精确匹配, 不做字符归一化（中文会被折叠成同名）
function evidenceVerdicts(fid) {
  const dir = join(WS, "evidence", fid);
  if (!existsSync(dir)) return null;
  let sumPath = join(dir, "SUMMARY.md");
  const runs = readdirSync(dir).filter((f) => /^run\d+$/.test(f)).sort((a, b) => parseInt(b.slice(3)) - parseInt(a.slice(3)));
  if (runs.length && existsSync(join(dir, runs[0], "SUMMARY.md"))) sumPath = join(dir, runs[0], "SUMMARY.md");
  const text = read(sumPath);
  if (!text) return null;
  // 截图取证: 顶层 + runK/ 内全部 png（相对 evidence/F-XX 路径）
  const shots = readdirSync(dir).filter((f) => f.endsWith(".png"));
  for (const rd of runs) { try { for (const f of readdirSync(join(dir, rd))) if (f.endsWith(".png")) shots.push(`${rd}/${f}`); } catch {} }
  const map = {}; // 序号与步骤名 → ok
  let cur = null;
  for (const line of text.split("\n")) {
    const m = line.match(/^###\s+(\d+)\.\s+(.+?)\s*$/);
    if (m) { cur = { num: m[1], name: m[2].replace(/⚠ FAILED\s*$/, "").trim() }; map[cur.num] = null; map[cur.name] = null; continue; }
    if (cur && /·\s*✓/.test(line)) { map[cur.num] = true; map[cur.name] = true; cur = null; }
    else if (cur && /·\s*✗/.test(line)) { map[cur.num] = false; map[cur.name] = false; cur = null; }
  }
  return { path: sumPath.replace(/\\/g, "/"), map, shots };
}
const VISUAL_RE = /xss|弹窗|渲染|前端|界面|页面|显示|劫持|钓鱼|ui|截图/i;

// ── 截图分类与真实性 helper（N9 机器门 · 2026-11-22，与 report-pack 同口径）──
const isSrcName = (n) => /src|source|chain/i.test(n);
const isToolName = (n) => /tool|burp|sqlmap|swaks|shell|soffice|repeater|history/i.test(n);
// 编辑器输出文件视图（VS Code/Notepad 显示 .txt/.log 输出）≠ 工具运行画面；用于剔除冒充 tool 的截图
function editorOutputView(pngPath) {
  try {
    const prov = JSON.parse(readFileSync(pngPath + ".json", "utf8"));
    const tool = String(prov.tool || "").toLowerCase();
    const title = String(prov.window_title || "");
    const isEditor = /code|notepad|visual studio/.test(tool) || /- (visual studio code|notepad)\s*$/i.test(title);
    const isOutputFile = /\.(txt|log|md|out|text)\b/i.test(title);
    return isEditor && isOutputFile;
  } catch { return false; }
}
// 真实工具运行截图：tool 命名 + 非 src + 非编辑器输出文件视图
function isLiveToolShot(pngPath, name) {
  return isToolName(name) && !isSrcName(name) && !editorOutputView(pngPath);
}
// 逃生舱（Fix 4）：lab-unavailable.json 须含 reason + probe + probed_at 探针证据，缺一不可
function validLabUnavailable(ws) {
  try {
    const lab = JSON.parse(readFileSync(join(ws, "lab-unavailable.json"), "utf8"));
    return !!(lab && lab.reason && lab.probe && lab.probed_at);
  } catch { return false; }
}

// ── 4. 逐发现核对 ──
const results = [];
const gaps = [];
const scopeGaps = []; // 声称范围审计（2026-11-18 改进 P1）：证据窄于声称 → 缺口表入 EXPERIMENT.md
const SCOPE_TERMS = [
  [/主\s?UI|SPA|所有页面|任意页面/i, "主 UI/全页面渲染路径", /"url":\s*"http[^"]*:\d+\/"|主\s?UI|SPA/i, "浏览器开主 UI 导航到载荷 tiddler（1 调用+1 截图）"],
  [/UNC|NTLM|共享/i, "UNC/出网变体", /UNC|\\\\\\\\/i, "本地 SMB share canary（~3 调用）"],
  [/兄弟|前缀混淆|任意目录/i, "兄弟目录/任意写范围", /兄弟|sibling|前缀混淆/i, "pathFilters 指向兄弟前缀目录（~2 调用）"],
  [/secrets|凭证|密钥/i, "secrets 条件性泄露", /secret|SECRET|凭证|密钥/i, "预置 secrets tiddler 对照（~2 调用）"],
];
for (const f of findings) {
  if (!f.id) continue;
  const r = { id: f.id, title: f.title, severity: f.severity || "未定级", claim: null, asserts: [], verdict: "未实验", gaps: [], shots: [], toolShots: [], labWaived: false, visual: false };
  // 定级偏差: 加权计算值 vs 发现表声明（借鉴 strix: 机器 vs 人, 拍板门保留, 最终以实验证据为准）
  const calc = calcById[f.id];
  r.calc = calc || null;
  if (calc && f.severity && calc.tier !== f.severity) {
    // 拍板态（2026-11-19 P1）: findings.json metrics_note 书面理由 = 已拍板（采纳计算值或修正 metrics 的决策记录），
    // 不再重复亮缺口；无理由的偏差才阻塞（防静默定级）
    if (f.metrics_note && String(f.metrics_note).trim()) r.adjudicated = String(f.metrics_note).trim();
    else if (!CONTEST) r.gaps.push(`定级偏差: 加权计算 ${calc.tier}(score ${calc.score}) vs 发现表 ${f.severity}——拍板: 采纳计算值或修正 metrics 重跑 severity-calc, 理由写 findings.json metrics_note`);
    else r.gaps.push(`[contest] 定级口径以 CVSS 3.1 为准（cvss31.mjs 核对）；加权初判 ${calc.tier} vs 声明 ${f.severity} 仅作参考`);
  }
  const mine = specs.filter((s) => String(s.spec.finding).toUpperCase() === f.id);
  if (!mine.length) {
    r.gaps.push("无实验计划——写 poc/" + f.id + ".steps.json（claim + 攻击/对照两组 assert）");
    results.push(r); gaps.push(`${f.id}: ${r.gaps.join("; ")}`); continue;
  }
  const ev = evidenceVerdicts(f.id);
  r.shots = ev ? ev.shots : [];
  // 真实工具运行截图（N9 机器门）：tool 命名 + 非编辑器输出文件视图
  r.toolShots = ev ? ev.shots.filter((s) => isLiveToolShot(join(WS, "evidence", f.id, s), s)) : [];
  r.labWaived = validLabUnavailable(WS);
  r.visual = VISUAL_RE.test(`${f.title} ${mine.map((s) => (s.spec.claim || {}).impact || "").join(" ")}`);
  if (r.visual && ev && !r.shots.length) r.gaps.push("视觉类影响缺像素截图——浏览器自动化/scrot 采 evidence/F-XX/NN-<name>.png（local-lab §8）");
  for (const { file, spec } of mine) {
    const claim = spec.claim || null;
    r.claim = claim;
    if (!claim || !claim.impact) r.gaps.push(`${file}: 缺 claim.impact（声称影响必须写成可验证断言, 不是形容词）`);
    if (claim && claim.severity && f.severity && normSev(claim.severity) !== f.severity)
      r.gaps.push(`${file}: claim.severity=${claim.severity} 与发现表 ${f.severity} 不一致——拍板: 降级或补实验`);
    const asserts = Array.isArray(spec.assert) ? spec.assert : [];
    if (!asserts.length) r.gaps.push(`${file}: 缺 assert 断言表（复现步骤不等于影响证明）`);
    const groups = { attack: [], baseline: [] };
    for (const a of asserts) {
      const g = a.group === "attack" ? "attack" : "baseline";
      const stepIdx = typeof a.step === "number" ? a.step - 1 : spec.steps.findIndex((s) => s.name === a.step);
      const step = stepIdx >= 0 ? spec.steps[stepIdx] : null;
      const contentLevel = a.expect_body != null || a.expect_not_body != null || (step && step.type !== "http" && (a.expect != null || step.expect != null));
      const row = { id: a.id || `A${r.asserts.length + 1}`, group: g, desc: a.desc || "", step: a.step, contentLevel, ok: null, file };
      if (!step) r.gaps.push(`${file}: 断言 ${row.id} 引用了不存在的步骤「${a.step}」`);
      else if (ev) {
        const v = ev.map[String(stepIdx + 1).padStart(2, "0")] ?? ev.map[step.name];
        row.ok = v === true ? true : v === false ? false : null;
        if (row.ok === null) r.gaps.push(`${file}: 断言 ${row.id} 在证据中找不到对应步骤判定（先跑 repro-runner 采集）`);
      }
      groups[g].push(row);
      r.asserts.push(row);
    }
    if (asserts.length && !groups.attack.length) r.gaps.push(`${file}: 缺攻击组断言（影响必须出现的正向证明）`);
    if (asserts.length && !groups.baseline.length) r.gaps.push(`${file}: 缺基线/阴性对照组断言（排除正常功能/环境巧合）`);
    if (["Critical", "High"].includes(f.severity) && asserts.length && !groups.attack.some((a) => a.contentLevel))
      r.gaps.push(`${file}: ${f.severity} 级仅状态码断言不足定级——补内容级影响断言(expect_body: 真实读到的数据/命令输出/canary)`);
  }
  // 声称范围审计 + 双场景定级检查（2026-11-18 改进 P1）
  r.hardened = f.severity_hardened || null;
  const hay = JSON.stringify(mine.map((s) => s.spec.steps || [])) + JSON.stringify(mine.map((s) => s.spec.scope_verified || []));
  for (const [re, label, covRe, fix] of SCOPE_TERMS) {
    if (r.claim && re.test(r.claim.impact || "") && !covRe.test(hay)) {
      r.gaps.push(`声称范围缺口: 「${label}」证据窄于声称——闭合实验: ${fix}`);
      scopeGaps.push({ id: f.id, term: label, fix });
    }
  }
  if (r.claim && /默认|anon|未授权/i.test(r.claim.preconditions || "") && !r.hardened)
    r.gaps.push("配置依赖发现缺 severity_hardened（双场景定级: 默认 vs 加固, report-template 必填字段）");
  // 综合判定（跨多个 spec 汇总）
  const atk = r.asserts.filter((a) => a.group === "attack");
  const bas = r.asserts.filter((a) => a.group === "baseline");
  if (!ev) r.verdict = "待采集";
  else if (!atk.length || !bas.length) r.verdict = "设计不全";
  else if (atk.some((a) => a.ok === false)) r.verdict = "影响未成立";
  else if (bas.some((a) => a.ok === false)) r.verdict = "对照污染";
  else if (atk.every((a) => a.ok === true) && bas.every((a) => a.ok === true)) r.verdict = "影响成立";
  else r.verdict = "待采集";
  // N9 机器门（2026-11-22 Fix1）: High/Critical 危害证明须 ≥1 张真实工具运行截图——非视觉类不豁免，
  // 对齐散文"危害证明无豁免"。逃生舱（Fix4）: 有效 lab-unavailable（reason+probe+probed_at）方可豁免。
  if (["Critical", "High"].includes(f.severity) && ev && r.verdict === "影响成立" && !r.toolShots.length && !r.labWaived) {
    if (CONTEST) {
      // A9 赛制档：危害证据 = 验证录屏（record-video 产物），不再要求 PNG 工具截图
      const vp = VIDEO_OF.get(f.id) || "";
      if (vp && videoExists(WS, vp)) r.shots.push(`[contest] 录屏: ${vp}`);
      else r.gaps.push("缺验证录屏（赛制 N9 等价门）——High/Critical 危害证明须有 findings.video.path 且文件存在（record-video 录制后自动回写；当前: " + (vp || "未登记") + "）");
    } else {
      r.gaps.push("缺真实工具运行截图（N9）——High/Critical 危害证明须 ≥1 张工具运行画面（mintty 终端/Burp/sqlmap，deployed-tools §三）；编辑器输出文件视图不算，非视觉类不豁免；无靶场须 lab-unavailable.json 含 probe 探针证据");
    }
  }
  // 断言虽通过, 但证据强度撑不起声称等级（仅状态码/等级不一致/视觉类缺截图/缺工具运行截图/定级偏差）→ 不算影响成立
  if (r.verdict === "影响成立" && r.gaps.some((x) => /不足定级|不一致|缺像素截图|缺真实工具运行截图|定级偏差/.test(x))) r.verdict = "证据不足";
  r.evidence = ev ? ev.path : null;
  if (r.gaps.length) gaps.push(`${f.id}: ${r.gaps.join("; ")}`);
  results.push(r);
}
if (!findings.length) gaps.push("发现表为空（findings.json / notes.md）——先确认发现再跑本工具");

// ── 5. EXPERIMENT.md ──
const esc = (s) => String(s ?? "").replace(/\|/g, "\\|");
const V = { "影响成立": "✓ 影响成立", "影响未成立": "✗ 影响未成立", "对照污染": "✗ 对照污染", "证据不足": "⚠ 证据不足(撑不起声称等级)", "设计不全": "⚠ 设计不全", "待采集": "… 待采集", "未实验": "… 未实验" };
const D = [];
D.push(`# 实验结果（Step 5.5 · impact-check 自动生成）`);
D.push("");
D.push(`> 生成: ${new Date().toISOString().slice(0, 19)} · 工作区: ${WS.replace(/\\/g, "/")}`);
D.push("> 判定口径: 攻击组断言全 ✓ 且对照组断言全 ✓ = 影响成立; Critical/High 必须有内容级断言; 视觉类影响必须有像素截图; Critical/High 危害证明须 ≥1 张真实工具运行截图（N9，非视觉类不豁免，有效 lab-unavailable 探针证据除外）; 复现成功 ≠ 影响成立。");
D.push("");
D.push("| 编号 | 声称等级 | 声称影响 | 攻击组 | 对照组 | 实验结论 | 截图 | 等级核对 |");
D.push("|---|---|---|---|---|---|---|---|");
for (const r of results) {
  const atk = r.asserts.filter((a) => a.group === "attack");
  const bas = r.asserts.filter((a) => a.group === "baseline");
  const g = (arr) => arr.length ? `${arr.filter((a) => a.ok === true).length}/${arr.length} ✓` : "缺";
  const sevOk = r.gaps.some((x) => /不一致|不足定级|缺像素截图|缺真实工具运行截图|定级偏差/.test(x)) ? "⚠ 需拍板" : r.adjudicated ? "✓ 已拍板(metrics_note)" : r.verdict === "影响成立" ? "✓ 证据支撑" : "—";
  const needTool = ["Critical", "High"].includes(r.severity) && !r.labWaived;
  const shotCell = r.toolShots.length ? `${r.shots.length} 张(工具${r.toolShots.length})` : r.shots.length ? `${r.shots.length} 张(无工具运行图)` : (r.visual || needTool) ? "缺【必须】" : "无";
  D.push(`| ${esc(r.id)} | ${esc(r.severity)} | ${esc(r.claim ? r.claim.impact : "未声明")} | ${g(atk)} | ${g(bas)} | ${V[r.verdict]} | ${shotCell} | ${sevOk} |`);
}
D.push("");
for (const r of results) {
  D.push(`## ${r.id} ${r.title}`);
  D.push("");
  if (r.claim) D.push(`- 声称: ${r.claim.severity || r.severity} · 前置: ${r.claim.preconditions || "未声明"} · 影响: ${r.claim.impact || "未声明"}`);
  if (r.calc) D.push(`- 加权定级计算（severity-calc）: ${r.calc.trace}${r.calc.tier !== r.severity ? (r.adjudicated ? ` · 已拍板: ${r.adjudicated.slice(0, 80)}` : " ⚠ 与发现表偏差, 需拍板") : ""}`);
  if (r.hardened || /默认|anon|未授权/i.test((r.claim || {}).preconditions || ""))
    D.push(`- 双场景定级: 默认 ${r.severity} / 加固 ${r.hardened || "未声明（补 findings.json severity_hardened）"}`);
  if (r.asserts.length) {
    D.push("");
    D.push("| 断言 | 组 | 描述 | 步骤 | 内容级 | 结果 |");
    D.push("|---|---|---|---|---|---|");
    for (const a of r.asserts) D.push(`| ${esc(a.id)} | ${a.group === "attack" ? "攻击" : "对照"} | ${esc(a.desc)} | ${esc(a.step)} | ${a.contentLevel ? "是" : "否"} | ${a.ok === true ? "✓" : a.ok === false ? "✗" : "未采集"} |`);
  }
  D.push("");
  D.push(`- 证据: ${r.evidence ? "`" + r.evidence + "`" : "无（用 repro-runner.mjs 采集）"}`);
  D.push(`- 截图: ${r.shots.length ? r.shots.map((s) => "`" + s + "`").join("、") + (r.toolShots.length ? `（含 ${r.toolShots.length} 张真实工具运行图）` : "（⚠ 无真实工具运行图——编辑器输出文件视图不算）") : (r.visual || (["Critical", "High"].includes(r.severity) && !r.labWaived)) ? "【缺: 须真实工具运行截图（N9，mintty 终端/Burp/sqlmap，deployed-tools §三）；视觉类另须实害像素】" : "无（建议补 1 张攻击组影响成立时刻的\"决定性瞬间\"）"}`);
  const advice = r.verdict === "影响成立" ? "实验支撑声称等级与影响——可锁定定级, 本节整段进报告 §3.5。"
    : r.verdict === "影响未成立" ? "攻击组未打出声称影响——降级或换载荷补实验; 禁止按原等级写报告。"
    : r.verdict === "对照污染" ? "对照组也出现影响特征——效果可能来自正常功能/环境, 重设对照后再定级。"
    : r.verdict === "证据不足" ? "断言通过但证据强度不够（仅状态码/等级不一致/视觉类缺截图）——补内容级断言或像素截图, 或降级后重跑。"
    : r.verdict === "设计不全" ? "补齐攻击/对照两组断言后重跑。"
    : "先采集证据: node scripts/repro-runner.mjs <steps.json> --out evidence";
  D.push(`- 结论: **${V[r.verdict]}** —— ${advice}`);
  for (const gp of r.gaps) D.push(`- ⚠ ${gp}`);
  D.push("");
}
if (scopeGaps.length) {
  D.push("## 证据缺口（声称范围审计 · 证据窄于声称 · 闭合优先于新增洞）");
  D.push("");
  D.push("| 发现 | 未覆盖声称范围 | 闭合实验（成本） |");
  D.push("|---|---|---|");
  for (const g of scopeGaps) D.push(`| ${esc(g.id)} | ${esc(g.term)} | ${esc(g.fix)} |`);
  D.push("");
}
writeFileSync(join(WS, "EXPERIMENT.md"), D.join("\n"));
writeFileSync(join(WS, "experiment-results.json"), JSON.stringify({ generated: new Date().toISOString(), findings: results }, null, 2));

// ── 6. 输出 ──
const okN = results.filter((r) => r.verdict === "影响成立").length;
console.log(`[impact-check] 发现 ${results.length} 条 · 影响成立 ${okN}/${results.length}`);
for (const r of results) console.log(`  ${r.verdict === "影响成立" ? "✓" : "✗"} ${r.id} ${r.severity}: ${V[r.verdict]}${r.claim ? `（声称: ${r.claim.impact}）` : ""}`);
for (const g of gaps) console.log(`  ⚠ ${g}`);
console.log(`  → EXPERIMENT.md + experiment-results.json 已生成`);
if (strict && gaps.length) process.exit(1);