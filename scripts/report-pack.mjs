#!/usr/bin/env node
// report-pack.mjs — 报告装配核对器 + report-draft.md 骨架生成（报告收尾闭环, 与 deliverables-check 互补）
// 用法: node report-pack.mjs <工作区> [--target <目标目录>] [--strict] [--writeup] [--pics]
//       node report-pack.mjs <工作区> --contest --target-name "XX" --team T001 --unit "XX单位"（委托 report-contest.mjs 生成 6 章 docx）
// --writeup（2026-11-18 改进 P0/N1）: 单源装配赛制 writeup 骨架 report/writeup-draft.md——
//   核心三信息点（根因调用链 hop 待填 / PoC 自动渲染 curl / 危害证明自动挂证据图）；
//   不重述题目信息、无封面摘要块、审计型无 Flag 节、校准等补充分析不入默认报告（可选模块池注释保留）；
//   证据 png 自动拷贝 report/writeup-assets/（报告只装配既有证据, 不重审）；
//   pics/<靶名>/ 仅 --pics 显式索取才拷贝（N6 · 2026-11-19: 默认交付仅 evidence/ + md/word/pdf, poc 不进交付）。
// 核对链（对照 report-template 各节）:
//   1 发现表完整性: notes.md「## 发现」表格逐行 → 编号/标题/位置(file:line)/等级/证据等级/状态
//   2 证据闭环: evidence/F-XX/** 目录取证（request/response/png 计数）; poc/ 按 F-XX 边界匹配
//   2.5 实验结果: experiment-results.json（impact-check 产物）逐发现核对"影响成立", 未成立亮缺口
//   3 零改动证明: pristine-manifest.json 存在 + 给定 --target 时跑 pristine-check --verify
//   4 报告骨架: 按 report-template §0~§5（含 §3.5 实验结果）生成 report-draft.md, 缺口以【缺: …】标注
// 2026-11-19 借鉴 strix P0-3/P2-8/P2-9:
//   · 位置必须 file:line 形态（修"含连字符即通过"漏洞）; 给 --target 时核验源码文件真实存在
//   · poc 匹配改编号边界（F-1 不再误匹配 F-10）; png 空文件视为坏证据
//   · N4 报告=装配阶段门: .report-phase.json 记录装配起点, 此后新增证据 → 缺口（--reset-phase 显式立项）
//   · 截图拷贝失败不再静默吞掉; 缺口永远写 pack-gaps.json（deliverables-check 硬消费）
// 退出码: 0=齐全; 1=存在缺口（--strict 时）; 用法错误=2
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync, copyFileSync, mkdirSync, renameSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join, resolve, dirname, basename } from "node:path";

const SCRIPTS = dirname(resolve(process.argv[1]));
const args = process.argv.slice(2);

// 赛制模式委托：--contest → report-contest.mjs（6 章 7 字段 docx）
if (args.includes("--contest")) {
  const rest = args.filter((a) => a !== "--contest");
  const r = spawnSync(process.execPath, [join(SCRIPTS, "report-contest.mjs"), ...rest], { stdio: "inherit" });
  process.exit(r.status ?? 0);
}

const WS = resolve(args[0] || ".");
const strict = args.includes("--strict");
const tIdx = args.indexOf("--target");
const TARGET = tIdx >= 0 ? resolve(args[tIdx + 1]) : null;

// ── N4 阶段门: 报告装配起点（首次运行建立基线; 此后 evidence 新增文件 = 报告阶段重跑审计链） ──
const PHASE_PATH = join(WS, ".report-phase.json");
let phaseStart = null;
if (args.includes("--reset-phase")) {
  phaseStart = new Date().toISOString();
  writeFileSync(PHASE_PATH, JSON.stringify({ started_at: phaseStart, reset: true }, null, 2));
  console.log(`[report-pack] N4 阶段门已显式立项重置（--reset-phase）: ${phaseStart}`);
} else if (existsSync(PHASE_PATH)) {
  try { phaseStart = JSON.parse(readFileSync(PHASE_PATH, "utf8")).started_at; } catch {}
} else {
  phaseStart = new Date().toISOString();
  writeFileSync(PHASE_PATH, JSON.stringify({ started_at: phaseStart }, null, 2));
}
const phaseMs = phaseStart ? Date.parse(phaseStart) : NaN;

const read = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
const exists = existsSync;

// 1. 发现表解析
const notes = read(join(WS, "notes.md"));
const findingRows = notes.split("\n").filter((l) => /^\|\s*F-\d+/i.test(l) && !/^\|\s*编号/.test(l));
const findings = findingRows.map((l) => {
  const c = l.split("|").map((x) => x.trim());
  return { id: (c[1] || "?").toUpperCase(), title: c[2] || "", location: c[3] || "", severity: c[4] || "", evidence_tier: c[5] || "", status: c[6] || "" };
});

// 2. 证据闭环
const evBase = join(WS, "evidence");
const evDirs = exists(evBase) ? readdirSync(evBase).filter((d) => { try { return statSync(join(evBase, d)).isDirectory(); } catch { return false; } }) : [];
const evKind = (files) => files.filter((f) => f.endsWith(".png")).length ? ["png"] : [].concat(files.some((f) => f.endsWith("request.txt")) ? ["request"] : [], files.some((f) => f.endsWith("response.txt")) ? ["response"] : [], files.some((f) => f.includes("SUMMARY")) ? ["summary"] : []);
const evSummary = (id) => {
  const d = join(evBase, id);
  if (!exists(d)) return { n: 0, kind: [] };
  const files = readdirSync(d);
  // --repeat 稳定性连测: 请求响应在 runK/ 子目录——取最新一轮计数（顶层只有 STABILITY.md 时）
  const runs = files.filter((f) => /^run\d+$/.test(f)).sort((a, b) => parseInt(b.slice(3)) - parseInt(a.slice(3)));
  if (runs.length && !files.some((f) => f.endsWith("request.txt") || f.endsWith(".png"))) {
    const rf = readdirSync(join(d, runs[0]));
    return { n: rf.length, kind: evKind(rf) };
  }
  return { n: files.length, kind: evKind(files) };
};
const pocFiles = exists(join(WS, "poc")) ? readdirSync(join(WS, "poc")) : [];
// poc 编号边界匹配（修 includes 子串: F-1 不再误匹配 F-10/F-11）
const pocMatch = (fid) => {
  const re = new RegExp(`(^|[^A-Z0-9])${fid.toUpperCase()}([^0-9]|$)`);
  return pocFiles.filter((p) => re.test(p.toUpperCase()));
};
// 证据文件全路径（顶层 + runK/）——N4 阶段门与完整性核验用
const evFiles = (id) => {
  const d = join(evBase, id);
  if (!exists(d)) return [];
  const out = [];
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    try {
      if (statSync(p).isDirectory() && /^run\d+$/.test(f)) { for (const g of readdirSync(p)) out.push(join(p, g)); }
      else out.push(p);
    } catch {}
  }
  return out;
};

// 2.5 实验结果（Step 5.5 · impact-check 产物）
let expResults = null;
try { expResults = JSON.parse(read(join(WS, "experiment-results.json"))); } catch {}
const expById = {};
if (expResults && Array.isArray(expResults.findings)) for (const r of expResults.findings) expById[String(r.id).toUpperCase()] = r;

// 3. 零改动证明
let pristine = { checked: false, ok: null, output: "" };
if (exists(join(WS, "pristine-manifest.json"))) {
  if (TARGET && exists(TARGET)) {
    const r = spawnSync(process.execPath, [join(SCRIPTS, "pristine-check.mjs"), TARGET, "--verify", join(WS, "pristine-manifest.json")], { encoding: "utf8", timeout: 60000 });
    pristine.checked = true;
    if (r.status === 0) {
      pristine.ok = true;
      pristine.output = (r.stdout || r.stderr || "").trim().slice(0, 400);
    } else if (r.signal != null || r.status == null) {
      // 诚实性（2026-11-19 P0）: 大靶 verify 超 60s cap 被杀 ≠ 校验失败（DocumentServer 假✗事故回灌）
      // 消费工作区缓存校验结论（pristine-verify.txt，手动/后台无超时跑出的 exit 0 记录）
      const cache = read(join(WS, "pristine-verify.txt"));
      if (cache.includes("[✔]") && cache.includes("一致")) {
        pristine.ok = true;
        pristine.output = "（内置 verify 超时；消费缓存校验结论）" + cache.split("\n").find((l) => l.includes("[✔]")) || "";
      } else {
        pristine.ok = null;
        pristine.output = "内置 verify 超时且无缓存结论——需手动/后台无超时重跑 pristine-check --verify（超时≠失败）";
      }
    } else {
      pristine.ok = false;
      pristine.output = (r.stdout || r.stderr || "").trim().slice(0, 400);
    }
  } else if (!TARGET) pristine.output = "（未给 --target，跳过动态校验；清单存在）";
}

// 4. 缺口清单
const gaps = [];
const checks = [];
for (const f of findings) {
  const ev = evSummary(f.id);
  const row = [];
  // 位置必须 file:line 形态（修"含连字符即通过"）; 给 --target 时核验文件真实存在（借鉴 strix exchange-id 实测核验）
  const locM = f.location.match(/([\w./-]+):(\d+)/);
  if (!locM) row.push("位置缺 file:line（须可点开核对, 不接受纯描述）");
  else if (TARGET && !existsSync(join(TARGET, locM[1]))) row.push(`位置文件不存在: ${locM[1]}（相对 --target 核验失败）`);
  if (!f.evidence_tier || f.evidence_tier === "-") row.push("证据等级未标注(Tier1/2/3)");
  if (ev.n === 0) row.push("evidence/ 无该发现证据");
  else {
    if (!ev.kind.includes("request") && !ev.kind.includes("png")) row.push("缺请求证据(request.txt/png)");
    if (f.evidence_tier.startsWith("Tier 3") && ev.n < 2) row.push("Tier3 声明但证据文件<2");
    // 证据完整性: png 空文件 = 坏证据; N4 阶段门: 装配起点后新增证据 = 报告阶段重跑审计链
    for (const p of evFiles(f.id)) {
      try {
        const st = statSync(p);
        if (p.endsWith(".png") && st.size === 0) row.push(`坏证据(空 png): ${basename(p)}`);
        if (Number.isFinite(phaseMs) && st.mtimeMs > phaseMs + 2000) row.push(`N4 报告阶段新增证据: ${basename(p)}（mtime 晚于装配起点; 报告只装配既有证据, 补实验先 --reset-phase 显式立项）`);
      } catch {}
    }
  }
  if (!pocMatch(f.id).length) row.push("poc/ 无内部复现依据（steps.json/脚本, 仅走通逻辑即可, 不进交付）");
  const exp = expById[f.id];
  if (!expResults) row.push("实验结果未核对（跑 impact-check.mjs 生成 EXPERIMENT.md）");
  else if (!exp) row.push("实验结果缺该发现（重跑 impact-check.mjs）");
  else if (exp.verdict !== "影响成立" || (exp.gaps || []).length) row.push(`实验结果: ${exp.verdict}${(exp.gaps || []).length ? "（有缺口）" : ""}——降级或补实验, 勿按声称等级写报告`);
  if (row.length) gaps.push(`${f.id}: ${row.join("; ")}`);
  checks.push({ id: f.id, title: f.title, ok: row.length === 0, issues: row.join("; "), ev: ev.n });
}
if (!findings.length) gaps.push("notes.md 发现表为空——确认后先填 findings 再跑本工具");
if (pristine.checked && pristine.ok === false) gaps.push(`零改动证明失败: ${pristine.output}`);
if (!exists(join(WS, "pristine-manifest.json"))) gaps.push("缺 pristine-manifest.json（开审未建零改动基线）");

// 5. report-draft.md 骨架
const esc = (s) => String(s).replace(/\|/g, "\\|");
const D = [];
D.push(`# <项目名> <版本> 白盒安全审计报告（骨架——由 report-pack 自动生成）`);
D.push("");
D.push(`> 检查时间: ${new Date().toISOString().slice(0, 19)} · 工作区: ${WS.replace(/\\/g, "/")}`);
D.push("");
D.push("## 0. AI 方法论（赛制考评项）");
D.push("");
D.push("【缺: 填写 AI 辅助链路、关键提示词（prompt-library）、每洞双链验证机制、效率数据】");
D.push("");
D.push("## 1. 报告头");
D.push("");
D.push(`- 审计对象: ${TARGET ? TARGET.replace(/\\/g, "/") : "【缺: --target 未给】"}`);
D.push("- 审计人 / 日期 / 环境说明: 【缺: 补填】");
D.push("");
D.push("## 2. 执行摘要（风险矩阵）");
D.push("");
D.push("| 编号 | 标题 | 类型 | 位置 | 等级 | 状态 | 证据闭环 |");
D.push("|---|---|---|---|---|---|---|");
for (const f of findings) {
  const ev = evSummary(f.id);
  D.push(`| ${esc(f.id)} | ${esc(f.title)} | 【补 CWE】 | ${esc(f.location)} | ${esc(f.severity)} | ${esc(f.status)} | evidence ${ev.n} 文件${ev.n === 0 ? " 【缺】" : ""} |`);
}
D.push("");
D.push("## 3. 漏洞详情");
D.push("");
for (const f of findings) {
  D.push(`### ${f.id} ${f.title}（${f.evidence_tier || "【补:证据等级】"}）`);
  D.push("");
  D.push(`- 类型: 【补 CWE 与名称】 · 等级: ${f.severity} · 位置: \`${f.location}\``);
  D.push("- 描述与根因: 【补: 引用关键代码 3~8 行】");
  D.push("- 可达性与前置条件: 【补】");
  const ev = evSummary(f.id);
  const stab = exists(join(evBase, f.id, "STABILITY.md"));
  D.push(`- 复现步骤与证据: ${ev.n ? (stab ? `见 \`evidence/${f.id}/STABILITY.md\` + 最新轮 runK/SUMMARY.md（稳定性连测, 可直接粘贴）` : `见 \`evidence/${f.id}/SUMMARY.md\`（可直接粘贴）`) : "【缺: 用 repro-runner.mjs 采集】"}`);
  D.push(`- PoC: ${pocMatch(f.id).length ? `\`poc/\` 内 ${pocMatch(f.id).join(", ")}` : "【缺: poc/ 无可重放脚本】"}`);
  const exp = expById[f.id];
  D.push(`- 实验结果: ${exp ? `${exp.verdict}${exp.verdict === "影响成立" ? "（断言明细见 EXPERIMENT.md）" : " 【降级或补实验】"}` : "【缺: 跑 impact-check.mjs】"}`);
  D.push("- 影响 / 修复建议: 【补】");
  D.push("");
}
D.push("## 3.5 实验结果（影响有效性验证 · Step 5.5）");
D.push("");
if (exists(join(WS, "EXPERIMENT.md"))) {
  D.push("> 以下整段来自 impact-check 生成的 EXPERIMENT.md:");
  D.push("");
  D.push(read(join(WS, "EXPERIMENT.md")));
} else {
  D.push("【缺: 跑 node scripts/impact-check.mjs <工作区> 生成 EXPERIMENT.md（攻击/对照组断言 + 等级核对）】");
}
D.push("");
D.push("## 4. 组合利用链 【缺若无】");
D.push("");
D.push("## 5. 总体修复优先级 P0/P1/P2 【补】");
D.push("");
writeFileSync(join(WS, "report-draft.md"), D.join("\n"));

// 5.5 --writeup 单源装配（核心三信息点制 · N1-N6 · 2026-11-19 修订: 默认交付 evidence/ + md/word/pdf 三格式）
// 默认交付 writeup-draft.md（无元信息/指针块、无 Flag、无校准；开篇即核心三信息点；必要截图已插入），
// word/pdf 由同一 writeup 经 docx-editor-cn 转换（默认齐出）；--html 为版式路线备选管线源。
// 必要截图 = 视觉类全部 / 其余 1 张决定性瞬间。poc 仅内部复现依据不进交付; pics/ 仅 --pics 显式索取。
if (args.includes("--writeup")) {
  const rdir = join(WS, "report"); mkdirSync(rdir, { recursive: true });
  const adir = join(rdir, "writeup-assets"); mkdirSync(adir, { recursive: true });
  const picsName = TARGET ? basename(TARGET) : basename(WS);
  const wantPics = args.includes("--pics"); // N6: pics/ 赛制目录仅显式索取才建
  const pdir = wantPics ? join(WS, "pics", picsName) : null;
  if (pdir) mkdirSync(pdir, { recursive: true });
  const curlOf = (s) => {
    if (s.type === "tcp" || s.type === "smtp") return `# ${s.type} 步骤: 见 poc/ steps.json（repro-runner 重放）`;
    const h = Object.entries(s.headers || {}).map(([k, v]) => ` -H '${k}: ${v}'`).join("");
    const d = s.body != null ? ` --data '${String(s.body).replace(/'/g, "'\\''")}'` : "";
    const m = (s.method || "GET").toUpperCase();
    return `curl -i${m === "GET" ? "" : " -X " + m}${h}${d} '${s.url}'`;
  };
  const VISUAL_RE = /xss|弹窗|渲染|前端|界面|页面|显示|劫持|钓鱼|ui|截图/i;
  // ── N9 机器门 helper（2026-11-22 Fix2/Fix4，与 impact-check 同口径）──
  // 编辑器输出文件视图（VS Code/Notepad 显示 .txt/.log 输出）≠ 工具运行画面
  const editorOutputView = (pngPath) => {
    try {
      const prov = JSON.parse(readFileSync(pngPath + ".json", "utf8"));
      const tool = String(prov.tool || "").toLowerCase();
      const title = String(prov.window_title || "");
      const isEditor = /code|notepad|visual studio/.test(tool) || /- (visual studio code|notepad)\s*$/i.test(title);
      const isOutputFile = /\.(txt|log|md|out|text)\b/i.test(title);
      return isEditor && isOutputFile;
    } catch { return false; }
  };
  const validLabUnavailable = () => {
    try { const lab = JSON.parse(readFileSync(join(WS, "lab-unavailable.json"), "utf8")); return !!(lab && lab.reason && lab.probe && lab.probed_at); }
    catch { return false; }
  };
  const labWaived = validLabUnavailable();
  const secs = [];
  for (const f of findings) {
    const exp = expById[f.id];
    const visual = VISUAL_RE.test(`${f.title} ${exp && exp.claim ? exp.claim.impact : ""}`);
    const d = join(evBase, f.id);
    let pngs = [];
    if (exists(d)) {
      pngs = readdirSync(d).filter((x) => x.endsWith(".png")).map((x) => [join(d, x), x]);
      for (const rd of readdirSync(d).filter((x) => /^run\d+$/.test(x))) { try { for (const x of readdirSync(join(d, rd))) if (x.endsWith(".png")) pngs.push([join(d, rd, x), `${rd}-${x}`]); } catch {} }
    }
    // 证据真实性核验（N10 · 2026-11-19）: 每张截图须有 provenance 侧车(.png.json)证明来自真实屏幕 capture；
    // 无侧车 → 来源待核（严禁合成/自生成图充当证据, deployed-tools §八）。浏览器 tab.screenshot 也须补侧车或 notes 溯源。
    const noProv = pngs.filter(([p]) => !exists(p + ".json")).map(([, n]) => n);
    if (noProv.length) gaps.push(`${f.id}: ${noProv.length} 张截图缺 provenance 侧车（${noProv.slice(0, 3).join(", ")}${noProv.length > 3 ? "…" : ""}）——须核为真实工具/源码屏幕 capture，严禁合成图（deployed-tools §八）`);
    // 截图分类（2026-11-19 N7-N9；2026-11-22 Fix2 验画面内容）:
    //   src=源码调用链截图→根因节; tool=真实工具运行截图→危害证明节; rest=决定性瞬间/补充
    //   Fix2: tool 命名但 provenance 实为编辑器输出文件视图 → 归 rest（补充），不算工具运行截图
    const isSrc = (n) => /src|source|chain/i.test(n);
    const isToolName = (n) => /tool|burp|sqlmap|swaks|shell|soffice|repeater|history/i.test(n);
    const srcP = pngs.filter(([, n]) => isSrc(n));
    const toolP = pngs.filter(([p, n]) => isToolName(n) && !isSrc(n) && !editorOutputView(p));
    const editorViewP = pngs.filter(([p, n]) => isToolName(n) && !isSrc(n) && editorOutputView(p));
    const restP = pngs.filter(([p, n]) => !isSrc(n) && (!isToolName(n) || editorOutputView(p)));
    if (editorViewP.length) console.log(`[report-pack] ℹ ${f.id}: ${editorViewP.length} 张 tool 命名截图实为编辑器输出文件视图，已归补充证据（非工具运行画面，N9）`);
    const figs = [];
    const pushFig = ([src, name], kind) => {
      const an = `${f.id}-${name}`;
      // 拷贝失败不再静默（借鉴 strix: 产物失败不静默断裂图片链接）
      try { copyFileSync(src, join(adir, an)); if (pdir) copyFileSync(src, join(pdir, an)); }
      catch (e) { gaps.push(`${f.id}: 截图拷贝失败 ${name}（${e.message}）——报告图片链接将断裂`); }
      figs.push({ an, name, kind });
    };
    for (const pn of srcP) pushFig(pn, "src");
    for (const pn of toolP) pushFig(pn, "tool");
    for (const pn of (visual ? restP : restP.slice(0, 1))) pushFig(pn, "rest");
    const sf = pocMatch(f.id).find((p) => p.endsWith(".json"));
    let poc = [];
    if (sf) { try { poc = (JSON.parse(read(join(WS, "poc", sf))).steps || []).map(curlOf); } catch { poc = [`# poc/${sf} 解析失败`]; } }
    secs.push({ f, exp, figs, poc, sf, toolCount: toolP.length });
  }
  // ── 默认交付: MD（N6）──
  const M = [];
  M.push(`# ${picsName} 白盒审计 writeup`);
  M.push("");
  for (const s of secs) {
    M.push(`## ${s.f.id} ${s.f.title}（${s.f.severity}）`);
    M.push("");
    M.push(`### 根因分析（调用链逐 hop）`);
    M.push("");
    M.push(`位置: \`${s.f.location}\``);
    M.push("");
    M.push(`| hop | 函数 @ file:line | 代码摘录 | 守卫/bypass 判定 |`);
    M.push(`|---|---|---|---|`);
    M.push(`| 1 入口 | 【填】 | 【填 3~8 行】 | 【外部可控点】 |`);
    M.push(`| 2..n 中间 | 【逐函数填】 | 【填】 | 【校验可绕?】 |`);
    M.push(`| n+1 sink | 【填】 | 【填】 | 【剩余自由度】 |`);
    M.push("");
    for (const g of s.figs.filter((x) => x.kind === "src")) M.push(`![${s.f.id} 源码调用链 ${g.name}](writeup-assets/${g.an})`);
    if (!s.figs.some((x) => x.kind === "src")) M.push(`【缺: 源码调用链截图 NN-src-chain.png（关键源码截屏看出调用链, recipe 见 deployed-tools §八）】`);
    M.push("");
    M.push(`### PoC（可重放）`);
    M.push("");
    M.push("```bash");
    M.push(...(s.poc.length ? s.poc : [`# 缺: poc/ 无 ${s.f.id} steps.json`]));
    M.push("```");
    if (s.sf) M.push(`机器重放: \`node scripts/repro-runner.mjs poc/${s.sf} --out evidence --repeat 3\`（采集前先 steps-lint）`);
    M.push("");
    M.push(`### 危害证明（实害证据 · 复现当下取证）`);
    M.push("");
    if (s.exp) M.push(`实验判定: ${s.exp.verdict}；攻击组断言: ${(s.exp.asserts || []).filter((a) => a.group === "attack").map((a) => a.desc).join("；") || "【缺】"}`);
    // N9 机器门（Fix2）: High/Critical 危害证明须 ≥1 张真实工具运行截图（kind=tool，已剔除编辑器输出视图）
    const needTool = /critical|high/i.test(s.f.severity || "") && !labWaived;
    if (needTool && !s.figs.some((x) => x.kind === "tool")) {
      M.push(`【缺: 真实工具运行截图（N9）——High/Critical 危害证明须工具运行画面（mintty 终端/Burp/sqlmap，deployed-tools §三），编辑器输出文件视图不算】`);
      gaps.push(`${s.f.id}: 缺真实工具运行截图（N9）——High/Critical 危害证明须 ≥1 张工具运行画面（非编辑器输出文件视图）；无靶场须 lab-unavailable.json 含 probe 探针证据`);
    } else if (!s.figs.some((x) => x.kind !== "src")) M.push(`【缺: 实害像素/工具实验截图——优先 among-skills 工具证明, 确认即取证, 报告阶段不重审补截】`);
    for (const g of s.figs.filter((x) => x.kind !== "src")) M.push(`![${s.f.id} 证据 ${g.name}](writeup-assets/${g.an})`);
    M.push("");
    M.push(`### 修复建议`);
    M.push("");
    M.push(`【一句话级】`);
    M.push("");
  }
  writeFileSync(join(rdir, "writeup-draft.md"), M.join("\n"));
  console.log(`  → report/writeup-draft.md 默认交付（核心三节 + ${secs.length} 洞 PoC + 必要截图 ${secs.reduce((t, s) => t + s.figs.length, 0)} 张已插入${wantPics ? `; pics/${picsName}/ 已拷贝` : ""}）`);
  console.log(`  → word/pdf 默认三格式齐出（N6）: node ~/.zcode/skills/docx-editor-cn/scripts/new_doc.js report/writeup-draft.md report/writeup.docx --pdf`);
  // ── --html: 版式路线备选 PDF 管线源（N6: 默认走 docx-editor-cn, HTML 版式重者用此路线）──
  if (args.includes("--html")) {
    const escH = (t) => String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;");
    const W = [];
    W.push(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>${picsName} 审计 writeup</title>`);
    W.push(`<style>@page{size:A4;margin:16mm 15mm}body{font-family:"Segoe UI","Microsoft YaHei",sans-serif;font-size:10.5pt;line-height:1.6;color:#1f2937}h2{font-size:14pt;color:#1e3a5f;border-bottom:1pt solid #1e3a5f;break-after:avoid}h3{font-size:11.5pt;color:#1e3a5f;break-after:avoid}pre{background:#f5f7fa;border-left:2.5pt solid #1e3a5f;padding:2.5mm 3mm;font-family:Consolas,monospace;font-size:8.2pt;white-space:pre-wrap;word-break:break-all;break-inside:avoid}table{width:100%;border-collapse:collapse;font-size:8.8pt}th,td{border:.5pt solid #cbd5e1;padding:1.6mm 2mm;text-align:left;vertical-align:top}th{background:#eef2f7}figure{display:block;width:100%;margin:4mm auto;break-inside:avoid}figure img{width:100%;border:.5pt solid #d1d5db}figcaption{font-size:8.5pt;color:#6b7280;text-align:center}</style></head><body>`);
    W.push(`<h1>${picsName} 白盒审计 writeup</h1>`);
    for (const s of secs) {
      W.push(`<h2>${s.f.id} ${escH(s.f.title)}（${s.f.severity}）</h2>`);
      W.push(`<h3>根因分析（调用链逐 hop）</h3><p>位置: <code>${escH(s.f.location)}</code>。【填 hop 表: 入口→逐中间函数→sink, 每 hop 代码摘录+守卫判定】</p>`);
      for (const g of s.figs.filter((x) => x.kind === "src")) W.push(`<figure><img src="writeup-assets/${g.an}" alt="${s.f.id} 源码调用链"><figcaption>${s.f.id} 源码调用链: ${g.name}</figcaption></figure>`);
      W.push(`<h3>PoC（可重放）</h3><pre>${escH(s.poc.join("\n") || "# 缺 poc/")}</pre>`);
      W.push(`<h3>危害证明（实害证据 · among-skills 工具实验优先）</h3>`);
      if (s.exp) W.push(`<p>实验判定: ${escH(s.exp.verdict)}</p>`);
      for (const g of s.figs.filter((x) => x.kind !== "src")) W.push(`<figure><img src="writeup-assets/${g.an}" alt="${s.f.id} 证据"><figcaption>${s.f.id} 证据: ${g.name}（原件 evidence/${s.f.id}/）</figcaption></figure>`);
      if (!s.figs.some((x) => x.kind !== "src")) W.push(`<p>【缺: 实害证据/工具实验截图】</p>`);
      W.push(`<h3>修复建议</h3><p>【一句话级】</p>`);
    }
    W.push(`</body></html>`);
    writeFileSync(join(rdir, "writeup-draft.html"), W.join("\n"));
    console.log(`  → report/writeup-draft.html 按需 PDF 源已生成（--html）`);
  }
}

// 6. 输出 + 机器可读缺口（deliverables-check 硬消费——硬门不再依赖是否记得带 --strict）
const total = findings.length;
const okCount = checks.filter((c) => c.ok).length;
const gapsTmp = join(WS, "pack-gaps.json.tmp");
writeFileSync(gapsTmp, JSON.stringify({ generated: new Date().toISOString(), phase_started_at: phaseStart, gaps, checks }, null, 2));
renameSync(gapsTmp, join(WS, "pack-gaps.json"));
console.log(`[report-pack] 发现 ${total} 条 · 证据闭环 ${okCount}/${total}${total === 0 ? "（发现表为空）" : ""}`);
for (const g of gaps) console.log(`  ✗ ${g}`);
console.log(`  → report-draft.md + pack-gaps.json 已生成 · pristine: ${pristine.checked ? (pristine.ok ? "✓ 一致" : "✗ 失败") : (pristine.output || "未校验")}`);
if (strict && gaps.length) process.exit(1);