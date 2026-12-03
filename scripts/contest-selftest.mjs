#!/usr/bin/env node
// contest-selftest.mjs — 赛制产出链回归：1 条正向链 + 16 条负向用例（人为破坏 → 对应门必须红）
// 用法: node contest-selftest.mjs [--keep] [--json]
// 原理: 在临时目录自建 1 靶夹具 → contest-finalize --dry-run 正向 → 逐条破坏副本断言非零退出。
// 退出码: 0=16/16 按预期; 2=有用例未拦住; 1=环境错误

import { join, resolve } from "node:path";
import { existsSync, mkdirSync, rmSync, writeFileSync, copyFileSync, cpSync, readFileSync, renameSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { run, parseArgs, isMainModule, pythonBin } from "./contest-lib.mjs";

const HERE = dirnameSafe();
function dirnameSafe() { return fileURLToPath(new URL(".", import.meta.url)); }

const ROOT = join(process.env.TEMP || process.cwd(), "among-selftest");
const TEAM = "T001", UNIT = "自测单位", DATE = "20261211";

function W(s) { return s; }
function sh(script, args, cwd) {
  const r = run(process.execPath, [join(HERE, script), ...args], { encoding: "utf8", cwd });
  return { code: r.status, out: `${r.stdout || ""}${r.stderr || ""}` };
}

function j(path, obj) { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, JSON.stringify(obj, null, 2), "utf8"); }
function f(path, content) { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, content, "utf8"); }

const F01 = {
  id: "F-01", title: "AgentTest 组件执行导致远程命令执行", status: "confirmed",
  version_range: "1.0.0", preconditions: ["普通用户可登录", "组件接口可达"],
  effect: "命令回显 uid=0", severity: "Critical",
  root_cause: { file: "api/run.py", function: "run_component()", line: 8, mechanism: "用户代码直接 exec", fix_point: "校验组件来源", differentiation: "与 F-02 不同文件不同守卫" },
  cvss: { vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", score: 9.8, band: "危急" },
  novelty: { result: "not_public" }, discovery_path: "鉴权矩阵差集 → 路由 X 无装饰器",
};
const F02 = {
  id: "F-02", title: "AgentTest 文件下载路径遍历导致任意文件读取", status: "confirmed",
  version_range: "1.0.0", preconditions: ["任意登录用户"],
  effect: "读到 /etc/passwd", severity: "Medium",
  root_cause: { file: "api/files.py", function: "download()", line: 3, mechanism: "路径拼接未规范化", fix_point: "realpath 校验", differentiation: "与 F-01 不同文件不同守卫" },
  cvss: { vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", score: 6.5, band: "中危" },
  novelty: { result: "not_public" }, discovery_path: "危险点 grep → send_file 拼接",
};

function buildWorkspace(ws) {
  mkdirSync(ws, { recursive: true });
  j(join(ws, "findings.json"), [structuredClone(F01), structuredClone(F02)]);
  j(join(ws, "novelty.json"), { policy: {}, findings: { "F-01": { result: "not_public", checked_at: "2026-12-01T00:00:00Z", sources: ["NVD"] }, "F-02": { result: "not_public", checked_at: "2026-12-01T00:00:00Z", sources: ["NVD"] } } });
  j(join(ws, "experiment-results.json"), { findings: [{ id: "F-01", verdict: "影响成立" }, { id: "F-02", verdict: "影响成立" }] });
  j(join(ws, "method.json"), {
    target: { name: "AgentTest", version: "1.0.0", stack: ["Flask", "LangChain"], entrypoints: 12 },
    tools: [{ name: "semgrep", version: "1.90", params: "--config p/python", purpose: "污点" }],
    surface: { routes: 12, no_auth: 2, sinks: 9, deep_read: 7, candidates: 5 },
    funnel: { candidates: 5, confirmed: 2, dismissed: 1, open_gap: 0 },
    ai_workflow: [{ model: "TestModel", prompt_id: "P-01", purpose: "复核", iterations: 2 }],
    chains: [{ finding: "F-01", hops: 3, entry: "POST /api/run", sink: "exec()" }],
    problems: [{ title: "环境超时", solution: "静态优先" }, { title: "守卫绕过", solution: "逐行核对" }, { title: "录屏模糊", solution: "show-target" }],
  });
  j(join(ws, "report-sections.json"), {
    generated_at: "2026-12-01T00:00:00Z",
    chapters: {
      one: "本次任务针对 AgentTest 1.0.0 开展白盒漏洞挖掘，目标技术栈为 Flask / LangChain。该软件对外提供 12 个入口，鉴权与执行组件是本次审计的重点攻击面。按攻击面测绘、鉴权矩阵、危险点定位、数据流追踪、实验验证的流程，共确认 0day 漏洞 2 个，其中危急 1 个、中危 1 个，覆盖 2 类根因；单洞最高 CVSS 3.1 为 9.8。按每靶最高计分规则，选取 2 条进入第二章成果汇总表，漏洞分合计 16.3；每条均附可运行 PoC、验证录屏与公开性核验记录。",
      three: [
        { heading: "3.1 目标与入口", paragraphs: ["本次审计目标为 AgentTest（1.0.0），技术栈 Flask / LangChain。识别入口 12 个。"] },
        { heading: "3.2 工具链与版本", paragraphs: ["工具如下。"], table: { headers: ["工具", "版本", "关键参数", "用途"], rows: [["semgrep", "1.90", "--config p/python", "污点"]] } },
        { heading: "3.3 攻击面与候选漏斗", paragraphs: ["测绘路由 12 条、无鉴权候选 2 条、危险 sink 9 个，深读 7 个文件；候选 5 条，确认 2 条。"] },
        { heading: "3.4 推理链", paragraphs: ["F-01 入口 POST /api/run 经 3 跳到 exec()。"] },
      ],
      four: ["（1）根因组合而非数量堆砌：2 条确认发现聚为 2 个根因簇，覆盖注入与路径遍历两类攻击面，主动避免同根因变体占用名额。", "（2）证据链机器门：每条计分洞均具备 CVSS 3.1 向量、可运行 PoC、验证录屏与公开性核验，报告与证据由脚本做一致性校验。", "（3）AI 工作流可解释：使用 1 个模型、1 条提示词工作流、2 轮迭代，候选漏斗与推理链写入第三章，AI 结论均经本地复核。"],
      five: ["（1）靶标环境启动超时：改为静态确认优先，环境留到集中验证窗口复现，避免阻塞确认节奏。【已解决】", "（2）守卫看似过滤但存在双写绕过：回到源码逐行核对规范化顺序，补对照实验后确认影响成立。【已解决】", "（3）录屏中版本信息不清晰：录制前统一执行 show-target 展示地址与版本，画面另叠加 overlay。【已解决】"],
      six: ["本次任务在 AgentTest 上确认 2 条不同根因的 0day，最高 CVSS 3.1 9.8，合计漏洞分 16.3，并形成可复现的 PoC、录屏与报告，具备直接交付厂商修复的价值。", "从行业视角看，该类软件风险集中在鉴权边界与执行组件：入口多、角色多、默认配置宽松，单点缺失即可放大为高危，按根因簇治理比按条数堆砌更能反映真实风险。", "对 AI 赋能漏洞挖掘而言，本次流程验证了测绘、候选、确认、定级、证据的人机分工：AI 负责广度与速度，人负责守卫完整性与影响判定，后续可把根因聚类与一致性检查进一步机器化。"],
    },
  });
  mkdirSync(join(ws, "poc"), { recursive: true });
  f(join(ws, "poc", "F-01.py"), "#!/usr/bin/env python3\n# 运行: python3 poc1.py --target URL\nprint('poc1')\n");
  f(join(ws, "poc", "F-02.sh"), "#!/usr/bin/env bash\n# 运行: bash poc2.sh\necho poc2\n");
}

function buildSession(dir) {
  mkdirSync(dir, { recursive: true });
  const lines = [
    { type: "session", version: 4, id: "s1", createdAt: 1, cwd: "/tmp" },
    { type: "user/message", seq: 1, time: 2, data: { role: "user", content: [{ type: "text", text: "hi" }] } },
    { type: "assistant/message", seq: 2, time: 3, data: { message: { role: "assistant", content: [{ type: "text", text: "ok" }], source: { kind: "model", provider: "self", model: "TestModel" } } } },
    { type: "tool/call", seq: 3, time: 4, data: { name: "bash", arguments: "{}" } },
    { type: "request/header", seq: 4, time: 5, data: { header: { config: { provider: "self", model: "TestModel" } } } },
  ];
  f(join(dir, "session.v4.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
}

function buildPackage(pkg) {
  mkdirSync(join(pkg, "赛题1", "验证录屏"), { recursive: true });
  const mp4 = Buffer.from([0, 0, 0, 0x18, ...Buffer.from("ftypisom", "latin1"), ...Buffer.alloc(64)]);
  for (const n of [1, 2]) writeFileSync(join(pkg, "赛题1", "验证录屏", `漏洞${n}.mp4`), mp4);
}

function buildFixture() {
  rmSync(ROOT, { recursive: true, force: true });
  const ws = join(ROOT, "ws"), pkg = join(ROOT, "pkg"), ses = join(ROOT, "sessions");
  buildWorkspace(ws);
  buildSession(ses);
  buildPackage(pkg);
  // 分配 PoC/录屏编号（A2 契约里的 poc.path/video.path 由 findings-sync 落）
  const fs1 = sh("findings-sync.mjs", [ws, "--target", "赛题1"]);
  if (fs1.code !== 0) console.log("! findings-sync 预填告警: " + fs1.out.split("\n").slice(0, 6).join(" | "));
  return { ws, pkg, ses };
}

function freshCase(name) {
  const ws = join(ROOT, `case-${name}`), pkg = join(ROOT, `case-${name}-pkg`);
  cpSync(join(ROOT, "ws"), ws, { recursive: true });
  cpSync(join(ROOT, "pkg"), pkg, { recursive: true });
  return { ws, pkg };
}

function expectFail(name, fn) {
  const r = fn();
  const pass = r === false || (typeof r === "object" && r.code !== 0);
  results.push({ case: name, pass, detail: typeof r === "object" ? `exit=${r.code}` : String(r) });
  console.log(`${pass ? "✓ 拦截" : "✗ 漏过"}  ${name}${typeof r === "object" ? `（exit=${r.code}）` : ""}`);
  return pass;
}
function expectTrue(name, fn) {
  const r = fn();
  results.push({ case: name, pass: r === true, detail: String(r) });
  console.log(`${r ? "✓" : "✗"}  ${name}`);
  return r === true;
}
const results = [];

function finalizeDry(ws, pkg, ses) {
  return sh("contest-finalize.mjs", [ws, "--package", pkg, "--team", TEAM, "--unit", UNIT, "--date", DATE, "--sessions", join(ses, "session.v4.jsonl"), "--target", "赛题1", "--min-targets", "1", "--top", "2", "--dry-run"]);
}

let KEEP = false;
function main() {
  const { flags } = parseArgs(process.argv.slice(2));
  KEEP = !!flags.keep;
  if (!existsSync(join(HERE, "contest-finalize.mjs"))) { console.error("找不到脚本目录"); process.exit(1); }
  const { ws, pkg, ses } = buildFixture();

  // ── 正向链 ──
  console.log("== 正向：contest-finalize --dry-run（1 靶夹具）==");
  const pos = finalizeDry(ws, pkg, ses);
  console.log(pos.code === 0 ? "✓ 正向链通过" : `✗ 正向链失败 exit=${pos.code}\n${pos.out.split("\n").slice(-12).join("\n")}`);
  results.push({ case: "正向链", pass: pos.code === 0, detail: `exit=${pos.code}` });
  if (pos.code !== 0) { finish(); return; }

  // 1 A1 删 PoC 脚本
  { const { ws: w, pkg: p } = freshCase("del-poc"); rmSync(join(p, "赛题1/PoC/PoC1/poc1.py"), { force: true }); expectFail("A1 删 PoC1 → contest-pack 拦", () => sh("contest-pack.mjs", [p, "--team", TEAM, "--unit", UNIT, "--date", DATE, "--min-targets", "1", "--dry-run"])); }
  // 2 A3 PoC 语法错
  { const { ws: w, pkg: p } = freshCase("poc-syntax"); writeFileSync(join(p, "赛题1/PoC/PoC1/poc1.py"), "def broken(:\n", "utf8"); expectFail("A3 PoC 语法错 → poc-lint 拦", () => sh("poc-lint.mjs", [p])); }
  // 3 删视频 → record-plan 待录
  { const { ws: w, pkg: p } = freshCase("del-video"); rmSync(join(p, "赛题1/验证录屏/漏洞1.mp4"), { force: true }); expectFail("产出 删录屏 → record-plan 拦", () => sh("record-plan.mjs", [w, "--package", p, "--fail-on-pending"])); }
  // 4 A4/B9 编号错配
  { const { ws: w, pkg: p } = freshCase("video-mismatch"); renameSync(join(p, "赛题1/验证录屏/漏洞1.mp4"), join(p, "赛题1/验证录屏/漏洞7.mp4")); expectFail("A4/B9 漏洞7↔PoC1 错配 → video-check 拦", () => sh("video-check.mjs", ["--dir", join(p, "赛题1")])); }
  // 5 A5 篡改 jsonl
  { const { ws: w, pkg: p } = freshCase("tamper-jsonl"); const jf = join(p, "赛题1/AI会话记录/session.v4.jsonl"); let t = readFileSync(jf, "utf8"); t = t.replace('"text":"hi"', '"text":"hi2"'); writeFileSync(jf, t, "utf8"); expectFail("A5 篡改会话一行 → contest-pack 链校验拦", () => sh("contest-pack.mjs", [p, "--team", TEAM, "--unit", UNIT, "--date", DATE, "--min-targets", "1", "--dry-run"])); }
  // 6 A5 删链
  { const { ws: w, pkg: p } = freshCase("del-chain"); rmSync(join(p, "赛题1/AI会话记录/session.v4.jsonl.chain.json"), { force: true }); expectFail("A5 删链 sidecar → contest-pack 拦", () => sh("contest-pack.mjs", [p, "--team", TEAM, "--unit", UNIT, "--date", DATE, "--min-targets", "1", "--dry-run"])); }
  // 7 A6 findings 改后不重跑报告
  { const { ws: w, pkg: p } = freshCase("stale-report"); const fp = join(w, "findings.json"); const d = JSON.parse(readFileSync(fp, "utf8")); d[0].effect = "命令回显 uid=0（新）"; writeFileSync(fp, JSON.stringify(d, null, 2), "utf8"); expectFail("A6 findings 改后报告陈旧 → consistency 拦", () => sh("consistency-check.mjs", [w, "--docx", join(p, "赛题1/赛题1漏洞挖掘报告（初赛）.docx"), "--package", p])); }
  // 8 B2 清空第五章
  { const { ws: w, pkg: p } = freshCase("empty-ch5"); const docx = join(p, "赛题1/赛题1漏洞挖掘报告（初赛）.docx"); mutateDocx(docx, "empty5"); expectFail("B2 第五章清空 → report-check 拦", () => sh("report-check.mjs", [docx])); }
  // 9 B3 表格字号改 12pt
  { const { ws: w, pkg: p } = freshCase("table-font"); const docx = join(p, "赛题1/赛题1漏洞挖掘报告（初赛）.docx"); mutateDocx(docx, "font12"); expectFail("B3 表格字号 12pt → report-check 拦", () => sh("report-check.mjs", [docx])); }
  // 10 B1 三章超字数（含表格）
  { const { ws: w, pkg: p } = freshCase("over-limit"); const sp = join(w, "report-sections.json"); const d = JSON.parse(readFileSync(sp, "utf8")); d.chapters.three[2].paragraphs = ["超长".repeat(1200)]; writeFileSync(sp, JSON.stringify(d, null, 2), "utf8"); expectFail("B1 三章 2500 字 → report-contest 拦", () => sh("report-contest.mjs", [w, "--target-name", "AgentTest", "--team", TEAM, "--unit", UNIT, "--package", p, "--target", "赛题1"])); }
  // 11 A10 白名单：包根杂散文件不进 zip
  { const { ws: w, pkg: p } = freshCase("stray"); writeFileSync(join(p, "stray.txt"), "x", "utf8"); const zipPath = join(ROOT, `${TEAM}-${UNIT}-初赛成果-20261210.zip`); const r = sh("contest-pack.mjs", [p, "--out", zipPath, "--team", TEAM, "--unit", UNIT, "--date", "20261210", "--min-targets", "1", "--clean-staging"]); const zr = run(pythonBin(), ["-I", "-c", "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); print('STRAY' if any('stray' in n for n in z.namelist()) else 'CLEAN')", zipPath], { encoding: "utf8" }); const clean = (zr.stdout || "").trim() === "CLEAN"; const det = `pack=${r.code} ${ (zr.stdout || zr.stderr || "").trim().slice(0, 60) }`; results.push({ case: "A10 杂散不入 zip", pass: clean && r.code === 0, detail: det }); console.log(`${clean && r.code === 0 ? "✓" : "✗"}  A10 杂散不入 zip（${det}）`); }
  // 12 A10 unit 含 /
  { const { ws: w, pkg: p } = freshCase("bad-unit"); expectFail("A10 unit 含 / → contest-pack 拦", () => sh("contest-pack.mjs", [p, "--team", TEAM, "--unit", "测/试", "--date", DATE, "--min-targets", "1", "--dry-run"])); }
  // 13 B7 novelty suspected_public
  { const { ws: w, pkg: p } = freshCase("nov-suspect"); const np = join(w, "novelty.json"); const nd = JSON.parse(readFileSync(np, "utf8")); nd.findings["F-01"].result = "suspected_public"; writeFileSync(np, JSON.stringify(nd, null, 2), "utf8"); expectFail("B7 公开性 suspected_public → novelty --strict 拦", () => sh("novelty-log.mjs", [w, "check", "--strict"])); }
  // 14 cvss 声明 9.9 vs 计算 9.8
  { const { ws: w, pkg: p } = freshCase("cvss-mismatch"); const fp = join(w, "findings.json"); const d = JSON.parse(readFileSync(fp, "utf8")); d[0].cvss.score = 9.9; writeFileSync(fp, JSON.stringify(d, null, 2), "utf8"); expectFail("CVSS 声明 9.9 vs 计算 9.8 → cvss31 拦", () => sh("cvss31.mjs", [w])); }
  // 15 B7 根因簇 1
  { const { ws: w, pkg: p } = freshCase("one-cluster"); const fp = join(w, "findings.json"); const d = JSON.parse(readFileSync(fp, "utf8")); d[1].root_cause = { ...d[1].root_cause, file: d[0].root_cause.file, function: d[0].root_cause.function, fix_point: d[0].root_cause.fix_point }; writeFileSync(fp, JSON.stringify(d, null, 2), "utf8"); expectFail("B7 根因簇 1（同根因）→ portfolio --strict 拦", () => sh("portfolio.mjs", [w, "--strict"])); }
  // 16 B5 method auto 断源不写 0
  { const { ws: w, pkg: p } = freshCase("auto-zero"); writeFileSync(join(w, "method.json"), JSON.stringify({ target: { name: "AgentTest", version: "1.0.0" } }, null, 2), "utf8"); sh("method-log.mjs", [w, "auto"]); const m = JSON.parse(readFileSync(join(w, "method.json"), "utf8")); const okz = m.surface.no_auth === null && m.surface.sinks === null; results.push({ case: "B5 断源不落 0", pass: okz, detail: JSON.stringify(m.surface) }); console.log(`${okz ? "✓" : "✗"}  B5 断源不落 0（no_auth/sinks=null，实际 ${JSON.stringify(m.surface)}）`); }

  // 17 高分洞静默淘汰 → high-value-guard 拦；签字后放行
  {
    const { ws: w, pkg: p } = freshCase("guard-unaccounted");
    const fp = join(w, "findings.json");
    const d = JSON.parse(readFileSync(fp, "utf8"));
    // 把 F-02 提到 8.8，制造"两个高分洞、只给 1 个槽"的场景
    const f2 = d.find((x) => x.id === "F-02");
    if (f2) { f2.cvss = { vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", score: 8.8, band: "高危" }; }
    writeFileSync(fp, JSON.stringify(d, null, 2), "utf8");
    sh("portfolio.mjs", [w, "--top", "1", "--buffer", "0"]);
    expectFail("高分洞未归属 → high-value-guard 拦", () => sh("high-value-guard.mjs", [w]));
    for (const f of d) {
      if (f.id !== "F-01") f.disposition = { decision: "dropped", reason_code: "low_value", reason: "自测：名额不足，人工签字放弃", by: "R1", at: "2026-12-05T10:00:00+08:00" };
      f.review = { by: "R1", at: "2026-12-05T10:00:00+08:00", cvss_verified: true, evidence_verified: true, root_cause_verified: true };
    }
    writeFileSync(fp, JSON.stringify(d, null, 2), "utf8");
    expectTrue("高分洞签字归属后放行", () => sh("high-value-guard.mjs", [w, "--strict"]).code === 0);
  }
  // 18 报告表出现 findings 之外的行 → consistency 反向映射拦
  {
    const { ws: w, pkg: p } = freshCase("reverse-row");
    const docx = join(p, "赛题1/赛题1漏洞挖掘报告（初赛）.docx");
    run(pythonBin(), ["-c", `
import sys
from docx import Document
d = Document(sys.argv[1])
t = [x for x in d.tables if len(x.columns) == 7][0]
cells = t.add_row().cells
cells[0].text = "99"; cells[1].text = "幽灵漏洞"; cells[6].text = "赛题1/PoC/PoC99/poc99.py"
d.save(sys.argv[1])
`, docx], { encoding: "utf8" });
    expectFail("报告表多出 findings 之外的行 → consistency 拦", () => sh("consistency-check.mjs", [w, "--docx", docx, "--package", p]));
  }
  // 19 novelty-search 无引擎时输出检索计划（不阻断）
  {
    const { ws: w } = freshCase("novelty-plan");
    const r = sh("novelty-search.mjs", [w, "--finding", "F-01", "--dry-run"]);
    const ok = r.code === 0 && existsSync(join(w, "novelty-search-plan.md"));
    results.push({ case: "novelty-search 退化 manual 出计划", pass: ok, detail: `exit=${r.code}` });
    console.log(`${ok ? "✓" : "✗"}  novelty-search 退化 manual 出计划`);
  }

  // 22 新洞质量门：candidate 未处置 → 拦；处置后放行
  {
    const { ws: w } = freshCase("triage-backlog");
    const fp = join(w, "findings.json");
    const d = JSON.parse(readFileSync(fp, "utf8"));
    d[0].status = "candidate";
    writeFileSync(fp, JSON.stringify(d, null, 2), "utf8");
    expectFail("candidate 积压 → triage-gate 拦", () => sh("triage-gate.mjs", [w, "--include-variants"]));
    d[0].disposition = { decision: "dropped", reason_code: "low_value", reason: "自测：低价值放弃", by: "R1", at: "2026-12-06T10:00:00+08:00" };
    writeFileSync(fp, JSON.stringify(d, null, 2), "utf8");
    expectTrue("处置后 triage 放行", () => sh("triage-gate.mjs", [w, "--include-variants"]).code === 0);
  }
  // 23 作者自审 → review-submit 拒绝
  {
    const { ws: w } = freshCase("self-review");
    sh("review-packet.mjs", [w, "--finding", "F-02", "--dimension", "cvss", "--blind"]);
    const fp = join(w, "findings.json");
    const d = JSON.parse(readFileSync(fp, "utf8"));
    d.find((x) => x.id === "F-02").owner = "R1";
    writeFileSync(fp, JSON.stringify(d, null, 2), "utf8");
    const packet = join(w, "reviews/F-02/cvss.blind.packet.json");
    expectFail("作者自审 → review-submit 拒绝", () => sh("review-submit.mjs", [w, "--finding", "F-02", "--dimension", "cvss", "--reviewer", "R1", "--verdict", "agree", "--observed", '{"vector":"AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N","score":5.5}', "--packet", packet, "--blind"]));
  }
  // 24 复核覆盖不足 → review-guard --enforce 拦
  {
    const { ws: w } = freshCase("review-gap");
    expectFail("A/B 级无复核 → review-guard --enforce 拦", () => sh("review-guard.mjs", [w, "--enforce"]));
  }
  // 25 变体扫描 → 候选未 triage 拦；处置后放行
  {
    const { ws: w } = freshCase("variant-gap");
    const tgt = join(w, "..", "variant-target");
    mkdirSync(join(tgt, "api"), { recursive: true });
    const lines = Array(20).fill("# filler");
    lines[7] = "    exec(payload)";
    f(join(tgt, "api", "run.py"), lines.join("\n") + "\n");
    f(join(tgt, "api", "other.py"), "def x(cmd):\n    exec(cmd)\n");
    sh("variant-scan.mjs", [w, "--target", tgt, "--finding", "F-01"]);
    expectFail("变体候选未 triage → triage-gate 拦", () => sh("triage-gate.mjs", [w, "--include-variants"]));
    const vp = join(w, "variant-candidates.json");
    const v = JSON.parse(readFileSync(vp, "utf8"));
    for (const c of v.candidates) c.disposition = { decision: "dropped", reason_code: "duplicate", reason: "自测：同 sink 同根因", by: "R1", at: "2026-12-06T10:00:00+08:00" };
    writeFileSync(vp, JSON.stringify(v, null, 2), "utf8");
    expectTrue("变体处置后 triage 放行", () => sh("triage-gate.mjs", [w, "--include-variants"]).code === 0);
  }

  finish();
}

function mutateDocx(docx, mode) {
  // 空章节 / 表格字号，用 python-docx 就地改
  run(pythonBin(), ["-c", `
import sys
from docx import Document
from docx.shared import Pt
d = Document(sys.argv[1])
mode = sys.argv[2]
if mode == 'empty5':
    started = False
    for p in list(d.paragraphs):
        if p.text.strip().startswith('第五章'):
            started = True; continue
        if started and p.text.strip().startswith('第六章'):
            break
        if started and p.style.name == 'Normal':
            p._element.getparent().remove(p._element)
elif mode == 'font12':
    for t in d.tables:
        if len(t.columns) == 7:
            for r in t.rows:
                for c in r.cells:
                    for p in c.paragraphs:
                        for run in p.runs:
                            run.font.size = Pt(12)
d.save(sys.argv[1])
`, docx, mode], { encoding: "utf8" });
}

function finish() {
  const fail = results.filter((r) => !r.pass);
  console.log(`\n${fail.length ? `✗ ${fail.length}/${results.length} 未达预期` : `✓ ${results.length}/${results.length} 全部按预期`}`);
  if (!KEEP) rmSync(ROOT, { recursive: true, force: true });
  process.exit(fail.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();