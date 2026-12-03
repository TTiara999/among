#!/usr/bin/env node
// cvss31.mjs — CVSS 3.1 基础分计算器（赛制评分口径）
// 赛制：单个漏洞参考 CVSS 3.1，最高 10 分；9.0-10 危急 / 7.0-8.9 高危 / 4.0-6.9 中危 / 0.1-3.9 低危。
// 用法:
//   node cvss31.mjs --vector "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
//   node cvss31.mjs <工作区>                 # 读 findings.json，逐条计算 + 偏差表
//   node cvss31.mjs <工作区> --write          # 把计算值写回 findings.json 的 cvss.score/band
//   node cvss31.mjs <工作区> --json
// 退出码: 0=正常; 1=用法错误; 2=存在无效向量或声明分值与计算值不一致

import { readFileSync, writeFileSync, existsSync, renameSync, realpathSync } from "node:fs";
import { join, resolve, dirname, basename } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { bandOf, loadFindings, readJson, normId } from "./contest-lib.mjs";

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC = { L: 0.77, H: 0.44 };
const PR_U = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C = { N: 0.85, L: 0.68, H: 0.5 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { H: 0.56, L: 0.22, N: 0 };

export function parseVector(vector) {
  const raw = String(vector || "").trim().replace(/^CVSS:3\.[01]\//i, "");
  const parts = raw.split("/").filter(Boolean);
  const m = {};
  for (const p of parts) {
    const [k, v] = p.split(":");
    if (!k || !v) continue;
    m[k.toUpperCase()] = v.toUpperCase();
  }
  const need = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
  const missing = need.filter((k) => !(k in m));
  if (missing.length) throw new Error(`向量缺少字段: ${missing.join(", ")}`);
  if (!(m.AV in AV)) throw new Error(`AV 非法: ${m.AV}`);
  if (!(m.AC in AC)) throw new Error(`AC 非法: ${m.AC}`);
  if (!["N", "L", "H"].includes(m.PR)) throw new Error(`PR 非法: ${m.PR}`);
  if (!["N", "R"].includes(m.UI)) throw new Error(`UI 非法: ${m.UI}`);
  if (!["U", "C"].includes(m.S)) throw new Error(`S 非法: ${m.S}`);
  for (const k of ["C", "I", "A"]) if (!(m[k] in CIA)) throw new Error(`${k} 非法: ${m[k]}`);
  return m;
}

// CVSS 3.1 规范：向上取整到 1 位小数（带浮点容差）
function roundUp1(x) {
  const n = Number(x);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.ceil((n - 1e-10) * 10) / 10;
}

export function scoreVector(vector) {
  const m = parseVector(vector);
  const changed = m.S === "C";
  const iss = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const pr = (changed ? PR_C : PR_U)[m.PR];
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * pr * UI[m.UI];
  if (impact <= 0) return 0;
  const score = changed
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return roundUp1(score);
}

export function describeVector(vector) {
  const m = parseVector(vector);
  const score = scoreVector(vector);
  return {
    vector: `AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`,
    score,
    band: bandOf(score),
    metrics: {
      attackVector: { N: "网络", A: "相邻", L: "本地", P: "物理" }[m.AV],
      attackComplexity: { L: "低", H: "高" }[m.AC],
      privilegesRequired: { N: "无", L: "低", H: "高" }[m.PR],
      userInteraction: { N: "无", R: "需要" }[m.UI],
      scope: { U: "不变", C: "改变" }[m.S],
      confidentiality: { H: "高", L: "低", N: "无" }[m.C],
      integrity: { H: "高", L: "低", N: "无" }[m.I],
      availability: { H: "高", L: "低", N: "无" }[m.A],
    },
  };
}

// ── E4：CVSS 可辩护性检查（向量 ↔ 前置/效果文本交叉）──
function normText(f) {
  const parts = [
    ...(Array.isArray(f?.preconditions) ? f.preconditions : [f?.preconditions || ""]),
    f?.effect || "", f?.title || "", f?.root_cause?.mechanism || "", f?.discovery_path || "",
  ];
  return parts.join("；");
}

function adviseFinding(f) {
  const vector = f?.cvss?.vector || f?.cvss_vector || "";
  if (!vector) return { id: f.id, errors: ["缺 cvss.vector"], warnings: [], suggestions: [] };
  const m = parseVector(vector);
  const t = normText(f);
  const warnings = [], suggestions = [];
  const recalc = (patch) => {
    const nm = { ...m, ...patch };
    const v = `AV:${nm.AV}/AC:${nm.AC}/PR:${nm.PR}/UI:${nm.UI}/S:${nm.S}/C:${nm.C}/I:${nm.I}/A:${nm.A}`;
    try { return `若改为 ${v}，分值 ${scoreVector(v).toFixed(1)}`; } catch { return ""; }
  };
  if (m.PR === "N" && /登录|账号|凭据|需认证|低权限|普通用户|管理员/.test(t)) {
    warnings.push("PR:N 但前置/描述提到账号或权限——可能低估权限要求（PR:N 无需任何账号）");
    suggestions.push(recalc({ PR: "L" }));
  }
  if (m.PR === "L" && /无需登录|未授权|未认证|无凭据|匿名/.test(t)) {
    warnings.push("PR:L 但描述为未授权/无需登录——若成立应为 PR:N（通常 +1 分）");
    suggestions.push(recalc({ PR: "N" }));
  }
  if (m.UI === "N" && /点击|受害者|管理员查看|访问恶意|诱导|打开链接/.test(t)) {
    warnings.push("UI:N 但描述需要受害者交互（应为 UI:R）");
    suggestions.push(recalc({ UI: "R" }));
  }
  if (m.UI === "R" && /无需交互|自动触发|直接触发/.test(t)) {
    warnings.push("UI:R 但描述无需交互——若成立应为 UI:N");
    suggestions.push(recalc({ UI: "N" }));
  }
  if (m.S === "C" && !/跨边界|逃逸|沙箱|宿主|系统级|容器|不同安全域|越权到|admin|管理员/.test(t)) {
    warnings.push("S:C 但未见跨安全边界证据（沙箱/宿主/不同安全域）——存在高估风险");
  }
  if (m.S === "U" && /沙箱逃逸|宿主|系统级|跨边界|容器逃逸/.test(t)) {
    warnings.push("S:U 但描述跨安全边界——若成立应为 S:C（通常 +0.5~1 分）");
    suggestions.push(recalc({ S: "C" }));
  }
  if (m.AV === "N" && /本地|同机|物理接触/.test(t)) warnings.push("AV:N 但描述为本地/同机攻击");
  if (m.C === "H" && !/读取|泄露|窃取|数据|文件|密码|凭据|回显|dump/.test(t)) warnings.push("C:H 但效果未见机密性影响");
  if (m.I === "H" && !/写入|修改|删除|执行|命令|篡改|植入|上传/.test(t)) warnings.push("I:H 但效果未见完整性影响");
  if (m.A === "H" && !/崩溃|拒绝服务|不可用|重启|耗尽|宕机/.test(t)) warnings.push("A:H 但效果未见可用性影响");
  return { id: f.id, vector: m, errors: [], warnings, suggestions: suggestions.filter(Boolean) };
}

function adviseWorkspace(ws, flags) {
  const findings = loadFindings(ws);
  if (!findings.length) { console.error("findings.json 为空"); process.exit(1); }
  const rows = findings.map(adviseFinding);
  const bad = rows.filter((r) => r.errors.length || r.warnings.length);
  const out = { checked_at: new Date().toISOString(), findings: rows, warnings: bad.length };
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    for (const r of rows) {
      if (!r.errors.length && !r.warnings.length) { console.log(`✓ ${r.id}`); continue; }
      console.log(`! ${r.id}${r.vector ? ` (${r.vector.PR}/${r.vector.UI}/${r.vector.S})` : ""}`);
      for (const e of r.errors) console.log(`  ✗ ${e}`);
      for (const w of r.warnings) console.log(`  - ${w}`);
      for (const s of r.suggestions) console.log(`    ↳ ${s}`);
    }
    console.log(bad.length ? `\n结论: ${bad.length} 条需核对向量与证据（建议逐条确认后 cvss31 --write）` : "结论: 向量与描述一致");
  }
  process.exit(flags.strict && bad.length ? 2 : 0);
}

function printSingle(vector) {
  try {
    const d = describeVector(vector);
    console.log(`CVSS 3.1 = ${d.score.toFixed(1)}（${d.band}）`);
    console.log(`向量: ${d.vector}`);
    console.log(`指标: AV=${d.metrics.attackVector} AC=${d.metrics.attackComplexity} PR=${d.metrics.privilegesRequired} UI=${d.metrics.userInteraction} S=${d.metrics.scope} C=${d.metrics.confidentiality} I=${d.metrics.integrity} A=${d.metrics.availability}`);
  } catch (e) {
    console.error(`无效向量: ${e.message}`);
    process.exit(2);
  }
}

function isMain() {
  try {
    const self = realpathSync(fileURLToPath(import.meta.url));
    const arg = process.argv[1] ? realpathSync(process.argv[1]) : "";
    return !!arg && resolve(arg).toLowerCase() === resolve(self).toLowerCase();
  } catch {
    try {
      return basename(process.argv[1] || "").toLowerCase() === basename(fileURLToPath(import.meta.url)).toLowerCase();
    } catch { return false; }
  }
}

function main() {
  const args = process.argv.slice(2);
  if (!args.length) {
    console.error("用法: node cvss31.mjs --vector \"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\" | node cvss31.mjs <工作区> [--write] [--json]");
    process.exit(1);
  }
  if (args.includes("--advise")) {
    const wsAdv = resolve(args[0] && !args[0].startsWith("--") ? args[0] : ".");
    adviseWorkspace(wsAdv, { json: args.includes("--json"), strict: args.includes("--strict") });
    return;
  }
  const vIdx = args.indexOf("--vector");
  if (vIdx >= 0) { printSingle(args[vIdx + 1]); return; }
  if (args[0] && /^AV:/i.test(args[0])) { printSingle(args[0]); return; }

  const ws = resolve(args[0]);
  const requireAll = args.includes("--require-all");
  const findingsPath = join(ws, "findings.json");
  if (!existsSync(findingsPath)) { console.error(`找不到 ${findingsPath}`); process.exit(1); }
  const findings = loadFindings(ws);
  if (!findings.length) { console.error("findings.json 为空"); process.exit(1); }

  const rows = [];
  let bad = 0;
  for (const f of findings) {
    const vector = f?.cvss?.vector || f?.cvss_vector || "";
    if (!vector) {
      if (requireAll) bad++;
      rows.push({ id: f.id, title: f.title, vector: "", computed: null, declared: f?.cvss?.score ?? null, band: "", status: "缺向量" });
      continue;
    }
    let computed = null, band = "", err = "";
    try { computed = scoreVector(vector); band = bandOf(computed); }
    catch (e) { err = e.message; bad++; }
    const declared = f?.cvss?.score ?? f?.cvss_score ?? null;
    const mismatch = computed !== null && declared !== null && Math.abs(Number(declared) - computed) > 1e-9;
    if (mismatch) bad++;
    rows.push({
      id: f.id, title: f.title, vector, computed, declared: declared === null ? null : Number(declared),
      band, status: err ? `错误: ${err}` : mismatch ? "声明分值与计算不一致" : computed === null ? "未计算" : "OK",
    });
  }

  if (args.includes("--write")) {
    const raw = JSON.parse(readFileSync(findingsPath, "utf8"));
    const arr = Array.isArray(raw) ? raw : raw.findings;
    for (const row of rows) {
      if (row.computed === null) continue;
      const f = arr.find((x) => normId(x.id) === row.id);
      if (!f) continue;
      f.cvss = { ...(f.cvss || {}), vector: row.vector, score: row.computed, band: row.band };
      f.cvss_score = row.computed;
      f.cvss_band = row.band;
    }
    const tmp = findingsPath + ".tmp";
    writeFileSync(tmp, JSON.stringify(raw, null, 2), "utf8");
    renameSync(tmp, findingsPath);
    console.error(`已写回 ${findingsPath}`);
  }

  if (args.includes("--json")) {
    console.log(JSON.stringify({ findings: rows, bad }, null, 2));
  } else {
    console.log("| ID | 计算分 | 档位 | 声明分 | 状态 | 向量 |");
    console.log("|---|---|---|---|---|---|");
    for (const r of rows) {
      console.log(`| ${r.id} | ${r.computed === null ? "-" : r.computed.toFixed(1)} | ${r.band || "-"} | ${r.declared ?? "-"} | ${r.status} | ${r.vector || "-"} |`);
    }
    if (bad) console.error(`\n${bad} 条需要拍板：补向量 / 修正声明分值。`);
  }
  process.exit(bad ? 2 : 0);
}

if (isMain()) main();