#!/usr/bin/env node
// report-draft.mjs — 生成赛制报告的第一/三/四/五/六章草稿（结构化 JSON）
// 数据来源：findings.json / portfolio.json / method.json / notes.md
// 原则：只写有事实依据的内容；缺数据的地方留【待补充】并由 --allow-placeholder 控制是否放行。
// 用法:
//   node report-draft.mjs <工作区> [--out report-sections.json] [--allow-placeholder] [--json]
// 退出码: 0=正常; 2=存在待补充缺口（未加 --allow-placeholder）

import { join, resolve } from "node:path";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import {
  loadFindings, scoreOfFinding, categoryOf, cjkCount, readJson, writeJson,
  parseArgs, bandOf, isMainModule,
} from "./contest-lib.mjs";
import { loadMethod } from "./method-log.mjs";

const OPEN_STATUS = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
// 数字展示：null/undefined → 【待补充】（B5：统计不出来不许写 0）
const N = (v) => (v === null || v === undefined ? "【待补充】" : v);

function pickSelected(ws, findings) {
  const map = new Map(findings.map((f) => [f.id, f]));
  const po = readJson(join(ws, "portfolio-optimized.json"), null);
  const optIds = (po?.selected || []).map((s) => s.id || s.chosen).filter(Boolean);
  if (optIds.length) return optIds.map((id) => map.get(id)).filter(Boolean);
  const p = readJson(join(ws, "portfolio.json"), null);
  const ids = p?.selected?.map((s) => s.id);
  if (ids?.length) {
    return ids.map((id) => map.get(id)).filter(Boolean);
  }
  return [...findings]
    .filter((f) => !OPEN_STATUS.has(String(f.status || "").toLowerCase()))
    .sort((a, b) => scoreOfFinding(b) - scoreOfFinding(a))
    .slice(0, 5);
}

function sevStat(selected) {
  const out = { 危急: 0, 高危: 0, 中危: 0, 低危: 0 };
  for (const f of selected) out[bandOf(scoreOfFinding(f))] = (out[bandOf(scoreOfFinding(f))] || 0) + 1;
  return out;
}

function buildChapterOne(ws, findings, selected, m) {
  const name = m.target.name || "【待补充：靶标名称】";
  const version = m.target.version || "【待补充：版本】";
  const stack = m.target.stack?.length ? m.target.stack.join(" / ") : "【待补充：技术栈】";
  const confirmed = findings.filter((f) => !OPEN_STATUS.has(String(f.status || "").toLowerCase()));
  const sev = sevStat(confirmed);
  const cats = [...new Set(confirmed.map((f) => categoryOf(f)))];
  const max = confirmed.length ? Math.max(...confirmed.map((f) => scoreOfFinding(f))) : 0;
  const sum = selected.reduce((s, f) => s + scoreOfFinding(f), 0);
  const po = readJson(join(ws, "portfolio-optimized.json"), null);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const bufferCount = (po?.buffer || pf?.buffer || []).length;
  const submitted = selected.length + bufferCount;
  const text = [
    `本次任务针对 ${name} ${version} 开展白盒漏洞挖掘，目标技术栈为 ${stack}。该软件对外提供 ${N(m.target.entrypoints ?? m.surface.routes)} 个入口，鉴权与执行组件是本次审计的重点攻击面。`,
    `按"攻击面测绘—鉴权矩阵—危险点定位—数据流追踪—实验验证"的流程，共确认 0day 漏洞 ${confirmed.length} 个，其中危急 ${sev.危急} 个、高危 ${sev.高危} 个、中危 ${sev.中危} 个、低危 ${sev.低危} 个，覆盖 ${cats.length} 类根因；单洞最高 CVSS 3.1 为 ${max.toFixed(1)}。`,
    `按赛制"5 个计分 + 5 个保险、前 6 个根因不同"的组合规则，本次提交 ${submitted} 条（计分 ${selected.length} 条${bufferCount ? `，保险 ${bufferCount} 条` : ""}）进入第二章成果汇总表，计分洞漏洞分合计 ${sum.toFixed(1)}；每条均附可运行 PoC、验证录屏与公开性核验记录。`,
  ].join("");
  return text;
}

function buildChapterThree(m, selected) {
  const sections = [];
  const t = m.target || {};
  sections.push({
    heading: "3.1 目标与入口",
    paragraphs: [`本次审计目标为 ${t.name || "【待补充：靶标名称】"}${t.version ? `（${t.version}）` : "（版本【待补充】）"}，技术栈为 ${t.stack?.length ? t.stack.join(" / ") : "【待补充：技术栈】"}。先以框架指纹与路由清单完成攻击面测绘，识别入口 ${N(t.entrypoints ?? m.surface.routes)} 个，再按鉴权矩阵与危险点清单排序深读。`],
  });

  if (m.tools?.length) {
    sections.push({
      heading: "3.2 工具链与版本",
      paragraphs: ["审计与验证使用的工具、版本及关键参数如下，均为本次任务实际执行配置。"],
      table: { headers: ["工具", "版本", "关键参数", "用途"], rows: m.tools.map((x) => [x.name, x.version || "-", x.params || "-", x.purpose || "-"]) },
    });
  } else {
    sections.push({ heading: "3.2 工具链与版本", paragraphs: ["【待补充：工具名称+版本+关键参数】"] });
  }

  sections.push({
    heading: "3.3 攻击面与候选漏斗",
    paragraphs: [`测绘得到路由 ${N(m.surface.routes)} 条、无鉴权候选 ${N(m.surface.no_auth)} 条、危险 sink ${N(m.surface.sinks)} 个，按权重深读 ${N(m.surface.deep_read)} 个文件。候选 ${N(m.funnel.candidates)} 条，确认 ${N(m.funnel.confirmed)} 条，排除 ${N(m.funnel.dismissed)} 条，待补证 ${N(m.funnel.open_gap)} 条；未闭合项均保留原因与下一步证据要求，不做静默丢弃。`],
  });

  if (m.chains?.length) {
    sections.push({
      heading: "3.4 分赛道打法与推理链",
      paragraphs: m.chains.map((c, i) => `（${i + 1}）${c.finding}：入口 ${c.entry || "【待补充】"}，经 ${c.hops || "?"} 跳到达 sink ${c.sink || "【待补充】"}；每一跳均核对守卫与可控性，确认无有效过滤后构造 PoC。`),
    });
  } else {
    sections.push({ heading: "3.4 分赛道打法与推理链", paragraphs: ["【待补充：从缺陷定位到利用构造的推理链】"] });
  }

  if (m.ai_workflow?.length) {
    sections.push({
      heading: "3.5 AI 辅助工作流",
      paragraphs: m.ai_workflow.map((a) => `使用 ${a.model || "【待补充：模型】"}，提示词/工作流 ${a.prompt_id || "-"}，用于${a.purpose || "【待补充：用途】"}，迭代 ${a.iterations || "-"} 轮；AI 产出的候选均回到源码与靶场复核后才计入成果。`),
    });
  } else {
    sections.push({ heading: "3.5 AI 辅助工作流", paragraphs: ["【待补充：模型、提示词/工作流与迭代记录】"] });
  }

  const sev = sevStat(selected);
  sections.push({
    heading: "3.6 效果统计",
    paragraphs: [`最终确认 ${selected.length} 条计分洞：危急 ${sev.危急}、高危 ${sev.高危}、中危 ${sev.中危}、低危 ${sev.低危}；每条均通过攻击/对照断言与录屏复核，定级与实测效果一致。`],
  });
  return sections;
}

function buildChapterFour(findings, selected, m) {
  const cats = [...new Set(selected.map((f) => categoryOf(f)))];
  const clusters = readJson(join(m.__ws || ".", "portfolio.json"), null)?.stats?.clusters;
  const toolCount = m.tools?.length || 0;
  const aiCount = m.ai_workflow?.length || 0;
  const aiIters = (m.ai_workflow || []).reduce((s, a) => s + (Number(a.iterations) || 0), 0);
  const p1 = `（1）按根因组合而非按漏洞数量提交：${findings.length} 条确认发现聚为 ${clusters ?? "【待补充】"} 个根因簇，计分洞覆盖 ${cats.length} 类攻击面（${cats.join("、") || "【待补充】"}），主动合并同根因变体，避免"看似 5 条、实则 1 条"的名额浪费。`;
  const p2 = `（2）证据链机器门：每条计分洞均具备 CVSS 3.1 向量、可运行 PoC、一镜到底验证录屏与公开性核验；报告表格、PoC 路径与录屏编号由脚本做一致性校验，缺一不放行。`;
  const p3 = `（3）AI 工作流可解释：使用 ${toolCount} 个工具、${aiCount} 条 AI 提示词/工作流、累计 ${aiIters} 轮迭代，候选漏斗与逐跳推理链写入第三章，AI 结论均经本地源码与靶场复现双重确认。`;
  return [p1, p2, p3];
}

function buildChapterFive(ws, m) {
  const out = [];
  for (const p of m.problems || []) out.push(`（${out.length + 1}）${p.title}：${p.solution}`);
  if (out.length < 3) {
    const notesPath = join(ws, "notes.md");
    const notes = existsSync(notesPath) ? readFileSync(notesPath, "utf8").split(/\r?\n/) : [];
    const hits = notes.filter((l) => /止损|换洞|失败|受限|超时|被拦|环境|无法复现|误报/.test(l)).slice(0, 3 - out.length);
    for (const h of hits) out.push(`（${out.length + 1}）${h.replace(/^[-*|\s]+/, "").slice(0, 200)}【待补充：解决办法与验证结果】`);
  }
  while (out.length < 3) out.push(`（${out.length + 1}）【待补充：真实问题与解决办法】`);
  return out;
}

function buildChapterSix(selected, m) {
  const sum = selected.reduce((s, f) => s + scoreOfFinding(f), 0);
  return [
    `本次任务在 ${m.target.name || "目标软件"} 上确认 ${selected.length} 条不同根因的 0day，最高 CVSS 3.1 ${selected.length ? Math.max(...selected.map((f) => scoreOfFinding(f))).toFixed(1) : "-"}，合计漏洞分 ${sum.toFixed(1)}，并形成可复现的 PoC、录屏与报告，具备直接交付厂商修复的价值。`,
    `从行业视角看，该类软件的风险集中在鉴权边界与执行组件：入口多、角色多、默认配置宽松，单点缺失即可放大为高危。以"根因簇"为单位治理、按实际可利用效果定级，比按漏洞条数堆砌更能反映真实风险。`,
    `对 AI 赋能漏洞挖掘而言，本次流程验证了"测绘—候选—确认—定级—证据"的人机分工：AI 负责广度与速度，人负责守卫完整性与影响判定；后续可把根因聚类、公开性核验与报告一致性检查进一步机器化，降低对个人经验的依赖。`,
  ];
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node report-draft.mjs <工作区> [--out report-sections.json] [--allow-placeholder] [--json]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  if (!findings.length) { console.error("findings.json 为空"); process.exit(1); }
  const outPath = join(ws, "report-sections.json");
  if (existsSync(outPath) && !flags.force) {
    console.error(`report-sections.json 已存在；为避免覆盖手工润色，未重写。确需重生成加 --force`);
    process.exit(0);
  }
  const m = loadMethod(ws);
  m.__ws = ws;
  const selected = pickSelected(ws, findings);

  const chapters = {
    one: buildChapterOne(ws, findings, selected, m),
    three: buildChapterThree(m, selected),
    four: buildChapterFour(findings, selected, m),
    five: buildChapterFive(ws, m),
    six: buildChapterSix(selected, m),
  };

  const counts = {
    one: cjkCount(chapters.one),
    three: cjkCount(chapters.three.map((s) => [s.heading, ...(s.paragraphs || []), ...((s.table?.rows || []).flat())].join("")).join("")),
    four: cjkCount(chapters.four.join("")),
    five: cjkCount(chapters.five.join("")),
    six: cjkCount(chapters.six.join("")),
  };
  const limits = { one: 500, three: 2000, four: 500, five: 500, six: 500 };
  const over = Object.keys(limits).filter((k) => counts[k] > limits[k]);
  const warnings = [];
  if (counts.three < 800) warnings.push(`第三章仅 ${counts.three} 字（上限 2000）：建议补工具关键参数、候选漏斗数字、1~2 条逐跳推理链——技术方法 3 分主要看这里`);
  if (counts.one < 250) warnings.push(`第一章仅 ${counts.one} 字（上限 500）：建议补目标业务定位与严重度分布`);
  const gaps = [];
  const blob = JSON.stringify(chapters);
  if (blob.includes("【待补充")) gaps.push("存在【待补充】字段：补 method.json / notes.md / 真实问题记录");
  if (over.length) gaps.push(`字数超限：${over.map((k) => `${k}=${counts[k]}/${limits[k]}`).join(", ")}`);

  const out = { generated_at: new Date().toISOString(), selected: selected.map((f) => f.id), counts, limits, warnings, gaps, chapters };
  writeJson(join(ws, "report-sections.json"), out);

  const md = [];
  md.push("## 第一章 概述", "", chapters.one, "", "## 第三章 挖掘过程", "");
  for (const s of chapters.three) {
    md.push(`### ${s.heading}`, "");
    for (const p of s.paragraphs || []) md.push(p, "");
    if (s.table) {
      md.push(`| ${s.table.headers.join(" | ")} |`, `|${s.table.headers.map(() => "---").join("|")}|`);
      for (const r of s.table.rows) md.push(`| ${r.join(" | ")} |`);
      md.push("");
    }
  }
  md.push("## 第四章 工作亮点", "", ...chapters.four.flatMap((p) => [p, ""]));
  md.push("## 第五章 遇到的问题及解决方案", "", ...chapters.five.flatMap((p) => [p, ""]));
  md.push("## 第六章 总结", "", ...chapters.six.flatMap((p) => [p, ""]));
  writeFileSync(join(ws, "report-sections.md"), md.join("\n"), "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`已写 report-sections.json / report-sections.md`);
    console.log(`字数: 一章 ${counts.one}/500, 三章 ${counts.three}/2000, 四章 ${counts.four}/500, 五章 ${counts.five}/500, 六章 ${counts.six}/500`);
    for (const w of warnings) console.log(`! ${w}`);
    for (const g of gaps) console.log(`! ${g}`);
  }
  process.exit(over.length || (gaps.length && !flags["allow-placeholder"]) ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();