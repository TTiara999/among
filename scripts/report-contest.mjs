#!/usr/bin/env node
// report-contest.mjs — 赛制 6 章报告生成器（默认只出 Markdown，人工审阅后再转 docx）
// 用法:
//   node report-contest.mjs <工作区> --target-name "XX 系统" --team "T001" --unit "XX 单位" \
//        [--out report.md] [--docx] [--allow-placeholder] [--json]
//   默认: 只写 report.md + report-spec.json（供人工修改）
//   --docx: 直接从当前 spec 生成 docx（未经人工审阅的快速版）
//   人工审阅后转 Word: node report-md2docx.mjs report.md --out report.docx
// 数据: findings.json + portfolio-optimized.json（5 计分 + 5 保险）+ report-sections.json（第一/三/四/五/六章）
//       report-sections.json 不存在时自动调用 report-draft.mjs 生成草稿。
// 退出码: 0=生成且校验通过; 2=有缺口/校验失败; 1=用法错误

import { join, resolve, dirname } from "node:path";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  loadFindings, scoreOfFinding, readJson, writeJson, parseArgs, cjkCount, categoryOf, bandOf,
  placeholderHits, tableHeaders, chapterTitles, run, pythonBin, docxPython, isMainModule,
  sha256File, inputsHash,
} from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const LIMITS = { "第一章 概述": 500, "第三章 挖掘过程": 2000, "第四章 工作亮点": 500, "第五章 遇到的问题及解决方案": 500, "第六章 总结": 500 };

// 提交清单 = selected（计分）+ buffer（补位）；buffer 也要有报告行，
// 否则计分洞被拒、buffer 顶上时报告里没有对应行 → 关联性直接失分。
function submissionFindings(ws, findings) {
  // 优先使用 10 槽位组合器（5 计分 + 5 保险）；否则回退旧 portfolio.json。
  const po = readJson(join(ws, "portfolio-optimized.json"), null);
  const pickAny = (arr) => (arr || []).map((s) => findings.find((f) => f.id === (s.id || s.chosen))).filter(Boolean);
  if (po?.selected?.length) {
    const selected = pickAny(po.selected);
    const buffer = pickAny(po.buffer);
    const chosen = [...selected, ...buffer];
    if (chosen.length) return { selected, buffer, chosen };
  }
  const p = readJson(join(ws, "portfolio.json"), null);
  const pick = (ids) => (ids || []).map((id) => findings.find((f) => f.id === id)).filter(Boolean);
  const selected = pick(p?.selected?.map((s) => s.id));
  const buffer = pick(p?.buffer?.map((s) => s.id));
  const chosen = [...selected, ...buffer];
  if (chosen.length) return { selected, buffer, chosen };
  const fallback = [...findings].sort((a, b) => scoreOfFinding(b) - scoreOfFinding(a)).slice(0, 5);
  return { selected: fallback, buffer: [], chosen: fallback };
}

function deriveTargetDir(selected) {
  for (const f of selected || []) {
    const m = /^(赛题\s*\d+)\//.exec(String(f?.poc?.path || ""));
    if (m) return m[1];
  }
  return null;
}

function ensureSections(ws, allowPlaceholder) {
  const p = join(ws, "report-sections.json");
  if (existsSync(p)) return readJson(p, null);
  const r = run(process.execPath, [join(HERE, "report-draft.mjs"), ws, "--allow-placeholder"]);
  if (r.status !== 0 && !existsSync(p)) {
    console.error(`report-draft 生成失败:\n${r.stderr || r.stdout}`);
  }
  return readJson(p, null);
}

function oneLine(v) {
  if (Array.isArray(v)) return v.map((x) => String(x)).join("；");
  return String(v ?? "").replace(/\r?\n+/g, "；").replace(/\|/g, "｜").trim();
}

function rootCauseText(f) {
  const rc = f.root_cause || {};
  const loc = [rc.file || "", rc.line ? `:${rc.line}` : ""].filter(Boolean).join("") +
    (rc.function ? ` ${rc.function}()` : "");
  const bits = [];
  if (loc) bits.push(`缺陷位置：${loc}`);
  if (rc.mechanism) bits.push(`机制：${oneLine(rc.mechanism)}`);
  if (rc.fix_point) bits.push(`修复点：${oneLine(rc.fix_point)}`);
  if (rc.differentiation) bits.push(`与同靶其他条目的差异：${oneLine(rc.differentiation)}`);
  return bits.join("；") || "【待补充：缺陷位置/机制/修复点】";
}

function effectText(f) {
  const cvss = f?.cvss || {};
  const head = Number.isFinite(Number(cvss.score)) ? `CVSS 3.1 ${Number(cvss.score).toFixed(1)}${cvss.vector ? `（${cvss.vector}）` : ""}。` : "";
  return head + (oneLine(f.effect) || "【待补充：实测效果】");
}

// 第一章由当前 findings/portfolio 实时生成（避免 sections 陈旧导致计数不一致）
function inferStack(findings) {
  const map = { js: "Node.js", ts: "TypeScript", tsx: "TypeScript", go: "Go", rs: "Rust", hs: "Haskell", cs: "C#", py: "Python", java: "Java", php: "PHP", rb: "Ruby" };
  const hit = new Set();
  for (const f of findings) {
    const m = /\.([a-z0-9]+)$/i.exec(String(f?.root_cause?.file || ""));
    if (m && map[m[1].toLowerCase()]) hit.add(map[m[1].toLowerCase()]);
  }
  return [...hit].join(" / ") || "按源码指纹识别";
}

function buildChapterOneText(ws, findings, selected, buffer, opts) {
  const m = readJson(join(ws, "method.json"), null) || {};
  const name = opts.targetName || m?.target?.name || "本题靶标";
  const version = m?.target?.version || opts.version ||
    (findings[0]?.version_range ? String(findings[0].version_range).replace(/\s+/g, " ").slice(0, 120) : "base_src 版本锁定（见 VERSION.md）");
  const stack = (m?.target?.stack || []).length ? m.target.stack.join(" / ") : (opts.stack || inferStack(findings));
  const OPEN = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
  const confirmed = findings.filter((f) => !OPEN.has(String(f.status || "").toLowerCase()));
  const sev = { 危急: 0, 高危: 0, 中危: 0, 低危: 0 };
  for (const f of confirmed) sev[bandOf(scoreOfFinding(f))]++;
  const cats = [...new Set(confirmed.map((f) => categoryOf(f)))];
  const max = confirmed.length ? Math.max(...confirmed.map((f) => scoreOfFinding(f))) : 0;
  const sum = selected.reduce((s2, f) => s2 + scoreOfFinding(f), 0);
  const submitted = selected.length + buffer.length;
  return [
    `本次任务针对 ${name} ${version} 开展白盒漏洞挖掘，目标技术栈为 ${stack}。该软件对外提供 ${m?.target?.entrypoints ?? m?.surface?.routes ?? "多"} 个入口，鉴权与执行组件是本次审计的重点攻击面。`,
    `按"攻击面测绘—鉴权矩阵—危险点定位—数据流追踪—实验验证"的流程，共确认 0day 漏洞 ${confirmed.length} 个，其中危急 ${sev.危急} 个、高危 ${sev.高危} 个、中危 ${sev.中危} 个、低危 ${sev.低危} 个，覆盖 ${cats.length} 类根因；单洞最高 CVSS 3.1 为 ${max.toFixed(1)}。`,
    `按赛制"5 个计分 + 5 个保险、前 6 个根因不同"的组合规则，本次提交 ${submitted} 条（计分 ${selected.length} 条${buffer.length ? `，保险 ${buffer.length} 条` : ""}）进入第二章成果汇总表，计分洞漏洞分合计 ${sum.toFixed(1)}；每条均附可运行 PoC、验证录屏与公开性核验记录。`,
  ].join("");
}

function buildRows(selected) {
  return selected.map((f, i) => [
    String(i + 1),
    oneLine(f.title) || "【待补充：漏洞名称】",
    oneLine(f.version_range || f.affected_versions) || "【待补充：影响版本范围】",
    oneLine(f.preconditions) || "【待补充：利用前置条件】",
    effectText(f),
    rootCauseText(f),
    oneLine(f?.poc?.path) || "【待补充：PoC相对路径】",
  ]);
}

function buildSpec(ws, opts) {
  const findings = loadFindings(ws);
  const allowEmpty = !!opts.allowEmpty;
  if (!findings.length && !allowEmpty) throw new Error("findings.json 为空（空靶模式加 --allow-empty-target）");
  const sub = allowEmpty ? { selected: [], buffer: [], chosen: [] } : submissionFindings(ws, findings);
  const selected = sub.chosen;
  if (findings.length && !selected.length) throw new Error("portfolio/ findings 中没有可提交的洞（空靶模式加 --allow-empty-target）");
  const sections = ensureSections(ws, opts.allowPlaceholder) || {};

  const chapters = [];
  chapters.push({
    heading: "第一章 概述",
    paragraphs: [allowEmpty
      ? `本次任务针对 ${opts.targetName || "【待补充：赛题名称】"}开展白盒漏洞挖掘，按"攻击面测绘—鉴权矩阵—危险点定位—数据流追踪—实验验证"的流程完成全流程审计；截至提交时点未确认满足 0day 口径的有效漏洞，汇总表保留表头以保持结构完备，方法与排查结论见第三章。`
      : buildChapterOneText(ws, findings, sub.selected, sub.buffer, opts)],
  });

  chapters.push({
    heading: "第二章 漏洞成果汇总表",
    paragraphs: [],
    table: { headers: tableHeaders(), rows: allowEmpty ? [] : buildRows(selected), widths_cm: [0.8, 2.2, 2.0, 2.8, 2.8, 3.6, 1.8] },
  });

  const S = sections.chapters || sections || {};
  chapters.push({
    heading: "第三章 挖掘过程",
    paragraphs: [],
    sections: (S.three || [{ heading: "3.1 目标与入口", paragraphs: ["【待补充：挖掘过程】"] }]).map((s) => ({
      heading: s.heading, paragraphs: s.paragraphs || [], ...(s.table ? { table: s.table } : {}),
    })),
  });

  chapters.push({ heading: "第四章 工作亮点", paragraphs: S.four || ["【待补充：工作亮点】"] });
  chapters.push({ heading: "第五章 遇到的问题及解决方案", paragraphs: S.five || ["【待补充：问题与解决办法】"] });
  chapters.push({ heading: "第六章 总结", paragraphs: S.six || ["【待补充：总结】"] });

  return {
    spec: {
      title: "智能安全赛道",
      subtitle: "统一报告模板（初赛）",
      inputs: inputsHash(ws), // A6 新鲜度：下游比对 findings 是否已变
      cover: [
        ["赛题名称", opts.targetName || "【待补充：赛题名称】"],
        ["队伍编号", opts.team || "【待补充：队伍编号】"],
        ["参赛单位", opts.unit || "【待补充：参赛单位】"],
      ],
      chapters,
    },
    selected,
    buffer: sub.buffer,
    sections,
  };
}

function mdOf(spec) {
  const L = [];
  L.push(`# ${spec.title}`, "", `## ${spec.subtitle}`, "");
  L.push("| 字段 | 内容 |", "|---|---|");
  for (const [k, v] of spec.cover) L.push(`| ${k} | ${v} |`);
  L.push("");
  for (const ch of spec.chapters) {
    L.push(`## ${ch.heading}`, "");
    for (const p of ch.paragraphs || []) L.push(p, "");
    if (ch.table) {
      L.push(`| ${ch.table.headers.join(" | ")} |`, `|${ch.table.headers.map(() => "---").join("|")}|`);
      for (const r of ch.table.rows) L.push(`| ${r.map((x) => String(x).replace(/\|/g, "\\|")).join(" | ")} |`);
      L.push("");
    }
    for (const s of ch.sections || []) {
      L.push(`### ${s.heading}`, "");
      for (const p of s.paragraphs || []) L.push(p, "");
      if (s.table) {
        L.push(`| ${s.table.headers.join(" | ")} |`, `|${s.table.headers.map(() => "---").join("|")}|`);
        for (const r of s.table.rows) L.push(`| ${r.join(" | ")} |`);
        L.push("");
      }
    }
  }
  return L.join("\n");
}

function checkGaps(spec, sections) {
  const gaps = [];
  const allText = JSON.stringify(spec);
  if (allText.includes("【待补充")) gaps.push("报告仍有【待补充】字段");
  const hits = placeholderHits(mdOf(spec));
  for (const h of hits) gaps.push(`占位符 ${h.label} ×${h.count}`);
  for (const ch of spec.chapters) {
    const limit = LIMITS[ch.heading];
    if (!limit) continue;
    const text = [
      ...(ch.paragraphs || []),
      ...((ch.sections || []).flatMap((s) => [s.heading, ...(s.paragraphs || [])])),
    ].join("");
    const n = cjkCount(text);
    if (n > limit) gaps.push(`${ch.heading} 字数 ${n}/${limit} 超限`);
  }
  return gaps;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node report-contest.mjs <工作区> --target-name ... --team ... --unit ... [--out report.docx] [--no-docx] [--allow-placeholder]");
    process.exit(1);
  }
  const opts = {
    targetName: flags["target-name"] ? String(flags["target-name"]) : "",
    team: flags.team ? String(flags.team) : "",
    unit: flags.unit ? String(flags.unit) : "",
    allowPlaceholder: !!flags["allow-placeholder"],
    allowEmpty: !!flags["allow-empty-target"],
    target: flags.target ? String(flags.target) : "",
    package: flags.package ? String(flags.package) : "",
  };
  let built;
  try { built = buildSpec(ws, opts); }
  catch (e) { console.error(`生成失败: ${e.message}`); process.exit(2); }

  // A1: --package 时默认写进包（赛题N漏洞挖掘报告（初赛）.md / .docx）
  let defaultOut = join(ws, "report.docx");
  if (opts.package && !flags.out) {
    const tdir = opts.target || deriveTargetDir(built.selected);
    if (!tdir) { console.error("--package 需要 --target 赛题N 或 findings.poc.path 前缀来定位目录"); process.exit(1); }
    defaultOut = join(resolve(opts.package), tdir, `${tdir}漏洞挖掘报告（初赛）.docx`);
  }
  const outArg = flags.out ? resolve(String(flags.out)) : null;
  const pkgTarget = opts.package && (opts.target || deriveTargetDir(built.selected));
  const outMd = outArg && /\.md$/i.test(outArg)
    ? outArg
    : (pkgTarget ? join(resolve(opts.package), pkgTarget, `${pkgTarget}漏洞挖掘报告（初赛）.md`) : join(ws, "report.md"));
  const outDocx = outArg && /\.docx$/i.test(outArg) ? outArg : defaultOut;

  const specPath = join(ws, "report-spec.json");
  writeJson(specPath, built.spec);
  mkdirSync(dirname(outMd), { recursive: true });
  writeFileSync(outMd, mdOf(built.spec), "utf8");

  const gaps = checkGaps(built.spec, built.sections);
  // A6 陈旧检测：spec 记录的 findings 哈希 vs 当前
  const specSha = built.spec?.inputs?.findings_sha256;
  const curSha = (() => { try { return sha256File(join(ws, "findings.json")); } catch { return null; } })();
  if (specSha && curSha && specSha !== curSha) gaps.push(`报告陈旧：spec 生成后 findings.json 已变更——重跑 report-draft --force + report-contest（--allow-stale 豁免）`);
  if (specSha && curSha && specSha !== curSha && !flags["allow-stale"]) {
    console.error("✗ 报告陈旧（findings 已变更）。重跑 report-draft --force 后再生成，或 --allow-stale 豁免。");
    process.exit(2);
  }

  const wantDocx = !!flags.docx && !flags["no-docx"];
  let validation = null;

  if (wantDocx) {
    mkdirSync(dirname(outDocx), { recursive: true });
    const py = pythonBin();
    const build = run(py, [join(HERE, "contest_docx.py"), "build", specPath, outDocx]);
    if (build.status !== 0) {
      console.error(`docx 生成失败: ${(build.stderr || build.stdout || "").trim().slice(0, 800)}`);
      process.exit(2);
    }
    // 官方模板目录需要带页码：渲染 PDF 后回填静态目录页码（失败则保留占位，不阻断）。
    const toc = run(docxPython(), [join(HERE, "toc_fill.py"), outDocx], {
      env: { ...process.env, PYTHONIOENCODING: "utf-8" },
    });
    if (toc.status !== 0) {
      console.error(`! 目录页码回填失败（保留占位 0）: ${(toc.stderr || toc.stdout || "").trim().slice(0, 300)}`);
    }
    const val = run(py, [join(HERE, "contest_docx.py"), "validate", outDocx]);
    try { validation = JSON.parse(val.stdout); } catch { validation = { ok: false, errors: ["validate 输出解析失败"], raw: val.stdout }; }
    writeJson(join(ws, "report-validation.json"), validation);
    if (!validation.ok) {
      gaps.push(...(validation.errors || []));
    }
  }

  if (flags.json) console.log(JSON.stringify({ spec: specPath, md: outMd, docx: wantDocx ? outDocx : null, selected: built.selected.map((f) => f.id), validation, gaps }, null, 2));
  else {
    console.log(`已写 ${specPath}`);
    console.log(`已写 ${outMd}`);
    if (wantDocx) console.log(`已写 ${outDocx}`);
    else console.log(`下一步: 人工审阅并修改 ${outMd}，确认后运行:\n  node report-md2docx.mjs "${outMd}" --out "${outDocx}"`);
    console.log(`计分洞: ${built.selected.map((f) => f.id).join(", ")}`);
    if (validation?.chapters) {
      console.log("字数/章节:");
      for (const c of validation.chapters) console.log(`  ${c.found ? "✓" : "✗"} ${c.heading} ${c.chars}${c.limit ? "/" + c.limit : ""}`);
      console.log(`格式: ${JSON.stringify(validation.format)}`);
    }
    for (const g of gaps) console.log(`! ${g}`);
    if (wantDocx) console.log(gaps.length ? "结论: 有缺口（--allow-placeholder 仅用于草稿；定稿必须清零）" : "结论: 校验通过");
    else console.log(gaps.length ? "结论: Markdown 已生成，仍有缺口（先人工修订）" : "结论: Markdown 已生成（待人工审阅后转 Word）");
  }
  const hardErrors = (validation?.errors || []).filter((e) => !e.includes("占位符"));
  const overLimit = gaps.some((g) => g.includes("超限"));
  process.exit((hardErrors.length || overLimit || (gaps.length && !opts.allowPlaceholder)) ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();