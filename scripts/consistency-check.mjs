#!/usr/bin/env node
// consistency-check.mjs — 报告 ↔ findings ↔ 成果包 三方一致性
// 赛制报告"成果与技术关联性"：汇总表漏洞须能由挖掘过程推出；成因/前置条件须与实测一致；
// 定级与影响描述须与录屏/PoC 实测深度吻合。
// 用法:
//   node consistency-check.mjs <工作区> --docx <report.docx> [--package <成果根目录>] [--json] [--strict]
// 退出码: 0=一致; 2=存在不一致/缺证

import { join, resolve, basename } from "node:path";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  loadFindings, scoreOfFinding, readJson, parseArgs, pythonBin, run,
  placeholderHits, isMainModule, normId, sha256File,
} from "./contest-lib.mjs";

const HERE = fileURLToPath(new URL(".", import.meta.url));

function extractDocx(path) {
  const r = run(pythonBin(), [join(HERE, "contest_docx.py"), "extract", path]);
  if (r.status !== 0) throw new Error((r.stderr || r.stdout || "extract 失败").slice(0, 500));
  return JSON.parse(r.stdout);
}

function norm(s) { return String(s || "").replace(/\\/g, "/").replace(/\s+/g, "").toLowerCase(); }

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  const docx = flags.docx ? resolve(String(flags.docx)) : join(ws, "report.docx");
  const pkg = flags.package ? resolve(String(flags.package)) : ws;
  if (!pos[0] || !existsSync(ws) || !existsSync(docx)) {
    console.error("用法: node consistency-check.mjs <工作区> --docx <report.docx> [--package <成果根目录>] [--json] [--strict]");
    process.exit(1);
  }
  const findings = loadFindings(ws);
  const pf = readJson(join(ws, "portfolio.json"), null);
  const selectedIds = pf?.selected?.map((s) => s.id) || [];
  const bufferIds = pf?.buffer?.map((s) => s.id) || [];
  const selected = selectedIds.length ? selectedIds.map((id) => findings.find((f) => f.id === id)).filter(Boolean) : findings.slice(0, 5);
  // 提交清单 = 计分 + buffer；报告表应有同样行数（buffer 顶上时才有对应行）
  const submission = bufferIds.length ? [...selected, ...bufferIds.map((id) => findings.find((f) => f.id === id)).filter(Boolean)] : selected;

  let doc;
  try { doc = extractDocx(docx); } catch (e) { console.error(e.message); process.exit(2); }
  const table = (doc.tables || []).find((t) => t.cols === 7);
  const errors = [], warnings = [], rows = [];

  if (!table) errors.push("报告中没有 7 列汇总表");
  const dataRows = table ? table.rows.slice(1) : [];
  if (table && dataRows.length !== submission.length) {
    errors.push(`汇总表数据行 ${dataRows.length} 行，提交清单 ${submission.length} 条（计分 ${selected.length} + buffer ${bufferIds.length}）——应一一对应`);
  }

  const findRow = (f) => {
    const poc = norm(f?.poc?.path);
    const title = norm(f.title).slice(0, 16);
    return dataRows.find((r) => (poc && r.some((c) => norm(c) === poc || norm(c).endsWith(poc))) || (title && norm(r[1]).includes(title)));
  };

  for (const f of submission) {
    const row = findRow(f);
    const item = { id: f.id, title: f.title, found: !!row, issues: [] };
    if (!row) {
      item.issues.push("汇总表找不到对应行（按 PoC 路径/标题匹配）");
    } else {
      const [idx, name, ver, pre, eff, cause, pocPath] = row;
      if (!ver || ver.includes("待补充")) item.issues.push("影响版本范围缺失");
      else if (f.version_range && !norm(ver).includes(norm(f.version_range)) && !norm(f.version_range).includes(norm(ver))) item.issues.push(`版本范围不一致：报告「${ver}」/ findings「${f.version_range}」`);
      if (!pre || pre.includes("待补充")) item.issues.push("利用前置条件缺失");
      if (!eff || eff.includes("待补充")) item.issues.push("使用效果缺失");
      const score = scoreOfFinding(f);
      if (score && !norm(eff).includes(score.toFixed(1))) item.issues.push(`使用效果未写 CVSS 分值 ${score.toFixed(1)}`);
      if (!cause || cause.includes("待补充")) item.issues.push("漏洞成因缺失");
      const rcFile = f?.root_cause?.file;
      if (rcFile && !norm(cause).includes(norm(basename(rcFile)))) item.issues.push(`成因未包含缺陷文件 ${basename(rcFile)}`);
      if (!pocPath || pocPath.includes("待补充")) item.issues.push("PoC 相对路径缺失");
      else {
        const p = join(pkg, pocPath);
        if (!existsSync(p)) item.issues.push(`PoC 路径在成果包中不存在: ${pocPath}`);
      }
    }
    const vp = f?.video?.path;
    if (!vp) item.issues.push("findings 缺 video.path（录屏未登记）");
    else if (!existsSync(join(pkg, vp))) item.issues.push(`录屏在成果包中不存在: ${vp}`);
    item.issues.forEach((x) => errors.push(`${f.id}: ${x}`));
    rows.push(item);
  }

  // 反向映射：报告表每一行都必须能对应回 findings（防"表里有、库里无"）
  for (const r of dataRows) {
    const pocCell = norm(r[6] || "");
    const hit = findings.find((f) => {
      const p = norm(f?.poc?.path);
      return p && (p === pocCell || p.endsWith(pocCell) || pocCell.endsWith(p));
    });
    if (!hit) errors.push(`汇总表存在 findings 中没有的行：${String(r[1] || "").slice(0, 20)} / ${r[6] || "无 PoC 路径"}`);
  }

  const ph = placeholderHits(doc.full_text || "");
  for (const h of ph) errors.push(`报告含占位符 ${h.label} ×${h.count}`);

  // ── A6 报告陈旧：report-spec.json 记录的 findings 哈希 vs 当前 ──
  const spec = readJson(join(ws, "report-spec.json"), null);
  const specSha = spec?.inputs?.findings_sha256;
  const curSha = (() => { try { return sha256File(join(ws, "findings.json")); } catch { return null; } })();
  if (specSha && curSha && specSha !== curSha) {
    errors.push(`报告陈旧：report-spec 生成后 findings.json 已变更（spec ${specSha.slice(0, 8)}… / 当前 ${curSha.slice(0, 8)}…）——重跑 report-draft --force + report-contest`);
  }

  // ── B4 第一章计数对账：报告数字 vs findings/selected 统计 ──
  const ch1 = (doc.paragraphs || []).filter((p) => p.chapter === "第一章 概述").map((p) => p.text).join("");
  const statOf = (re) => new RegExp(`${re}\\s*(\\d+)\\s*个`).exec(ch1);
  const OPEN = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
  const confirmed = findings.filter((f) => !OPEN.has(String(f.status || "").toLowerCase()));
  const expTotal = confirmed.length, expSel = selected.length;
  const mTotal = statOf("确认 0day 漏洞");
  if (mTotal && Number(mTotal[1]) !== expTotal) errors.push(`第一章"确认 0day 漏洞 ${mTotal[1]} 个"与 findings 统计 ${expTotal} 不一致`);
  if (!mTotal && ch1) warnings.push(`第一章未写"确认 0day 漏洞 N 个"——无法对账`);
  const mSub = new RegExp("提交\\s*(\\d+)\\s*条").exec(ch1);
  const mSel = new RegExp("选取\\s*(\\d+)\\s*条").exec(ch1);
  const stated = mSub ? Number(mSub[1]) : (mSel ? Number(mSel[1]) : null);
  const expectedSub = submission.length;
  if (stated != null && stated !== expectedSub && stated !== expSel) {
    errors.push(`第一章"提交/选取 ${stated} 条"与提交清单 ${expectedSub} 条（计分 ${expSel} + buffer）不一致`);
  } else if (stated === expSel && bufferIds.length) {
    warnings.push(`第一章仍写 ${expSel} 条（buffer 未计入文案）——建议 report-draft --force 后重生成，确保"提交 ${expectedSub} 条"与表格一致`);
  }

  // ── B6 版本口径：method.target.version ↔ findings.version_range ↔ 表格 ──
  const methodVersion = readJson(join(ws, "method.json"), null)?.target?.version;
  if (methodVersion) {
    for (const f of selected) {
      const vr = String(f?.version_range || "");
      if (vr && !vr.includes(methodVersion) && !methodVersion.includes(vr)) {
        warnings.push(`${f.id}: version_range "${vr}" 与 method.target.version "${methodVersion}" 不一致（对齐口径）`);
      }
    }
  }

  // ── B9 编号闭环：PoC 序号 ↔ 录屏序号（一洞一 PoC 一录屏） ──
  for (const f of selected) {
    const pIdx = /PoC\s*0*(\d+)\//i.exec(String(f?.poc?.path || "")) || /poc\s*0*(\d+)\.(?:py|sh)$/i.exec(String(f?.poc?.path || ""));
    const vIdx = /漏洞\s*0*(\d+)\.mp4$/i.exec(String(f?.video?.path || ""));
    if (pIdx && vIdx && Number(pIdx[1]) !== Number(vIdx[1])) {
      errors.push(`${f.id}: PoC 编号 ${pIdx[1]} 与录屏编号 ${vIdx[1]} 不一致（${f.poc.path} vs ${f.video.path}）`);
    }
    // B10 视频 sha 对账（记录了才比）
    const sha = f?.video?.sha256;
    if (sha) {
      const p = join(pkg, String(f?.video?.path || ""));
      if (existsSync(p)) {
        const actual = sha256File(p);
        if (actual !== sha) errors.push(`${f.id}: findings.video.sha256 与实际文件不符（重录后未回写）`);
      }
    }
  }

  const out = { docx, package: pkg, selected: selected.map((f) => f.id), table_rows: dataRows.length, rows, placeholders: ph, errors, warnings };
  writeFileSync(join(ws, "consistency.json"), JSON.stringify(out, null, 2), "utf8");

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`报告: ${docx}`);
    console.log(`计分洞 ${selected.length} 条 / 表格数据行 ${dataRows.length} 行`);
    for (const r of rows) console.log(`${r.found && !r.issues.length ? "✓" : "✗"} ${r.id} ${r.title}${r.issues.length ? " — " + r.issues.join("；") : ""}`);
    for (const h of ph) console.log(`✗ 占位符 ${h.label} ×${h.count}`);
    console.log(errors.length ? `结论: ${errors.length} 处不一致` : "结论: 三方一致");
  }
  process.exit(errors.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();