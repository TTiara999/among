#!/usr/bin/env node
// findings-sync.mjs — 把 among 原生产物（notes.md 发现表 / findings-registry.json / experiment-results / novelty）
//                      合并进 findings.json v2（赛制数据契约），并用 findings-schema.json 做 lint。
// 修缺陷 A2：findings.json 此前是手工孤岛，among 自己的发现表与 v2 契约不同构。
// 用法:
//   node findings-sync.mjs <工作区> [--target 赛题N] [--force] [--lint-only] [--json]
//   --force      从源重建自动字段（title/status/severity/root_cause.file/line），手填字段仍保留
//   --lint-only  只校验现有 findings.json，不写
//   --target     分配 PoC/录屏编号（赛题N/PoC/PoCi、赛题N/验证录屏/漏洞i.mp4）
// 退出码: 0=通过; 1=用法错误; 2=lint ERROR

import { join, resolve, dirname } from "node:path";
import { existsSync, readFileSync, writeFileSync, readdirSync, renameSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  readJson, writeJson, parseArgs, normId, loadFindings, lintFindings, isMainModule, nowIso,
} from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCHEMA = readJson(join(HERE, "..", "references", "findings-schema.json"), null);

const STATUS_MAP = { confirmed: "confirmed", dismissed: "dismissed", open_proof_gap: "open_proof_gap", playbooked: "confirmed", candidate: "candidate" };

function normPath(s) { return String(s || "").replace(/\\/g, "/").replace(/^\.\//, "").trim().toLowerCase(); }

function notesRows(ws) {
  const p = join(ws, "notes.md");
  if (!existsSync(p)) return [];
  const rows = readFileSync(p, "utf8").split(/\r?\n/).filter((l) => /^\|\s*F-\d+/i.test(l) && !/^\|\s*编号/.test(l));
  return rows.map((l) => {
    const c = l.split("|").map((x) => x.trim());
    // | F-XX | title | location | severity | tier | status |
    const loc = c[3] || "";
    const m = /^(.*?):(\d+)$/.exec(loc);
    return {
      id: normId(c[1]), title: c[2] || "", location: loc,
      root_cause: m ? { file: m[1], line: Number(m[2]) } : {},
      severity: c[4] || "", status: c[6] || "",
    };
  });
}

function registryEntries(ws) {
  const j = readJson(join(ws, "findings-registry.json"), null);
  const e = j?.entries || {};
  return Object.values(e).map((x) => ({
    file: normPath(x.file), line: x.line, key: x.key,
    status: STATUS_MAP[x.status] || "candidate",
    sev: x.sev, why: x.why, excerpt: x.excerpt,
  }));
}

function experimentRows(ws) {
  const j = readJson(join(ws, "experiment-results.json"), null);
  return Array.isArray(j?.findings) ? j.findings : [];
}

function noveltyDb(ws) {
  return readJson(join(ws, "novelty.json"), null)?.findings || {};
}

function pocFiles(ws) {
  const d = join(ws, "poc");
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /\.(py|sh)$/i.test(f));
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node findings-sync.mjs <工作区> [--target 赛题N] [--force] [--lint-only] [--json]");
    process.exit(1);
  }
  const findingsPath = join(ws, "findings.json");
  const base = loadFindings(ws); // 归一化（含默认空对象）
  const raw = readJson(findingsPath, []);
  const rawArr = Array.isArray(raw) ? raw : raw.findings || [];
  const force = !!flags.force;
  const target = flags.target ? String(flags.target).replace(/[\\/]+$/, "") : null;

  if (flags["lint-only"]) {
    const r = lintFindings(rawArr, SCHEMA);
    writeJson(join(ws, "findings-lint.json"), { checked_at: nowIso(), findings: rawArr.length, ...r });
    report(r, rawArr.length);
    process.exit(r.errors.length ? 2 : 0);
  }

  const notes = notesRows(ws);
  const registry = registryEntries(ws);
  const experiment = experimentRows(ws);
  const novelty = noveltyDb(ws);
  const pocs = pocFiles(ws);

  const byId = new Map(rawArr.map((f) => [normId(f.id), f]));
  const nextId = () => {
    let max = 0;
    for (const f of rawArr) { const m = /^F-(\d+)$/i.exec(String(f.id)); if (m) max = Math.max(max, Number(m[1])); }
    return `F-${String(max + 1).padStart(2, "0")}`;
  };

  // 1) notes 行 → 补/建
  for (const n of notes) {
    let f = byId.get(n.id);
    if (!f) { f = { id: n.id }; byId.set(n.id, f); rawArr.push(f); }
    if (force || !f.title) f.title = n.title || f.title;
    if (force || !f.status) f.status = (STATUS_MAP[String(n.status).toLowerCase()] || n.status || "candidate").toLowerCase();
    if (force || !f.severity) f.severity = n.severity || f.severity;
    if (n.root_cause?.file) {
      f.root_cause = f.root_cause || {};
      if (force || !f.root_cause.file) f.root_cause.file = n.root_cause.file;
      if (force || f.root_cause.line == null) f.root_cause.line = n.root_cause.line;
    }
  }

  // 2) registry：按 file+line 匹配，未匹配则新建（候选）
  for (const r of registry) {
    let f = rawArr.find((x) => normPath(x?.root_cause?.file) === r.file && Number(x?.root_cause?.line) === Number(r.line));
    if (!f) {
      const id = nextId();
      f = {
        id, title: r.why ? `${r.why}` : `候选 ${r.key}`,
        status: r.status,
        root_cause: { file: r.file, line: r.line, mechanism: r.excerpt || r.why || "" },
      };
      byId.set(id, f); rawArr.push(f);
    } else {
      if (force || !f.status) f.status = r.status;
      f.root_cause = f.root_cause || {};
      if ((force || !f.root_cause.file) && r.file) f.root_cause.file = r.file;
      if ((force || f.root_cause.line == null) && r.line != null) f.root_cause.line = r.line;
      if ((force || !f.root_cause.mechanism) && r.excerpt) f.root_cause.mechanism = r.excerpt;
    }
  }

  // 3) experiment：verdict/定级回填
  for (const e of experiment) {
    const f = byId.get(normId(e.id));
    if (!f) continue;
    if ((force || !f.effect) && e.verdict) f.effect = `实验断言：${e.verdict}`;
    if (!f.status && /影响成立/.test(String(e.verdict))) f.status = "confirmed";
    if ((force || !f.severity) && e.severity) f.severity = e.severity;
  }

  // 4) novelty 回填（novelty.json 为权威）
  for (const [id, rec] of Object.entries(novelty)) {
    const f = byId.get(normId(id));
    if (f && rec?.result) f.novelty = { ...(f.novelty || {}), ...rec };
  }

  // 5) poc 编号 + video 编号（--target 时按数组顺序分配）
  rawArr.forEach((f, i) => {
    const n = i + 1;
    const fid = normId(f.id);
    const pocFile = pocs.find((p) => new RegExp(`^${fid}\\b`, "i").test(p)) || pocs.find((p) => new RegExp(`^F-?0*${n}\\b`, "i").test(p));
    if (pocFile) {
      f.poc = f.poc || {};
      if (force || !f.poc.lang) f.poc.lang = /\.sh$/i.test(pocFile) ? "bash" : "python";
      if (force || !f.poc.run) f.poc.run = /\.sh$/i.test(pocFile) ? `bash poc${n}.sh` : `python3 poc${n}.py`;
    }
    if (target) {
      f.poc = f.poc || {};
      f.video = f.video || {};
      if (force || !f.poc.path) f.poc.path = `${target}/PoC/PoC${n}/poc${n}${f.poc.lang === "bash" || /\.sh$/i.test(pocFile || "") ? ".sh" : ".py"}`;
      if (force || !f.video.path) f.video.path = `${target}/验证录屏/漏洞${n}.mp4`;
    }
  });

  // 原子写
  const tmp = findingsPath + ".tmp";
  writeFileSync(tmp, JSON.stringify(rawArr, null, 2), "utf8");
  renameSync(tmp, findingsPath);

  const r = lintFindings(rawArr, SCHEMA);
  writeJson(join(ws, "findings-lint.json"), { checked_at: nowIso(), findings: rawArr.length, sources: { notes: notes.length, registry: registry.length, experiment: experiment.length, novelty: Object.keys(novelty).length }, ...r });

  if (flags.json) console.log(JSON.stringify({ findings: rawArr.length, ...r }, null, 2));
  else {
    console.log(`findings.json: ${rawArr.length} 条（notes ${notes.length} / registry ${registry.length} / experiment ${experiment.length} / novelty ${Object.keys(novelty).length}）`);
    report(r, rawArr.length);
  }
  process.exit(r.errors.length ? 2 : 0);
}

function report(r, n) {
  for (const e of r.errors) console.log(`✗ ${e}`);
  for (const w of r.warnings) console.log(`! ${w}`);
  console.log(`lint: ${r.errors.length} ERROR / ${r.warnings.length} WARN / 共 ${n} 条`);
}

if (isMainModule(import.meta.url)) main();