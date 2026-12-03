#!/usr/bin/env node
// poc-lint.mjs — PoC 可运行性静态门（修缺陷 A3：此前从不验证 PoC 能否运行）
// 检查: 语法（bash -n / python ast.parse）/ shebang / CRLF / 硬编码地址与绝对路径 / run 说明非空 / run.sh 语法
// 用法:
//   node poc-lint.mjs <赛题N 目录 | 成果根目录> [--json]
// 退出码: 0=通过; 1=用法错误; 2=存在 ERROR（语法错/缺脚本/说明为空）

import { join, resolve, basename, extname } from "node:path";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { run, parseArgs, isMainModule, pythonBin } from "./contest-lib.mjs";

const TARGET_RE = /^赛题\s*\d+$/;

function listPocDirs(root) {
  const out = [];
  const rec = (d) => {
    let entries = [];
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (TARGET_RE.test(e.name)) { rec(join(d, e.name)); continue; }
      if (!/^PoC/i.test(e.name)) continue;
      const sub = join(d, e.name);
      // PoC/ 容器目录：若含 PoC1..N 子目录则下钻到叶子；否则自身即叶子
      let children = [];
      try { children = readdirSync(sub, { withFileTypes: true }).filter((x) => x.isDirectory() && /^PoC/i.test(x.name)); } catch { /* ignore */ }
      if (children.length) for (const c of children) out.push(join(sub, c.name));
      else out.push(sub);
    }
  };
  rec(root);
  return out;
}

function pySyntax(file) {
  // ast.parse 不落盘（py_compile 会写 __pycache__ 污染成果包）
  const r = run(pythonBin(), ["-c", "import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8',errors='replace').read())", file]);
  return { ok: r.status === 0, err: (r.stderr || "").split("\n").slice(-3).join(" ").slice(0, 200) };
}

function shSyntax(file) {
  const r = run("bash", ["-n", file]);
  return { ok: r.status === 0, err: (r.stderr || "").split("\n").slice(-3).join(" ").slice(0, 200) };
}

function lintScript(file) {
  const errors = [], warnings = [];
  const text = readFileSync(file, "utf8");
  const ext = extname(file).toLowerCase();
  if (ext === ".sh") {
    if (!/^#!.*(bash|sh)\s*$/m.test(text.split("\n")[0] || "")) warnings.push(`${basename(file)}: 缺 bash shebang（#!/usr/bin/env bash）`);
    if (text.includes("\r\n")) errors.push(`${basename(file)}: CRLF 行尾——bash shebang 会失效，请转 LF`);
    const s = shSyntax(file);
    if (!s.ok) errors.push(`${basename(file)}: bash -n 语法失败 ${s.err}`);
  } else if (ext === ".py") {
    const s = pySyntax(file);
    if (!s.ok) errors.push(`${basename(file)}: Python 语法失败 ${s.err}`);
    if (text.includes("\r\n")) warnings.push(`${basename(file)}: CRLF 行尾（建议 LF）`);
  } else {
    errors.push(`${basename(file)}: 不是 .py/.sh`);
  }
  // 硬编码扫描（127.0.0.1/localhost 之外的外网地址、Windows 绝对路径）
  const hard = text.match(/https?:\/\/(?!127\.0\.0\.1|localhost|0\.0\.0\.0)[\w.-]+/g);
  if (hard) warnings.push(`${basename(file)}: 硬编码地址 ${[...new Set(hard)].slice(0, 3).join(", ")}——建议参数化`);
  const abs = text.match(/[CD]:\\{1,2}[\w\\.-]+/);
  if (abs) warnings.push(`${basename(file)}: 含本机绝对路径 ${abs[0]}——评审环境不可复现`);
  if (/(password|token|api[_-]?key)\s*=\s*["'][^"']{6,}/i.test(text)) warnings.push(`${basename(file)}: 疑似内嵌凭据（脱敏或用环境变量）`);
  return { errors, warnings };
}

function lintPocDir(dir) {
  const errors = [], warnings = [], scripts = [];
  const name = basename(dir);
  const files = readdirSync(dir).filter((f) => /\.(py|sh|txt|md)$/i.test(f));
  const codeFiles = files.filter((f) => /\.(py|sh)$/i.test(f) && !/^(run|start|readme|使用说明|运行说明)/i.test(f));
  if (!codeFiles.length) { errors.push(`${name}: 没有 PoC 脚本（.py/.sh，run.sh 不算）`); return { dir: name, scripts, errors, warnings }; }
  const runFiles = files.filter((f) => /^(run|start|readme|使用说明|运行说明)/i.test(f));
  for (const f of codeFiles) {
    scripts.push(f);
    const r = lintScript(join(dir, f));
    errors.push(...r.errors); warnings.push(...r.warnings);
  }
  if (!runFiles.length) errors.push(`${basename(dir)}: 缺 run.sh/README（运行说明）`);
  else {
    const rf = runFiles.find((f) => /\.sh$/i.test(f));
    if (rf) {
      const text = readFileSync(join(dir, rf), "utf8");
      if (text.replace(/#!/g, "").trim().length < 10) errors.push(`${rf}: 运行说明为空壳`);
      if (text.includes("\r\n")) errors.push(`${rf}: CRLF 行尾——bash 无法执行，请转 LF`);
      const s = shSyntax(join(dir, rf));
      if (!s.ok) errors.push(`${rf}: bash -n 语法失败 ${s.err}`);
      const anyMention = codeFiles.some((c) => text.includes(c.replace(/\.[^.]+$/, "")) || text.includes(c));
      if (!anyMention) warnings.push(`${rf}: 未引用同目录 PoC 脚本名`);
    }
    const doc = runFiles.find((f) => /\.(txt|md)$/i.test(f));
    if (doc && readFileSync(join(dir, doc), "utf8").trim().length < 20) errors.push(`${doc}: 说明文档为空壳`);
  }
  return { dir: basename(dir), scripts, errors, warnings };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const root = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(root)) {
    console.error("用法: node poc-lint.mjs <赛题N 目录 | 成果根目录> [--json]");
    process.exit(1);
  }
  const pocDirs = listPocDirs(root);
  if (!pocDirs.length) {
    const single = existsSync(join(root, "poc")) ? join(root, "poc") : null;
    if (!single) { console.error("未发现 PoC 目录（赛题N/PoC/PoC*）"); process.exit(2); }
    pocDirs.push(single);
  }
  const results = pocDirs.map(lintPocDir);
  const errors = results.flatMap((r) => r.errors.map((e) => `${r.dir}: ${e}`));
  const warnings = results.flatMap((r) => r.warnings.map((w) => `${r.dir}: ${w}`));
  const out = { checked_at: new Date().toISOString(), root, poc_dirs: results.length, scripts: results.reduce((s, r) => s + r.scripts.length, 0), results, errors, warnings };
  // 台账写工作区侧（不污染成果包）：与 root 同级
  try { writeFileSync(join(root, "..", "poc-lint.json"), JSON.stringify(out, null, 2), "utf8"); } catch { /* ignore */ }

  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`PoC 目录 ${results.length} 个 / 脚本 ${out.scripts} 个`);
    for (const e of errors) console.log(`✗ ${e}`);
    for (const w of warnings) console.log(`! ${w}`);
    console.log(errors.length ? `结论: ${errors.length} 项硬错误` : warnings.length ? "结论: 语法通过，有告警" : "结论: 通过");
  }
  process.exit(errors.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();