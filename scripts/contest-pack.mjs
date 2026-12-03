#!/usr/bin/env node
// contest-pack.mjs — 赛制成果包构建/校验（四类必交件 + 命名 + 大小 + 可解析 + sha256）
// 赛制 8.1：必交件 = 漏洞 PoC、验证录屏、漏洞挖掘报告、AI 会话记录，缺一判定无效提交；
//           PoC 仅 Python/Bash；报告 docx；录屏 MP4 ≤500MB；会话 JSONL；全部打包 zip。
// 用法:
//   node contest-pack.mjs <成果根目录> --team T001 --unit "XX单位" --date 20261211 \
//        [--out xx.zip] [--min-targets 5] [--dry-run] [--skip-media] [--json]
// 根目录可以是已命名的 staging 目录，也可以是含 赛题1..5 的普通目录（会自动建 staging）。
// 退出码: 0=通过并出包; 2=存在硬错误（不出包）; 1=用法错误

import { join, resolve, basename, dirname, relative } from "node:path";
import { existsSync, readFileSync, writeFileSync, mkdirSync, cpSync, statSync, unlinkSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  parseArgs, sha256File, walkFiles, listDirs, listFiles, writeJson,
  run, pythonBin, isMainModule,
} from "./contest-lib.mjs";
import { auditSession, verifyChain } from "./session-chain.mjs";
import { checkVideo } from "./video-check.mjs";

const TARGET_RE = /^赛题\s*([1-9])$/;
const DOCX_SCRIPT = fileURLToPath(new URL("./contest_docx.py", import.meta.url));

function validatePocDir(dir) {
  const errors = [], warnings = [];
  const files = listFiles(dir);
  // PoC 脚本 = .py/.sh 且不是 run/readme/说明类文件（run.sh 不是 PoC）
  const scripts = files.filter((f) => /\.(py|sh)$/i.test(f) && !/^(run|start|readme|使用说明|运行说明)/i.test(f));
  if (!scripts.length) errors.push("没有 .py/.sh PoC 脚本");
  const hasRun = files.some((f) => /^(run|start|README|readme|使用说明|运行说明)/i.test(f));
  for (const s of scripts) {
    const p = join(dir, s);
    const text = readFileSync(p, "utf8").slice(0, 4000);
    const hasUsage = /运行|usage|Usage|argv|argparse|--target|参数/i.test(text + files.join(" "));
    if (!hasRun && !hasUsage) errors.push(`${s} 未发现运行说明（同目录 README/run.sh 或脚本内 usage）`);
    if (statSync(p).size === 0) warnings.push(`${s} 为空文件`);
  }
  return { scripts, errors, warnings };
}

function validateDocx(docx) {
  const r = run(pythonBin(), [DOCX_SCRIPT, "validate", docx]);
  try { return { code: r.status, json: JSON.parse(r.stdout) }; }
  catch { return { code: r.status, json: null, raw: (r.stderr || r.stdout || "").slice(0, 400) }; }
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const root = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(root)) {
    console.error("用法: node contest-pack.mjs <成果根目录> --team T001 --unit \"XX单位\" --date 20261211 [--out xx.zip] [--dry-run] [--skip-media]");
    process.exit(1);
  }
  const team = String(flags.team || "队伍编号");
  const unit = String(flags.unit || "参赛单位");
  const date = String(flags.date || new Date().toISOString().slice(0, 10).replace(/-/g, ""));
  const minTargets = Number(flags["min-targets"] || 5);
  const skipMedia = !!flags["skip-media"];

  const contentRoot = TARGET_RE.test(basename(root)) ? dirname(root) : root;
  const targetDirs = listDirs(contentRoot)
    .filter((d) => TARGET_RE.test(d))
    .sort((a, b) => Number(TARGET_RE.exec(a)[1]) - Number(TARGET_RE.exec(b)[1]));
  const errors = [], warnings = [], targets = [];

  if (targetDirs.length < minTargets) errors.push(`只找到 ${targetDirs.length} 个赛题目录，要求至少 ${minTargets} 个`);

  for (const td of targetDirs) {
    const dir = join(contentRoot, td);
    const t = { target: td, dir, errors: [], warnings: [], items: {} };

    // 1) AI 会话记录（schema + A5 哈希链 sidecar 校验）
    const sessionDir = join(dir, "AI会话记录");
    const jsonls = existsSync(sessionDir) ? listFiles(sessionDir, /\.jsonl$/i) : [];
    if (!jsonls.length) t.errors.push("缺 AI会话记录/*.jsonl");
    else {
      const audits = jsonls.map((f) => ({ file: f, ...auditSession(join(sessionDir, f)) }));
      t.items.sessions = audits.map((a) => ({ file: a.file, lines: a.lines, models: a.models, errors: a.errors }));
      for (const a of audits) for (const e of a.errors) t.errors.push(`会话 ${a.file}: ${e}`);
      if (!audits.some((a) => a.lines > 0)) t.errors.push("会话记录为空");
      // A5: 哈希链 sidecar 存在且校验通过（缺失按硬错误，除非 --allow-no-chain）
      for (const f of jsonls) {
        const chainFile = [`${f}.chain.json`, `${f.replace(/\.jsonl$/i, "")}.chain.json`, "chain.json"]
          .map((x) => join(sessionDir, x)).find((p) => existsSync(p));
        if (!chainFile) {
          if (flags["allow-no-chain"]) t.warnings.push(`会话 ${f}: 缺哈希链 sidecar（--allow-no-chain 已豁免，需在报告中说明）`);
          else t.errors.push(`会话 ${f}: 缺哈希链 sidecar——先跑 session-chain --chain`);
          continue;
        }
        const r = verifyChain(join(sessionDir, f), chainFile);
        if (!r.ok) for (const p of r.problems) t.errors.push(`会话 ${f}: 链校验失败——${p}`);
        else {
          const rec = t.items.sessions.find((s) => s.file === f);
          if (rec) rec.chain_ok = true;
        }
      }
    }

    // 2) PoC
    const pocRoot = join(dir, "PoC");
    const pocDirs = existsSync(pocRoot) ? listDirs(pocRoot).filter((d) => /^PoC/i.test(d)) : [];
    if (!pocDirs.length) t.errors.push("缺 PoC/PoC*/ 目录");
    else {
      t.items.pocs = [];
      for (const pd of pocDirs) {
        const r = validatePocDir(join(pocRoot, pd));
        t.items.pocs.push({ dir: pd, scripts: r.scripts });
        for (const e of r.errors) t.errors.push(`PoC/${pd}: ${e}`);
        for (const w of r.warnings) t.warnings.push(`PoC/${pd}: ${w}`);
      }
    }

    // 3) 验证录屏
    const vidDir = join(dir, "验证录屏");
    const vids = existsSync(vidDir) ? listFiles(vidDir, /\.mp4$/i) : [];
    if (!vids.length) t.errors.push("缺 验证录屏/*.mp4");
    else {
      t.items.videos = [];
      for (const v of vids) {
        if (skipMedia) { t.items.videos.push({ file: v, skipped: true }); continue; }
        const r = checkVideo(join(vidDir, v), { maxMB: 500 });
        t.items.videos.push({ file: v, ok: r.ok, size_mb: r.info.size_mb, duration: r.info.duration });
        for (const e of r.errors) t.errors.push(`录屏 ${v}: ${e}`);
        for (const w of r.warnings) t.warnings.push(`录屏 ${v}: ${w}`);
      }
      for (const v of vids) if (!/^漏洞\s*\d+\.mp4$/i.test(v)) t.warnings.push(`录屏命名非 漏洞N.mp4: ${v}`);
      if (pocDirs.length && vids.length && pocDirs.length !== vids.length) t.warnings.push(`PoC ${pocDirs.length} 个 / 录屏 ${vids.length} 段不一致（建议一洞一 PoC 一录屏）`);
    }

    // 4) 报告 docx
    const docxs = listFiles(dir, /\.docx$/i);
    if (!docxs.length) t.errors.push("缺 赛题N漏洞挖掘报告（初赛）.docx");
    else {
      const preferred = docxs.find((d) => d.includes(td)) || docxs[0];
      if (!preferred.includes(td)) {
        const msg = `报告文件名未含赛题名: ${preferred}（应为 ${td}漏洞挖掘报告（初赛）.docx）`;
        if (flags.strict) t.errors.push(msg); else t.warnings.push(msg);
      }
      const v = validateDocx(join(dir, preferred));
      t.items.report = { file: preferred, ok: !!v.json?.ok, errors: v.json?.errors || [] };
      if (!v.json) t.errors.push(`报告校验失败: ${v.raw || "python-docx 不可用"}`);
      else for (const e of v.json.errors) t.errors.push(`报告 ${preferred}: ${e}`);
    }

    for (const e of t.errors) errors.push(`${td}: ${e}`);
    for (const w of t.warnings) warnings.push(`${td}: ${w}`);
    targets.push(t);
  }

  // C7: --workspace 时内嵌一致性校验（单命令也能查报告↔证据↔包）
  if (flags.workspace) {
    const wsAbs = resolve(String(flags.workspace));
    const docxCand = targets.map((t) => t.items.report?.file ? join(t.dir, t.items.report.file) : null).find((p) => p && existsSync(p));
    if (!docxCand) errors.push("--workspace：包内找不到报告 docx，无法做一致性校验");
    else if (existsSync(wsAbs)) {
      const script = fileURLToPath(new URL("./consistency-check.mjs", import.meta.url));
      const r = run(process.execPath, [script, wsAbs, "--docx", docxCand, "--package", contentRoot]);
      if (r.status !== 0) {
        const lines = (r.stdout || "").split(/\r?\n/).filter((l) => l.startsWith("✗") || l.includes("不一致") || l.includes("✗"));
        errors.push(`一致性校验失败: ${lines.slice(0, 5).join(" | ") || "详见 consistency.json"}`);
      }
    } else errors.push(`--workspace 目录不存在: ${wsAbs}`);
  }

  // manifest（只登记赛题目录内文件）
  const allFiles = walkFiles(contentRoot, (p) => /[\\/]赛题\s*\d+[\\/]/.test(p));
  const manifest = allFiles.map((p) => ({
    path: relative(contentRoot, p).split("\\").join("/"),
    size: statSync(p).size,
    sha256: sha256File(p),
  }));
  writeJson(join(contentRoot, "manifest.json"), { generated_at: new Date().toISOString(), files: manifest });

  const md = ["# 赛制成果包校验", "", `根目录: ${contentRoot}`, `赛题: ${targetDirs.length} 个`, ""];
  for (const t of targets) {
    md.push(`## ${t.target}`, "", `- PoC: ${(t.items.pocs || []).map((p) => p.dir).join(", ") || "缺"}`, `- 录屏: ${(t.items.videos || []).map((v) => v.file).join(", ") || "缺"}`, `- 报告: ${t.items.report?.file || "缺"}`, `- 会话: ${(t.items.sessions || []).map((s) => `${s.file}(${s.lines}行)`).join(", ") || "缺"}`, "");
    for (const e of t.errors) md.push(`  - ✗ ${e}`);
    for (const w of t.warnings) md.push(`  - ! ${w}`);
  }
  if (errors.length) md.push("", "## 总缺口", "", ...errors.map((e) => `- ${e}`));
  writeFileSync(join(contentRoot, "contest-pack-report.md"), md.join("\n"), "utf8");

  // A10 命名 lint：team/unit/date 字符合法性（含路径分隔符会破坏 zip 结构）
  if (!/^[^\\/:*?"<>|\r\n]{1,40}$/.test(team)) { console.error(`✗ --team 含非法字符或超长: "${team}"`); process.exit(1); }
  if (!/^[^\\/:*?"<>|\r\n]{1,40}$/.test(unit)) { console.error(`✗ --unit 含非法字符或超长: "${unit}"`); process.exit(1); }
  if (!/^\d{8}$/.test(date)) { console.error(`✗ --date 应为 YYYYMMDD: "${date}"`); process.exit(1); }

  const zipName = `${team}-${unit}-初赛成果-${date}.zip`;
  const zipPath = flags.out ? resolve(String(flags.out)) : join(contentRoot, "..", zipName);

  if (errors.length) {
    console.error(`✗ 校验未通过（${errors.length} 项），未生成 zip`);
    for (const e of errors) console.error(`  - ${e}`);
    if (flags.json) console.log(JSON.stringify({ ok: false, errors, warnings, targets, zip: null }, null, 2));
    process.exit(2);
  }

  if (flags["dry-run"]) {
    console.log("✓ 校验通过（dry-run，未打包）");
    console.log(`将输出: ${zipPath}`);
    if (flags.json) console.log(JSON.stringify({ ok: true, dry_run: true, errors, warnings, targets, zip: zipPath }, null, 2));
    return;
  }

  // A10 staging 白名单：只复制 赛题N 目录（整目录 cpSync 会把杂散文件带进 zip）
  const stagingName = `${team}-${unit}-初赛成果-${date}`;
  const parent = dirname(zipPath);
  mkdirSync(parent, { recursive: true });
  const stagingParent = join(parent, ".contest-pack-staging");
  const staging = join(stagingParent, stagingName);
  if (existsSync(staging)) rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { recursive: true });
  for (const td of targetDirs) cpSync(join(contentRoot, td), join(staging, td), { recursive: true });

  // 打包：Windows 优先 tar(bsdtar)，其他平台优先 zip（在 staging 父目录内执行，保证顶层目录名）
  let pack = null;
  if (process.platform === "win32") {
    pack = run("tar", ["-a", "-c", "-f", zipPath, stagingName], { cwd: stagingParent });
    if (pack.status !== 0 || !existsSync(zipPath)) {
      pack = run("powershell", ["-NoProfile", "-Command", `Compress-Archive -Path '${stagingName}' -DestinationPath '${zipPath}' -Force`], { cwd: stagingParent });
    }
  } else {
    pack = run("zip", ["-r", "-q", zipPath, stagingName], { cwd: stagingParent });
    if (pack.status !== 0 || !existsSync(zipPath)) pack = run("tar", ["-a", "-c", "-f", zipPath, stagingName], { cwd: stagingParent });
  }
  if (pack.status !== 0 || !existsSync(zipPath)) {
    console.error(`✗ 打包失败: ${(pack.stderr || pack.stdout || "").slice(0, 500)}`);
    process.exit(2);
  }

  // A10 round-trip：条目完整性 + 抽样回读（mp4 ftyp / docx 可开）
  const rt = roundTrip(zipPath, stagingName, manifest);
  if (!rt.ok) {
    for (const e of rt.errors) console.error(`✗ ${e}`);
    try { rmSync(zipPath, { force: true }); } catch { /* ignore */ }
    process.exit(2);
  }
  for (const w of rt.warnings) warnings.push(w);
  if (flags["clean-staging"]) { try { rmSync(staging, { recursive: true, force: true }); } catch { /* ignore */ } }

  const zipSize = statSync(zipPath);
  const out = {
    ok: true, zip: zipPath, zip_mb: Number((zipSize.size / 1024 / 1024).toFixed(2)),
    files: manifest.length, entries: rt.entries, targets: targets.map((t) => t.target), warnings,
    inputs: { manifest_sha_note: "逐文件 sha256 见 manifest.json" },
  };
  writeJson(join(contentRoot, "contest-pack.json"), out);
  // C5 邮箱容量告警
  const maxZipMB = Number(flags["max-zip-mb"] || 50);
  if (out.zip_mb > maxZipMB) out.warnings.push(`zip ${out.zip_mb}MB 超过常规邮箱附件 ${maxZipMB}MB——分卷或网盘方案需主办方确认（未确认前先保留可整包发送的候选）`);
  if (flags.json) console.log(JSON.stringify(out, null, 2));
  else {
    console.log(`✓ 已生成 ${zipPath}`);
    console.log(`  ${manifest.length} 个文件 / ${rt.entries} 个条目 / ${out.zip_mb}MB / 赛题 ${targets.length} 个`);
    for (const w of out.warnings) console.log(`  ! ${w}`);
    console.log(`  校验报告: ${join(contentRoot, "contest-pack-report.md")}`);
    console.log(`  staging 副本: ${staging}${flags["clean-staging"] ? "（已清理）" : "（--clean-staging 可清理）"}`);
  }
}

// A10 round-trip：zip 条目全部位于 stagingName 下、数量与 manifest 一致、抽样回读
function roundTrip(zipPath, stagingName, manifest) {
  const errors = [], warnings = [];
  const r = run(pythonBin(), ["-I", "-c", `
import zipfile, sys, json
z = zipfile.ZipFile(sys.argv[1])
names = [n for n in z.namelist() if n and not n.endswith('/')]
prefix = sys.argv[2] + '/'
bad = [n for n in names if not n.startswith(prefix)]
res = {"entries": len(names), "bad_prefix": bad[:5], "docx_ok": None, "mp4_ok": None}
docs = [n for n in names if n.lower().endswith('.docx')]
if docs:
    import tempfile, os
    p = os.path.join(tempfile.gettempdir(), 'rt_probe.docx')
    open(p, 'wb').write(z.read(docs[0]))
    try:
        zipfile.ZipFile(p).testzip()
        res["docx_ok"] = True
    except Exception as e:
        res["docx_ok"] = False
mp4s = [n for n in names if n.lower().endswith('.mp4')]
if mp4s:
    res["mp4_ok"] = z.read(mp4s[0])[4:8] == b'ftyp'
print(json.dumps(res))
`, zipPath, stagingName]);
  let info = null;
  try { info = JSON.parse((r.stdout || "").trim().split("\n").pop()); } catch { /* ignore */ }
  if (!info) { errors.push(`zip 回读失败: ${(r.stderr || r.stdout || "").slice(0, 200)}`); return { ok: false, errors, warnings, entries: 0 }; }
  if (info.bad_prefix && info.bad_prefix.length) errors.push(`zip 存在顶层目录之外的条目: ${info.bad_prefix.join(", ")}`);
  if (info.docx_ok === false) errors.push("zip 内 docx 回读失败（文件损坏）");
  if (info.mp4_ok === false) errors.push("zip 内 mp4 无 ftyp 签名（文件损坏）");
  if (manifest.length && info.entries < manifest.length) warnings.push(`zip 条目 ${info.entries} 少于 manifest 文件数 ${manifest.length}（检查空目录/漏拷）`);
  return { ok: !errors.length, errors, warnings, entries: info.entries };
}

if (isMainModule(import.meta.url)) main();