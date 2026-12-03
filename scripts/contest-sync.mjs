#!/usr/bin/env node
// contest-sync.mjs — 装配器：工作区 → 成果包（修缺陷 A1：PoC/报告/会话入包此前全靠手工）
// 动作（白名单，只动 赛题N 子树）:
//   1) 建 赛题N/{AI会话记录, PoC/PoCi, 验证录屏}
//   2) 把 ws/poc/ 的 F-XX 脚本按计分序复制为 PoC/PoCi/pocI.py|sh，自动生成 run.sh/README
//   3) 复制报告 → 赛题N漏洞挖掘报告（初赛）.docx
//   4) 复制会话 jsonl 并生成哈希链 sidecar
//   5) 回写 findings.poc.path/video.path（编号=计分序）
//   6) 记 sync-manifest.json（每文件 sha256 + inputs.findings_sha256）
// 用法:
//   node contest-sync.mjs <工作区> --package <成果根目录> [--target 赛题1] \
//        [--report <ws>/report.docx] [--sessions <jsonl1,jsonl2>] [--force] [--json]
// 退出码: 0=同步完成（或幂等无变更）; 2=有缺口（缺 PoC 源/报告/会话未指定等）; 1=用法错误

import { join, resolve, basename, extname, dirname } from "node:path";
import { existsSync, readFileSync, writeFileSync, copyFileSync, mkdirSync, renameSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  loadFindings, scoreOfFinding, readJson, writeJson, parseArgs, normId, isMainModule,
  sha256File, nowIso, inputsHash, rootCauseKey,
} from "./contest-lib.mjs";
import { buildChain } from "./session-chain.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

function findPocSource(ws, id) {
  const dir = join(ws, "poc");
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir).filter((f) => /\.(py|sh)$/i.test(f));
  const re = new RegExp(`^${id}\\b`, "i");
  return files.find((f) => re.test(f)) || null;
}

function runShContent(idx, lang, runCmd, title) {
  const script = lang === "bash" ? `poc${idx}.sh` : `poc${idx}.py`;
  return [
    "#!/usr/bin/env bash",
    "# 运行说明（赛制必交件）——自动生成，可手工补充",
    `# Finding: 见报告第二章第 ${idx} 行`,
    "# 依赖: python3 / curl（按需 pip install -r requirements.txt）",
    "# 用法:",
    `#   TARGET=http://靶标地址 ${lang === "bash" ? `bash ${script}` : `python3 ${script}`}`,
    "",
    "set -euo pipefail",
    `TARGET="\${TARGET:?用法: TARGET=http://靶标 ${lang === "bash" ? `bash ${script}` : `python3 ${script}`}}"`,
    `export TARGET`,
    "",
    `# 实际执行（如 PoC 已内置参数化请替换为: ${runCmd || "见脚本头注释"}）`,
    lang === "bash" ? `bash "${script}"` : `python3 "${script}"`,
    "",
  ].join("\n");
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws) || !flags.package) {
    console.error('用法: node contest-sync.mjs <工作区> --package <成果根目录> [--target 赛题1] [--report report.docx] [--sessions a.jsonl,b.jsonl] [--force]');
    process.exit(1);
  }
  const pkg = resolve(String(flags.package));
  const force = !!flags.force;
  const findings = loadFindings(ws);

  // 计分序：portfolio 存在时 = selected + buffer（提交 5+2）；--all-rows 才含全部确认洞
  const pf = readJson(join(ws, "portfolio.json"), null);
  const OPEN = new Set(["dismissed", "open_proof_gap", "candidate", "rejected", "duplicate", "排除", "待确认"]);
  const extra = findings.filter((f) => !OPEN.has(String(f.status || "").toLowerCase()) && !(pf?.selected || []).some((s) => s.id === f.id) && !(pf?.buffer || []).some((s) => s.id === f.id)).map((f) => f.id);
  const order = pf && !flags["all-rows"]
    ? [...(pf.selected || []).map((s) => s.id), ...(pf.buffer || []).map((s) => s.id)]
    : [...(pf?.selected || []).map((s) => s.id), ...(pf?.buffer || []).map((s) => s.id), ...extra];
  const byId = new Map(findings.map((f) => [f.id, f]));

  let target = flags.target ? String(flags.target) : null;
  if (!target) {
    for (const id of order) { const m = /^(赛题\s*\d+)\//.exec(String(byId.get(id)?.poc?.path || "")); if (m) { target = m[1]; break; } }
  }
  if (!target) { console.error("无法确定靶目录：加 --target 赛题N"); process.exit(1); }
  const tdir = join(pkg, target);
  mkdirSync(join(tdir, "PoC"), { recursive: true });
  mkdirSync(join(tdir, "验证录屏"), { recursive: true });
  mkdirSync(join(tdir, "AI会话记录"), { recursive: true });

  const gaps = [], warnings = [], copied = [], videoRenames = [];
  const raw = readJson(join(ws, "findings.json"), []);
  const rawArr = Array.isArray(raw) ? raw : raw.findings || [];
  const rawById = new Map(rawArr.map((f) => [normId(f.id), f]));

  // 1) PoC 装配 + 编号回写
  order.forEach((id, i) => {
    const n = i + 1;
    const f = byId.get(id);
    if (!f) return;
    const src = findPocSource(ws, normId(id));
    const pocDir = join(tdir, "PoC", `PoC${n}`);
    mkdirSync(pocDir, { recursive: true });
    const lang = f?.poc?.lang || (src && /\.sh$/i.test(src) ? "bash" : "python");
    const destScript = join(pocDir, `poc${n}${lang === "bash" ? ".sh" : ".py"}`);
    const wantRel = `${target}/PoC/PoC${n}/poc${n}${lang === "bash" ? ".sh" : ".py"}`;
    if (src) {
      const srcPath = join(ws, "poc", src);
      if (!existsSync(destScript) || force || sha256File(srcPath) !== (existsSync(destScript) ? sha256File(destScript) : "")) {
        copyFileSync(srcPath, destScript);
        copied.push(`${target}/PoC/PoC${n}/${basename(destScript)}`);
      }
    } else if (!existsSync(destScript)) {
      gaps.push(`${id}: ws/poc/ 无源脚本（${src ? "" : "找不到 F-XX.py|sh"}）——PoC${n} 缺`);
    }
    // run.sh（缺省生成）
    const runSh = join(pocDir, "run.sh");
    if (!existsSync(runSh)) {
      writeFileSync(runSh, runShContent(n, lang, byId.get(id)?.poc?.run, f?.title), "utf8");
      copied.push(`${target}/PoC/PoC${n}/run.sh`);
    }
    // findings 回写（poc.path / video.path 编号对齐；重号时连视频文件一起改名）
    const rf = rawById.get(normId(id));
    if (rf) {
      if (!rf.poc) rf.poc = {};
      rf.poc.path = wantRel;
      rf.poc.lang = rf.poc.lang || lang;
      if (!rf.video) rf.video = {};
      const newRel = `${target}/验证录屏/漏洞${n}.mp4`;
      const oldRel = String(rf.video.path || "");
      if (oldRel && oldRel !== newRel) videoRenames.push({ id, oldRel, newRel });
      rf.video.path = newRel;
    }
  });
  // 视频重号：两阶段重命名（防交换冲突 A↔B 互相覆盖）
  for (const r of videoRenames) {
    const oldP = join(pkg, r.oldRel);
    if (existsSync(oldP)) renameSync(oldP, `${oldP}.synctmp`);
  }
  for (const r of videoRenames) {
    const tmpP = join(pkg, r.oldRel + ".synctmp");
    const newP = join(pkg, r.newRel);
    if (existsSync(tmpP)) {
      if (existsSync(newP)) gaps.push(`编号冲突: ${r.newRel} 已存在（${r.id} 的 ${r.oldRel} 无法改名）——人工归并`);
      else { renameSync(tmpP, newP); copied.push(r.newRel); }
    } else if (!existsSync(newP)) {
      // 旧文件本就不存在：待录（record-plan 会列出）
    }
  }

  // 原子写 findings
  const fp = join(ws, "findings.json");
  const tmp = fp + ".tmp";
  writeFileSync(tmp, JSON.stringify(rawArr, null, 2), "utf8");
  renameSync(tmp, fp);

  // 2) 报告：--report 显式指定才拷；否则包内已有（report-contest --package 已落位）则不动，
  //    最后才从 ws/report.docx 兜底（防用旧报告覆盖新报告）
  const reportDst = join(tdir, `${target}漏洞挖掘报告（初赛）.docx`);
  if (flags.report) {
    const reportSrc = resolve(String(flags.report));
    if (existsSync(reportSrc)) {
      if (!existsSync(reportDst) || force || sha256File(reportSrc) !== sha256File(reportDst)) {
        copyFileSync(reportSrc, reportDst);
        copied.push(`${target}/${target}漏洞挖掘报告（初赛）.docx`);
      }
    } else gaps.push(`--report 指定的文件不存在: ${reportSrc}`);
  } else if (existsSync(reportDst)) {
    // 包内已有（可能来自 report-contest --package）：保留
  } else if (existsSync(join(ws, "report.docx"))) {
    copyFileSync(join(ws, "report.docx"), reportDst);
    copied.push(`${target}/${target}漏洞挖掘报告（初赛）.docx`);
  } else {
    warnings.push(`报告尚未生成（report-contest --package 会直接写进包；contest-pack 仍会硬卡报告存在）`);
  }

  // 3) 会话 + 哈希链
  const sessionList = flags.sessions ? String(flags.sessions).split(/[,;]+/).map((s) => s.trim()).filter(Boolean) : [];
  if (!sessionList.length) {
    gaps.push("未指定 --sessions <jsonl路径,...>（harness 导出的会话文件）——AI会话记录 目录为空将导致整包无效");
  }
  for (const s of sessionList) {
    const src = resolve(s);
    if (!existsSync(src)) { gaps.push(`会话文件不存在: ${s}`); continue; }
    const dst = join(tdir, "AI会话记录", basename(src));
    copyFileSync(src, dst);
    copied.push(`${target}/AI会话记录/${basename(src)}`);
    const chain = buildChain(dst);
    const chainDst = `${dst}.chain.json`;
    writeJson(chainDst, chain);
    copied.push(`${target}/AI会话记录/${basename(chainDst)}`);
  }

  // 4) sync-manifest（工作区侧）
  const manifest = { generated_at: nowIso(), target, inputs: inputsHash(ws), files: copied.map((rel) => ({ path: rel, sha256: sha256File(join(pkg, rel)) })) };
  writeJson(join(ws, "sync-manifest.json"), manifest);

  if (flags.json) console.log(JSON.stringify({ target, copied, warnings, gaps, manifest }, null, 2));
  else {
    console.log(`靶目录: ${tdir}`);
    for (const c of copied) console.log(`  + ${c}`);
    for (const w of warnings) console.log(`  ! ${w}`);
    for (const g of gaps) console.log(`  ✗ ${g}`);
    console.log(`已回写 findings.poc/video 编号（计分序 ${order.length} 条）→ ${fp}`);
    console.log(gaps.length ? `结论: ${gaps.length} 项缺口` : "结论: 同步完成（或幂等无变更）");
  }
  process.exit(gaps.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();