#!/usr/bin/env node
// contest-preflight.mjs — 赛制环境一次体检（C1）
// 检查: node 版本 / python + python-docx / ffmpeg + ffprobe（含 3 秒试录）/ 中文字体 / 磁盘 / zip 工具
// 用法: node contest-preflight.mjs [--workdir D:\...] [--json]
// 退出码: 0=全部通过; 2=有 FAIL; 1=用法错误

import { existsSync, statfsSync } from "node:fs";
import { join, resolve } from "node:path";
import { run, resolveFfmpeg, resolveFfprobe, parseArgs, writeJson, isMainModule } from "./contest-lib.mjs";

function checkNode() {
  const v = process.versions.node.split(".").map(Number);
  return { name: "Node ≥18", ok: v[0] >= 18, detail: process.versions.node };
}
function checkPython() {
  const r = run("python", ["-c", "import docx; print('ok')"]);
  return { name: "python + python-docx（报告生成）", ok: r.status === 0, detail: r.status === 0 ? "ok" : (r.stderr || "").split("\n")[0].slice(0, 120) + "（pip install python-docx）" };
}
function checkFfmpeg() {
  const ff = resolveFfmpeg();
  return { name: "ffmpeg（录屏）", ok: !!ff, detail: ff ? String(ff) : "未找到——装便携版到 D:\\among-skills\\ffmpeg\\bin 或设 FFMPEG" };
}
function checkFfprobe() {
  const fp = resolveFfprobe();
  return { name: "ffprobe（录屏校验；缺省退化 ffmpeg -i）", ok: !!fp, detail: fp ? String(fp) : "未找到（video-check 会退化，建议随 ffmpeg 一起装）" };
}
function tryRecord() {
  const ff = resolveFfmpeg();
  if (!ff) return { name: "ffmpeg 3 秒试录", ok: false, detail: "跳过（无 ffmpeg）" };
  const tmp = join(process.env.TEMP || process.cwd(), "contest-preflight.mp4");
  const r = run(ff, ["-y", "-hide_banner", "-loglevel", "error", "-f", "gdigrab", "-framerate", "10", "-video_size", "320x240", "-i", "desktop", "-t", "2", "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", tmp], { timeout: 20000 });
  const ok = r.status === 0 && existsSync(tmp);
  return { name: "ffmpeg 3 秒试录", ok, detail: ok ? "ok" : (r.stderr || "").split("\n").slice(0, 2).join(" ").slice(0, 160) };
}
function checkFonts() {
  const cands = ["C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/simsun.ttc"];
  const hit = cands.find((c) => existsSync(c));
  return { name: "中文字体（overlay/docx）", ok: !!hit, detail: hit || "未找到 msyh/simhei/simsun（Linux 装 fonts-noto-cjk）" };
}
function checkDisk(dir) {
  try {
    const st = statfsSync(dir);
    const gb = (Number(st.bavail) * Number(st.bsize)) / 1024 / 1024 / 1024;
    return { name: "磁盘 ≥5GB", ok: gb >= 5, detail: `${gb.toFixed(1)}GB 可用（${dir}）` };
  } catch { return { name: "磁盘 ≥5GB", ok: true, detail: "无法读取（跳过）" }; }
}
function checkZipTool() {
  const tar = run("tar", ["--version"]);
  return { name: "打包工具（tar/zip）", ok: tar.status === 0, detail: "tar ok" };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const dir = flags.workdir ? resolve(String(flags.workdir)) : process.cwd();
  const checks = [checkNode(), checkPython(), checkFfmpeg(), checkFfprobe(), tryRecord(), checkFonts(), checkDisk(dir), checkZipTool()];
  const fails = checks.filter((c) => !c.ok);
  writeJson(join(dir, "preflight.json"), { checked_at: new Date().toISOString(), checks, fails: fails.length });
  if (flags.json) console.log(JSON.stringify({ checks, fails: fails.length }, null, 2));
  else {
    for (const c of checks) console.log(`${c.ok ? "✓" : "✗"} ${c.name}: ${c.detail}`);
    console.log(fails.length ? `\n结论: ${fails.length} 项 FAIL——开赛前必须解决（见上）` : "\n结论: 环境就绪");
  }
  process.exit(fails.length ? 2 : 0);
}

if (isMainModule(import.meta.url)) main();