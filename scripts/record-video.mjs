#!/usr/bin/env node
// record-video.mjs — 赛制录屏一键录制（ffmpeg + 自动叠靶标信息 + 自动校验 + 回写 findings）
// 赛制：验证录屏须从靶标初始状态录到触发成功，画面清晰展示靶标地址、版本信息及利用效果；MP4 ≤500MB。
// 用法:
//   node record-video.mjs <工作区> --finding F-01 --out <赛题1/验证录屏/漏洞1.mp4> \
//        --target-url http://target:8080 --version "1.2.3" [--package <成果根目录>] \
//        [--duration 180] [--region 0,0,1920,1080] [--fps 30] [--encoder libx264] \
//        [--no-overlay] [--no-register] [--dry-run] [--ffmpeg <path>]
// 说明:
//   - 录制中按 Enter 停止；到 --duration 自动停止（防跑飞）。
//   - 自动在画面左上角叠加 Finding/靶标地址/版本/时间，满足"画面展示地址与版本"。
//   - 录完自动跑 video-check；通过后把 video.path/sha256/duration 写回 findings.json。
// 退出码: 0=录制且校验通过; 1=用法/环境错误; 2=录制失败或校验不通过

import { join, resolve, relative, dirname, basename, extname } from "node:path";
import { existsSync, writeFileSync, renameSync, mkdirSync, statSync } from "node:fs";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import {
  readJson, writeJson, sha256File, nowIso, parseArgs, normId, loadFindings,
  resolveFfmpeg, isMainModule,
} from "./contest-lib.mjs";
import { checkVideo } from "./video-check.mjs";

const FONT_WIN = ["C\\:/Windows/Fonts/msyh.ttc", "C\\:/Windows/Fonts/simhei.ttf"];
const FONT_LINUX = ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"];

function escText(s) {
  return String(s)
    .replace(/\\/g, "\\\\")
    .replace(/:/g, "\\:")
    .replace(/'/g, "\\'")
    .replace(/%/g, "\\%")
    .replace(/\r?\n/g, " ");
}

function pickFont() {
  const list = process.platform === "win32" ? FONT_WIN : FONT_LINUX;
  for (const f of list) {
    const plain = f.replace(/\\:/g, ":").replace(/\\\\/g, "\\");
    if (existsSync(plain)) return f;
  }
  return null;
}

function parseRegion(s) {
  if (!s) return null;
  const m = String(s).split(",").map(Number);
  if (m.length !== 4 || m.some((n) => !Number.isFinite(n))) throw new Error("--region 需要 x,y,w,h");
  return { x: m[0], y: m[1], w: m[2], h: m[3] };
}

function buildFilter(overlayLines, font, noOverlay) {
  const parts = [];
  if (!noOverlay) {
    overlayLines.forEach((line, i) => {
      const fontPart = font ? `fontfile='${font}':` : "";
      parts.push(`drawtext=${fontPart}text='${escText(line)}':fontcolor=white:fontsize=20:box=1:boxcolor=black@0.65:boxborderw=8:x=24:y=${24 + i * 30}`);
    });
  }
  parts.push("scale=trunc(iw/2)*2:trunc(ih/2)*2");
  return parts.join(",");
}

function buildArgs({ ffmpeg, out, filter, fps, duration, region, encoder }) {
  const args = ["-y", "-hide_banner", "-loglevel", "warning"];
  if (process.platform === "win32") {
    args.push("-f", "gdigrab", "-framerate", String(fps));
    if (region) args.push("-offset_x", String(region.x), "-offset_y", String(region.y), "-video_size", `${region.w}x${region.h}`);
    args.push("-i", "desktop");
  } else {
    const r = region || { x: 0, y: 0, w: 1920, h: 1080 };
    args.push("-f", "x11grab", "-framerate", String(fps), "-video_size", `${r.w}x${r.h}`, "-i", `:0.0+${r.x},${r.y}`);
  }
  args.push("-vf", filter, "-t", String(duration));
  if (encoder === "libx264") args.push("-c:v", "libx264", "-preset", "veryfast", "-crf", "23");
  else args.push("-c:v", encoder, "-b:v", "3M");
  args.push("-pix_fmt", "yuv420p", "-movflags", "+faststart", out);
  return args;
}

function updateFindingVideo(ws, id, video) {
  const p = join(ws, "findings.json");
  const raw = readJson(p, null);
  if (!raw) return false;
  const arr = Array.isArray(raw) ? raw : raw.findings;
  const f = (arr || []).find((x) => normId(x.id) === id);
  if (!f) return false;
  f.video = { ...(f.video || {}), ...video };
  const tmp = p + ".tmp";
  writeFileSync(tmp, JSON.stringify(raw, null, 2), "utf8");
  renameSync(tmp, p);
  return true;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws)) {
    console.error("用法: node record-video.mjs <工作区> --finding F-01 --out <file.mp4> --target-url URL --version 1.2.3 [--package <成果根目录>]");
    process.exit(1);
  }
  const id = normId(flags.finding);
  const findings = loadFindings(ws);
  const finding = findings.find((f) => f.id === id);
  if (!finding) { console.error(`findings.json 中找不到 ${id}`); process.exit(1); }
  if (!flags.out) { console.error("需要 --out <mp4 路径>"); process.exit(1); }
  const out = resolve(String(flags.out));
  if (extname(out).toLowerCase() !== ".mp4") { console.error("--out 必须是 .mp4"); process.exit(1); }
  mkdirSync(dirname(out), { recursive: true });
  const targetUrl = String(flags["target-url"] || finding?.["target_url"] || "");
  const version = String(flags.version || finding?.version_range || "");
  if (!targetUrl && !flags["no-overlay"]) console.error("! 未提供 --target-url：overlay 将缺少靶标地址");
  if (!version && !flags["no-overlay"]) console.error("! 未提供 --version：overlay 将缺少版本信息");

  // B8 公开性门前置：疑似公开不录（白花 10~20 分钟），未确认需 --force
  const novelty = readJson(join(ws, "novelty.json"), null)?.findings?.[id]?.result;
  if (novelty === "suspected_public") {
    console.error(`✗ ${id} 公开性门判定疑似公开——不录屏。换洞，或证明差异后更新 novelty-log 再录。`);
    process.exit(2);
  }
  if (novelty === "unknown" && !flags.force) {
    console.error(`✗ ${id} 公开性未确认（unknown）——先补查（novelty-log set），或加 --force 继续。`);
    process.exit(2);
  }
  // B6 版本一致性：与 method.target.version 比对，防 overlay 与报告版本不一致
  const methodVersion = readJson(join(ws, "method.json"), null)?.target?.version;
  if (version && methodVersion && version.trim() !== String(methodVersion).trim() && !flags["force-version"]) {
    console.error(`✗ --version "${version}" 与 method.json target.version "${methodVersion}" 不一致——统一口径或 --force-version。`);
    process.exit(2);
  }

  const duration = Math.max(10, Math.min(900, Number(flags.duration || 180)));
  const fps = Math.max(10, Math.min(60, Number(flags.fps || 30)));
  const region = parseRegion(flags.region);
  const encoder = String(flags.encoder || "libx264");
  const noOverlay = !!flags["no-overlay"];
  // C3 隐私/体积：全屏录制需显式确认（dry-run 豁免，便于查看命令）
  if (process.platform === "win32" && !region && !flags["allow-fullscreen"] && !flags["dry-run"]) {
    console.error("✗ 未指定 --region 将录整个桌面（隐私+体积风险）。用 --region x,y,w,h 只录实验区域，或 --allow-fullscreen 显式确认。");
    process.exit(2);
  }

  const lines = [
    `Finding: ${id}`,
    `Target : ${targetUrl || "（未提供）"}`,
    `Version: ${version || "（未提供）"}`,
    `Time   : ${new Date().toLocaleString("zh-CN", { hour12: false })}`,
  ];
  const font = pickFont();
  if (!font && !noOverlay) console.error("! 未找到中文字体，overlay 可能显示方框；可用 --no-overlay");
  const filter = buildFilter(lines, font, noOverlay);
  const ffmpeg = resolveFfmpeg(flags.ffmpeg ? String(flags.ffmpeg) : null);
  const args = buildArgs({ ffmpeg, out, filter, fps, duration, region, encoder });
  const cmdLine = `${ffmpeg || "ffmpeg"} ${args.map((a) => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a)).join(" ")}`;

  if (flags["dry-run"]) {
    console.log("=== overlay ===");
    for (const l of lines) console.log(l);
    console.log("=== ffmpeg ===");
    console.log(cmdLine);
    process.exit(0);
  }
  if (!ffmpeg) {
    console.error("✗ 未找到 ffmpeg。安装：下载 ffmpeg 便携版到 D:\\among-skills\\ffmpeg\\bin\\ 并加入 PATH，或 --ffmpeg <path> / 设置 FFMPEG。");
    console.error("  可用 --dry-run 查看将执行的命令。");
    process.exit(1);
  }

  console.log(`录制 ${id} → ${out}`);
  console.log(`最长 ${duration}s；按 Enter 停止（先完成 PoC 再回来按）`);
  console.log(lines.join(" | "));

  const child = spawn(ffmpeg, args, { stdio: ["pipe", "inherit", "inherit"] });
  const rl = createInterface({ input: process.stdin });
  let stopping = false;
  let timer = null;
  const stop = (why) => {
    if (stopping) return;
    stopping = true;
    console.error(`\n[停止] ${why}`);
    try { child.stdin.write("q\n"); } catch { /* ignore */ }
    setTimeout(() => { try { child.kill(); } catch { /* ignore */ } }, 8000).unref();
  };
  rl.on("line", () => stop("用户按 Enter"));
  timer = setTimeout(() => stop(`达到 ${duration}s 上限`), duration * 1000);
  const tick = setInterval(() => console.error(`  ...recording (${duration}s max)`), 30000);
  process.on("SIGINT", () => stop("Ctrl+C"));

  child.on("error", (e) => { console.error(`✗ ffmpeg 启动失败: ${e.message}`); process.exit(1); });
  child.on("exit", (code) => {
    clearTimeout(timer); clearInterval(tick); rl.close();
    if (!existsSync(out) || statSync(out).size === 0) {
      console.error("✗ 没有生成有效视频文件");
      process.exit(2);
    }
    console.log(`\n录制完成，开始校验…`);
    const v = checkVideo(out, { maxMB: 500 });
    for (const e of v.errors) console.error(`  ✗ ${e}`);
    for (const w of v.warnings) console.error(`  ! ${w}`);
    if (!v.ok) {
      console.error(`✗ 校验不通过，文件保留供检查: ${out}`);
      process.exit(2);
    }
    console.log(`✓ 视频校验通过: ${v.info.size_mb}MB${v.info.duration ? ` / ${v.info.duration.toFixed(1)}s` : ""}`);
    if (!flags["no-register"]) {
      const pkg = flags.package ? resolve(String(flags.package)) : null;
      let rel = flags["video-relpath"] ? String(flags["video-relpath"]) : out;
      if (pkg) rel = relative(pkg, out).split("\\").join("/");
      if (String(rel).startsWith("..")) console.error(`! 视频不在成果包内，相对路径为 ${rel}`);
      const ok = updateFindingVideo(ws, id, {
        path: rel,
        sha256: sha256File(out),
        duration: v.info.duration || null,
        size_mb: v.info.size_mb || null,
        recorded_at: nowIso(),
      });
      if (ok) console.log(`✓ 已回写 findings.json: ${id}.video.path = ${rel}`);
      else console.error(`! 未能回写 findings.json（找不到 ${id}）`);
    }
    process.exit(0);
  });
}

if (isMainModule(import.meta.url)) main();