#!/usr/bin/env node
// video-check.mjs — 赛制验证录屏校验（MP4）
// 赛制：验证录屏须完整录制从靶标初始状态到漏洞触发成功的全过程，画面清晰展示靶标地址、版本信息及利用效果；
//       MP4 格式，文件大小不超过 500MB。
// 用法:
//   node video-check.mjs <漏洞1.mp4> [--max-mb 500] [--ffprobe <path>] [--json] [--strict]
//   node video-check.mjs --dir <赛题目录> [--json]
// 说明: ffprobe 缺失时自动退化到 ffmpeg -i 解析；两者都缺才只做签名/大小/命名检查并警告。
// 退出码: 0=通过; 1=用法错误; 2=硬错误

import { readFileSync, existsSync, statSync, readdirSync } from "node:fs";
import { join, resolve, basename, extname } from "node:path";
import { run, resolveFfprobe, resolveFfmpeg, parseArgs, isMainModule } from "./contest-lib.mjs";

export function checkVideo(file, opts = {}) {
  const maxMB = Number(opts.maxMB || 500);
  const ffprobe = opts.ffprobe === null ? null : resolveFfprobe(opts.ffprobe);
  const errors = [], warnings = [], info = { file: resolve(file) };
  if (!existsSync(file)) return { ok: false, errors: ["文件不存在"], warnings, info };

  const st = statSync(file);
  info.bytes = st.size;
  info.size_mb = Number((st.size / 1024 / 1024).toFixed(2));
  if (extname(file).toLowerCase() !== ".mp4") errors.push(`扩展名不是 .mp4（${extname(file)}）`);
  if (st.size === 0) errors.push("文件大小为 0");
  if (info.size_mb > maxMB) errors.push(`文件 ${info.size_mb}MB 超过上限 ${maxMB}MB`);

  // MP4 签名：前 64 字节内应出现 ftyp box
  try {
    const head = readFileSync(file, { encoding: null }).subarray(0, 64).toString("latin1");
    if (!head.includes("ftyp")) errors.push("未发现 MP4 ftyp 签名（可能不是有效 MP4）");
  } catch { warnings.push("无法读取文件头"); }

  if (!ffprobe) {
    if (opts.ffprobe === null) { info.probe = "skipped"; warnings.push("已按调用方要求跳过媒体解析"); }
    else ffmpegProbe(file, info, errors, warnings);
  } else {
    const r = run(ffprobe, ["-v", "error", "-print_format", "json", "-show_format", "-show_streams", file]);
    if (r.status !== 0) {
      const err = (r.stderr || "").trim();
      if (/print_format|Unrecognized option|Option not found/i.test(err)) {
        warnings.push("ffprobe 不可用（可能指向 ffmpeg），改用 ffmpeg -i 解析");
        ffmpegProbe(file, info, errors, warnings);
      } else {
        errors.push(`ffprobe 解析失败: ${err.slice(0, 200)}`);
      }
    } else {
      try {
        const j = JSON.parse(r.stdout);
        const fmt = j.format || {};
        const streams = j.streams || [];
        const v = streams.find((s) => s.codec_type === "video");
        info.probe = "ok";
        info.format = fmt.format_name || "";
        info.duration = Number(fmt.duration || 0);
        info.bitrate = Number(fmt.bit_rate || 0);
        if (v) {
          info.video = { codec: v.codec_name, width: v.width, height: v.height, fps: v.r_frame_rate };
          if (!v.width || !v.height) warnings.push("读不到分辨率");
          else if (v.width < 640 || v.height < 360) warnings.push(`分辨率偏低：${v.width}x${v.height}`);
          if (!["h264", "hevc", "h265", "av1", "mpeg4"].includes(String(v.codec_name))) warnings.push(`编码 ${v.codec_name} 兼容性未知（建议 H.264）`);
        } else errors.push("没有视频流（可能是纯音频/损坏文件）");
        if (!info.duration || info.duration <= 0) errors.push("读不到时长（文件可能损坏）");
        else if (info.duration < 10) warnings.push(`时长仅 ${info.duration.toFixed(1)}s，难以覆盖完整复现过程`);
        else if (info.duration > 1800) warnings.push(`时长 ${(info.duration / 60).toFixed(1)}min，注意文件大小与评审可读性`);
      } catch (e) { errors.push(`ffprobe 输出解析失败: ${e.message}`); }
    }
  }
  return { ok: errors.length === 0, errors, warnings, info };
}

function ffmpegProbe(file, info, errors, warnings) {
  const ffmpeg = resolveFfmpeg();
  if (!ffmpeg) {
    warnings.push("ffprobe/ffmpeg 均未安装：跳过时长/分辨率/编码解析（装 ffmpeg 便携版或 --ffprobe 指定）");
    info.probe = "unavailable";
    return;
  }
  // ffmpeg -i 会以非零退出，但 stderr 含 Duration/Video 元数据
  const r = run(ffmpeg, ["-hide_banner", "-i", file]);
  const err = `${r.stderr || ""}${r.stdout || ""}`;
  info.probe = "ffmpeg-fallback";
  const dm = /Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/.exec(err);
  const vm = /Video:\s*([^,\s]+).*?,\s*(\d{2,5})x(\d{2,5})/.exec(err);
  if (dm) {
    info.duration = Number(dm[1]) * 3600 + Number(dm[2]) * 60 + Number(dm[3]);
    if (!info.duration) errors.push("读不到时长（文件可能损坏）");
    else if (info.duration < 10) warnings.push(`时长仅 ${info.duration.toFixed(1)}s，难以覆盖完整复现过程`);
    else if (info.duration > 1800) warnings.push(`时长 ${(info.duration / 60).toFixed(1)}min，注意文件大小与评审可读性`);
  } else errors.push("ffmpeg 读不到 Duration（文件可能损坏）");
  if (vm) {
    info.video = { codec: vm[1], width: Number(vm[2]), height: Number(vm[3]) };
    if (info.video.width < 640 || info.video.height < 360) warnings.push(`分辨率偏低：${info.video.width}x${info.video.height}`);
  } else errors.push("ffmpeg 读不到视频流（可能是纯音频/损坏文件）");
}

function scanTargetDir(dir) {
  // 接受三种输入：赛题N 目录 / 验证录屏 目录 / PoC 平级目录
  // 修缺陷 A4：此前 PoC 列表取自"录屏同一目录"，而包结构里 PoC 在兄弟目录 → 配对永远失败（死代码）
  const base = basename(dir);
  let videoDir = dir, pocDir = null;
  if (/^赛题\s*\d+$/.test(base)) { videoDir = join(dir, "验证录屏"); pocDir = join(dir, "PoC"); }
  else if (base === "验证录屏" || base === "PoC") { videoDir = base === "PoC" ? join(dir, "..", "验证录屏") : dir; pocDir = base === "PoC" ? dir : join(dir, "..", "PoC"); }
  const videos = existsSync(videoDir) ? listFilesSafe(videoDir).filter((f) => /\.mp4$/i.test(f)) : [];
  const pocs = [];
  if (pocDir && existsSync(pocDir)) {
    for (const e of listDirsSafe(pocDir)) {
      for (const f of listFilesSafe(join(pocDir, e))) if (/^poc.*\.(py|sh)$/i.test(f)) pocs.push(`${e}/${f}`);
    }
    for (const f of listFilesSafe(pocDir)) if (/^poc.*\.(py|sh)$/i.test(f)) pocs.push(f);
  }
  return { videoDir, pocDir, videos, pocs };
}
function listFilesSafe(d) { try { return readdirSync(d).filter((f) => { try { return statSync(join(d, f)).isFile(); } catch { return false; } }); } catch { return []; } }
function listDirsSafe(d) { try { return readdirSync(d).filter((f) => { try { return statSync(join(d, f)).isDirectory(); } catch { return false; } }); } catch { return []; } }

function pairRows(dir) {
  const { videoDir, pocDir, videos, pocs } = scanTargetDir(dir);
  const rows = [];
  for (const v of videos) {
    const m = /漏洞\s*(\d+)/.exec(v);
    const idx = m ? Number(m[1]) : null;
    const paired = idx == null ? [] : pocs.filter((p) => {
      const pm = /poc\s*0*(\d+)\.(py|sh)$/i.exec(p);
      return pm && Number(pm[1]) === idx;
    });
    rows.push({ video: v, index: idx, paired_pocs: paired, naming_ok: idx != null, paired: paired.length > 0 });
  }
  return { videoDir, pocDir, videos, pocs, rows };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const maxMB = Number(flags["max-mb"] || 500);
  const ffprobe = flags.ffprobe ? String(flags.ffprobe) : undefined;
  if (flags.dir) {
    const dir = resolve(String(flags.dir));
    if (!existsSync(dir)) { console.error(`目录不存在: ${dir}`); process.exit(1); }
    const { videoDir, pocDir, rows } = pairRows(dir);
    const minSec = Number(flags["min-sec"] ?? 30);
    const results = rows.map((r) => {
      const v = checkVideo(join(videoDir, r.video), { maxMB, ffprobe });
      if (v.info.duration && v.info.duration < minSec) v.errors.push(`时长 ${v.info.duration.toFixed(1)}s 低于 ${minSec}s（一镜到底 + 展示地址/版本/效果不可能这么短）`);
      return { ...r, ...v, info: v.info };
    });
    const bad = results.filter((r) => !r.ok);
    const noPair = results.filter((r) => !r.naming_ok || !r.paired);
    if (flags.json) console.log(JSON.stringify({ dir, videoDir, pocDir, results, bad: bad.length, unpaired: noPair.length }, null, 2));
    else {
      console.log(`目录: ${dir}（${results.length} 段视频，PoC 目录 ${pocDir || "未找到"}）`);
      for (const r of results) {
        const flag = r.ok && r.paired ? "✓" : "✗";
        console.log(`${flag} ${r.video}  ${r.info.size_mb ?? "?"}MB  ${r.info.duration ? r.info.duration.toFixed(1) + "s" : "-"}  ${r.info.video ? `${r.info.video.width}x${r.info.video.height}/${r.info.video.codec}` : "-"}  PoC:${r.paired ? r.paired_pocs.join(",") : "未配对"}`);
        for (const e of r.errors) console.log(`  ✗ ${e}`);
        for (const w of r.warnings) console.log(`  ! ${w}`);
      }
      console.log(`结论: ${bad.length ? `${bad.length} 段硬错误` : "媒体检查通过"}${noPair.length ? `；${noPair.length} 段命名/配对失败（--no-pair 可豁免）` : ""}`);
    }
    const hardPair = noPair.length && !flags["no-pair"];
    process.exit(bad.length || hardPair ? 2 : 0);
  }

  const file = pos[0] ? resolve(pos[0]) : "";
  if (!file) {
    console.error("用法: node video-check.mjs <file.mp4> [--max-mb 500] [--ffprobe path] [--json] [--strict] | --dir <赛题目录>");
    process.exit(1);
  }
  const r = checkVideo(file, { maxMB, ffprobe });
  if (flags.json) console.log(JSON.stringify(r, null, 2));
  else {
    console.log(`${r.ok ? "✓" : "✗"} ${basename(file)}  ${r.info.size_mb ?? "?"}MB${r.info.duration ? `  ${r.info.duration.toFixed(1)}s` : ""}${r.info.video ? `  ${r.info.video.width}x${r.info.video.height}/${r.info.video.codec}` : ""}`);
    for (const e of r.errors) console.log(`  ✗ ${e}`);
    for (const w of r.warnings) console.log(`  ! ${w}`);
  }
  process.exit(r.ok ? 0 : 2);
}

if (isMainModule(import.meta.url)) main();