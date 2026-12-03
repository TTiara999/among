#!/usr/bin/env node
// show-target.mjs — 录屏开场信息（靶标地址/版本/时间/HTTP 状态）
// 用途：手动录屏或 overlay 关闭时，在终端展示可被录进画面的"靶标身份"。
// 用法: node show-target.mjs <url> [--version "1.2.3"] [--json]
// 退出码: 0=正常; 1=用法错误

import { parseArgs, isMainModule } from "./contest-lib.mjs";

async function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const url = pos[0];
  if (!url) {
    console.error("用法: node show-target.mjs <url> [--version \"1.2.3\"] [--json]");
    process.exit(1);
  }
  let status = "unreachable";
  let effective = url;
  try {
    const r = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(8000) });
    status = `${r.status} ${r.statusText}`;
    effective = r.url || url;
  } catch (e) {
    status = `unreachable (${e.message})`;
  }
  const info = {
    target: url,
    effective,
    version: flags.version ? String(flags.version) : "（未提供）",
    time: new Date().toISOString(),
    local_time: new Date().toLocaleString("zh-CN", { hour12: false }),
    http: status,
    host: (() => { try { return new URL(url).host; } catch { return "-"; } })(),
  };
  if (flags.json) console.log(JSON.stringify(info, null, 2));
  else {
    console.log("==============================================");
    console.log(`Target : ${info.target}`);
    console.log(`HTTP   : ${info.http}`);
    console.log(`Version: ${info.version}`);
    console.log(`Time   : ${info.local_time}`);
    console.log(`Host   : ${info.host}`);
    console.log("==============================================");
  }
}

if (isMainModule(import.meta.url)) main();