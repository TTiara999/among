#!/usr/bin/env node
// lab-ctl.mjs — 靶场服务生命周期控制（零依赖 Node ≥18 · 2026-11-18 改进 P0）
// 根治坑：TaskStop/kill 只杀 shell wrapper，node/java 子进程存活 → 僵尸占端口/EADDRINUSE/双实例。
// 用法:
//   node lab-ctl.mjs status [--ports 8081,8082]     # 端口归属 PID 表
//   node lab-ctl.mjs stop --port 8081               # 按端口归属杀进程树 + 验端口释放
//   node lab-ctl.mjs verify --port 8081             # 断言端口已释放（重启前置检查）
// 原则：stop 后必须 verify 通过才允许重新 listen；跨平台（win: Get-NetTCPConnection+taskkill /T；linux: ss+kill 树）
import { execSync } from "node:child_process";
const args = process.argv.slice(2);
const cmd = args[0];
const get = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const ports = (get("--ports") || get("--port") || "8080,8081,8082").split(",").map(s => s.trim()).filter(Boolean);
const win = process.platform === "win32";
const sh = (c) => { try { return execSync(c, { encoding: "utf8", timeout: 20000, stdio: ["ignore", "pipe", "pipe"] }); } catch (e) { return (e.stdout || "") + ""; } };
const PS = win ? (sh("where powershell.exe").trim().split("\n")[0] || "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe") : null;
const ps = (c) => sh(`"${PS}" -NoProfile -Command "${c.replace(/"/g, '\\"')}"`);

function owners(port) {
  if (win) {
    const out = ps(`Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess`);
    return [...new Set(out.split(/\r?\n/).map(s => s.trim()).filter(s => /^\d+$/.test(s)))];
  }
  const out = sh(`ss -ltnp 2>/dev/null | grep ':${port} '`);
  return [...new Set((out.match(/pid=(\d+)/g) || []).map(s => s.slice(4)))];
}
function killTree(pid) {
  if (win) return sh(`taskkill /PID ${pid} /T /F`);
  const kids = sh(`pgrep -P ${pid}`).split(/\s+/).filter(Boolean);
  for (const k of kids) killTree(k);
  return sh(`kill -9 ${pid}`);
}
function nameOf(pid) {
  if (win) return ps(`(Get-Process -Id ${pid} -ErrorAction SilentlyContinue).ProcessName`).trim();
  return sh(`cat /proc/${pid}/comm 2>/dev/null`).trim();
}

if (cmd === "status") {
  for (const p of ports) {
    const o = owners(p);
    console.log(o.length ? `port ${p}: PID ${o.join(",")} (${o.map(nameOf).join(",")})` : `port ${p}: free`);
  }
} else if (cmd === "stop") {
  const p = get("--port");
  if (!p) { console.error("stop 需要 --port"); process.exit(2); }
  const o = owners(p);
  if (!o.length) { console.log(`port ${p}: already free`); process.exit(0); }
  for (const pid of o) { console.log(`killing tree PID ${pid} (${nameOf(pid)})`); killTree(pid); }
  // 验释放（最多 5s）
  let free = false;
  for (let i = 0; i < 10; i++) {
    if (!owners(p).length) { free = true; break; }
    execSync(win ? "ping -n 2 127.0.0.1 >nul" : "sleep 0.5", { stdio: "ignore" });
  }
  console.log(free ? `port ${p}: released ✓` : `port ${p}: STILL OWNED ✗（禁止重启，先人工排查）`);
  process.exit(free ? 0 : 1);
} else if (cmd === "verify") {
  const p = get("--port");
  const o = owners(p);
  console.log(o.length ? `port ${p}: OWNED by ${o.join(",")} ✗` : `port ${p}: free ✓`);
  process.exit(o.length ? 1 : 0);
} else { console.error("用法: lab-ctl.mjs status|stop|verify [--port P | --ports a,b]"); process.exit(2); }