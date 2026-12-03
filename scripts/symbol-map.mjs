#!/usr/bin/env node
// symbol-map.mjs — 关键符号定位表（零依赖 Node ≥18 · 只读 · 2026-11-18 改进 P1）
// 根治坑：按记忆中的旧目录布局直 grep/ls 落空（TW5 5.4 重构 core-server/ 等）。记忆布局只作假设不作路径。
// 用法: node symbol-map.mjs <项目目录> [--symbols server,route,auth,filesystem,widget,boot,render,template,upload,exec] [--out symbol-paths.json]
// 产出: 每符号 → 定义/承载文件 top 路径（basename 命中优先，其次内容定义式命中），供深读队列与 grep 消费
import { readdirSync, readFileSync, statSync, writeFileSync, existsSync } from "node:fs";
import { join, resolve, basename } from "node:path";

const args = process.argv.slice(2);
const dir = resolve(args.find(a => !a.startsWith("--")) || ".");
const si = args.indexOf("--symbols");
const symbols = (si >= 0 ? args[si + 1] : "server,route,auth,filesystem,widget,boot,render,template,upload,exec").split(",").map(s => s.trim()).filter(Boolean);
const oi = args.indexOf("--out");
const EXT = /\.(js|mjs|ts|py|php|java|rb|go)$/i;
const SKIP = /node_modules|\.git|dist|build|vendor|\.min\.|jasmine|leaflet|diff-match-patch/i;
const DEF = {
  server: /function Server|class Server|createServer|exports\.Server|app\s*=\s*(express|FastAPI|Flask)/,
  route: /exports\.(path|methods?)\s*=|@(app|router|api)\.(get|post|put|delete)|\.route\(|Blueprint\(/,
  auth: /authenticat|isAuthorized|login_required|requires_auth|check_permission|WWW-Authenticate/,
  filesystem: /generateTiddlerFilepath|saveTiddlerToFile|send_file|send_from_directory|readFile|writeFile|open\(/,
  widget: /assignAttributes|innerHTML|dangerouslySetInnerHTML|v-html|renderChildren/,
  boot: /defineTiddlerModules|modules\.define|startup|bootstrap|__init__/,
  render: /renderTiddler|render_template|Template\(|wikif|parseTree/,
  template: /transclude|include\(|require\(|render_template_string/,
  upload: /multipart|upload|putFile|saveUploadedFile|FileField/,
  exec: /eval\(|exec\(|child_process|subprocess|os\.system|popen|Runtime\.getRuntime/
};
const hits = {}; for (const s of symbols) hits[s] = [];
function walk(d, depth) {
  if (depth > 6) return;
  let ents; try { ents = readdirSync(d, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = join(d, e.name);
    if (e.isDirectory()) { if (!SKIP.test(e.name)) walk(p, depth + 1); continue; }
    if (!EXT.test(e.name) || SKIP.test(p)) continue;
    let st; try { st = statSync(p); } catch { continue; }
    if (st.size > 512 * 1024) continue;
    const bn = basename(p).toLowerCase();
    let txt = null;
    for (const s of symbols) {
      const baseHit = bn.includes(s);
      if (!baseHit && !(DEF[s] || new RegExp(s)).test("")) { /* noop */ }
      if (baseHit) { hits[s].push({ path: p, kind: "basename", line: 0 }); continue; }
      if (txt === null) { try { txt = readFileSync(p, "utf8"); } catch { txt = ""; } }
      const re = DEF[s] || new RegExp("\\b" + s + "\\b");
      const m = txt.match(re);
      if (m) hits[s].push({ path: p, kind: "content", line: txt.slice(0, m.index).split("\n").length });
    }
  }
}
walk(dir, 0);
const out = {};
for (const s of symbols) {
  const list = hits[s].sort((a, b) => (a.kind === "basename" ? 0 : 1) - (b.kind === "basename" ? 0 : 1)).slice(0, 6);
  out[s] = list;
  console.log(`── ${s} (${hits[s].length} hits, top ${list.length})`);
  for (const h of list) console.log(`   [${h.kind}] ${h.path}${h.line ? ":" + h.line : ""}`);
}
if (oi >= 0) { writeFileSync(args[oi + 1], JSON.stringify(out, null, 2)); console.log(`[+] ${args[oi + 1]}`); }