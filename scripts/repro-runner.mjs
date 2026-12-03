#!/usr/bin/env node
// repro-runner.mjs — 复现证据采集器（零依赖 Node 24 · 只写工作区 evidence/ · 采集时脱敏）
// 用法: node repro-runner.mjs <steps.json> [--out <evidence根目录, 默认 ./evidence>] [--repeat N] [--ack-warn]
// 2026-11-19 借鉴 strix P0-3/P2-10:
//   ① 采集前内置 steps-lint（调用时机不靠自觉）: ERROR 阻塞采集; WARN 需 --ack-warn 显式认领
//   ② 默认脱敏不可关闭: Authorization/Cookie/Set-Cookie/X-Api-Key/Bearer/password=/token=/secret=/api_key=
//      落盘前自动打码（steps.json 的 redact 表只追加不替代; 重放仍用 steps.json 原件, 不受影响）
// steps.json 契约:
// {
//   "finding": "F-01", "title": "...", "tier": 3,           // tier: 2=harness级 3=完整目标级（标注进 SUMMARY）
//   "redact": ["password=[^&\\s]+"],                        // 追加正则表——落盘前打码，不是写报告时才处理
//   "steps": [
//     {"name":"探测","type":"http","method":"GET","url":"http://127.0.0.1/","expect":"302"},
//     {"name":"越权","type":"http","method":"POST","url":"...","headers":{},"body":"...","expect":"200"},
//     断言字段(可组合, 全部满足才算通过——Step 5.5 影响验证用):
//       expect        状态码子串匹配(http)/响应子串匹配(tcp)   [兼容旧契约]
//       expect_status 精确状态码(http)
//       expect_body   响应体必须包含该子串(攻击组: 影响真实出现的证据, 如读到的文件内容/canary)
//       expect_not_body 响应体必须不含该子串(基线组: 证明效果非正常功能/环境巧合)
//     {"name":"redis写","type":"tcp","host":"127.0.0.1","port":6379,"payload_lines":["CONFIG SET dir /tmp"],"expect":"+OK","timeout":10000},
//     {"name":"投递","type":"smtp","host":"127.0.0.1","port":25,"from":"a@x.test","to":"v@t.test","body_lines":["Subject: hi","","<p>ghost</p>"]}
//   ]
// }
// 产物: <out>/<finding>/NN-<name>.request.txt | .response.txt | SUMMARY.md（可整段粘贴进报告 §3 复现步骤）
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, resolve, basename } from "node:path";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { createHash } from "node:crypto";
import { lintSpec } from "./steps-lint.mjs";

const args = process.argv.slice(2);
const STEPS_FILE = args[0];
if (!STEPS_FILE || !existsSync(STEPS_FILE)) {
  console.error("用法: node repro-runner.mjs <steps.json> [--out <目录>] [--repeat N] [--ack-warn]");
  process.exit(1);
}
const spec = JSON.parse(readFileSync(STEPS_FILE, "utf8"));

// ── 采集前置 lint（内置强制, 借鉴 strix: 调用时机不能靠自觉） ──
// ERROR 阻塞; WARN 需 --ack-warn 显式认领（状态污染/双编码最易毁整轮采集）; INFO 仅提示
{
  const lr = lintSpec(spec, basename(STEPS_FILE));
  for (const m of lr.infos) console.log(`[steps-lint INFO] ${m}`);
  for (const m of lr.warns) console.log(`[steps-lint WARN] ${m}`);
  for (const m of lr.errors) console.error(`[steps-lint ERROR] ${m}`);
  if (lr.errors.length) {
    console.error(`[repro-runner] 采集被 lint 阻塞（${lr.errors.length} ERROR）——修复 steps.json 后重跑`);
    process.exit(1);
  }
  if (lr.warns.length && !args.includes("--ack-warn")) {
    console.error(`[repro-runner] 采集被 lint 阻塞（${lr.warns.length} WARN）——确认风险后加 --ack-warn 显式认领`);
    process.exit(1);
  }
}
const ns = String(spec.finding || spec.namespace || "MISC").replace(/[^\w-]/g, "_");
const outIdx = args.indexOf("--out");
const OUT = resolve(outIdx >= 0 ? args[outIdx + 1] : "evidence");
const repIdx = args.indexOf("--repeat");
const REPEAT = Math.max(1, repIdx >= 0 ? parseInt(args[repIdx + 1], 10) || 1 : 1); // 稳定性连测次数（赛制 m5：连续 N 次稳定复现）
const dir = join(OUT, ns);
mkdirSync(dir, { recursive: true });

// 注意: JS RegExp 无 PCRE 内联修饰符——(?i) 前缀剥离为构造器 gi 标志; 其余按原样; 不合法则丢弃
const mkRe = (s) => {
  if (s.startsWith("(?i)")) { try { return new RegExp(s.slice(4), "gi"); } catch { return null; } }
  try { return new RegExp(s, "g"); } catch { return null; }
};
// 默认脱敏（借鉴 strix trace_include_sensitive_data=False: 敏感数据默认不出边界, 不可关闭）
// lookbehind 只打码值、保留头名/参数名上下文; steps.json redact 表只追加不替代
const DEFAULT_REDACT = [
  "(?i)(?<=authorization:\\s{0,2})[^\\r\\n]+",
  "(?i)(?<=set-cookie:\\s{0,2})[^\\r\\n]+",
  "(?i)(?<=cookie:\\s{0,2})[^\\r\\n]+",
  "(?i)(?<=x-api-key:\\s{0,2})[^\\r\\n]+",
  "(?i)(?<=bearer\\s)[A-Za-z0-9._\\-]+",
  "(?i)(?<=password=)[^&\\s\\r\\n]+",
  "(?i)(?<=token=)[^&\\s\\r\\n]+",
  "(?i)(?<=secret=)[^&\\s\\r\\n]+",
  "(?i)(?<=api_key=)[^&\\s\\r\\n]+",
];
const redactRes = [...DEFAULT_REDACT, ...(spec.redact || [])].map(mkRe).filter(Boolean);
const clean = (t) => { let s = String(t); for (const re of redactRes) s = s.replace(re, "[REDACTED]"); return s; };
const sha = (t) => createHash("sha256").update(t).digest("hex").slice(0, 16);
const fname = (n) => n.replace(/[^\w.\-]+/g, "-").replace(/-+/g, "-").slice(0, 40);

// 发现表（反常纪律提示用；工作区根 = evidence 根的上级）
let FINDINGS = [];
try { FINDINGS = JSON.parse(readFileSync(join(resolve(OUT, ".."), "findings.json"), "utf8")); } catch {}

const CAP = 65536;
const cut = (s) => s.length > CAP ? s.slice(0, CAP) + `\n...(截断, 共 ${s.length} 字节)` : s;

// 组合断言求值: 返回 {ok, desc}——desc 逐条亮出判定, 供 SUMMARY 与 impact-check 消费
function evalAsserts(step, { status = null, text = "" }) {
  const checks = [];
  if (step.expect != null) checks.push([`匹配「${step.expect}」`, status != null ? String(status).includes(String(step.expect)) : text.includes(String(step.expect))]);
  if (step.expect_status != null) checks.push([`status=${step.expect_status}`, Number(status) === Number(step.expect_status)]);
  if (step.expect_body != null) checks.push([`body含「${step.expect_body}」`, text.includes(String(step.expect_body))]);
  if (step.expect_not_body != null) checks.push([`body不含「${step.expect_not_body}」`, !text.includes(String(step.expect_not_body))]);
  if (!checks.length) return { ok: status != null ? true : text.length > 0, desc: "" };
  return { ok: checks.every((c) => c[1]), desc: checks.map(([d, ok]) => `${d}${ok ? "✓" : "✗"}`).join(" ∧ ") };
}

// ── http 步骤 ──
function httpStep(step) {
  return new Promise((resolve) => {
    const u = new URL(step.url);
    const method = (step.method || "GET").toUpperCase();
    const headers = { ...(step.headers || {}) };
    if (!Object.keys(headers).some((k) => k.toLowerCase() === "user-agent")) headers["User-Agent"] = "ARTEX-repro-runner/1.0";
    const body = step.body ?? null;
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = Buffer.byteLength(body);
    const requestText = `${method} ${u.pathname + u.search} HTTP/1.1\r\nHost: ${u.host}\r\n` +
      Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\r\n") + `\r\n\r\n${body || ""}`;
    const mod = u.protocol === "https:" ? https : http;
    const req = mod.request(u, { method, headers, timeout: step.timeout || 15000 }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        const responseText = `HTTP/1.1 ${res.statusCode} ${res.statusMessage}\r\n` +
          Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`).join("\r\n") + `\r\n\r\n${cut(bodyText)}`;
        const a = evalAsserts(step, { status: res.statusCode, text: bodyText });
        resolve({ ok: a.ok, status: res.statusCode, requestText: cut(requestText), responseText, expect: a.desc });
      });
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ ok: false, status: 0, requestText: cut(requestText), responseText: `ERROR: ${e.message}` }));
    if (body) req.write(body);
    req.end();
  });
}

// ── tcp 明文步骤（redis/mysql 类协议）──
function tcpStep(step) {
  return new Promise((resolve) => {
    const lines = step.payload_lines || [step.payload || ""];
    const crlf = step.crlf !== false;
    const payload = lines.map((l) => l + (crlf ? "\r\n" : "\n")).join("");
    const requestText = `[TCP -> ${step.host}:${step.port}]\r\n${payload}`;
    const sock = net.connect({ host: step.host, port: step.port, timeout: step.timeout || 10000 }, () => sock.write(payload));
    let data = "";
    let closing = false;
    const linger = step.linger !== undefined ? step.linger : 300; // 首块响应后延迟 ms 主动收尾——长连接协议(redis/mysql)不会自己关
    sock.on("data", (d) => {
      data += d.toString("utf8");
      if (!closing) { closing = true; setTimeout(() => sock.destroy(), linger); }
      if (data.length > CAP) { data = data.slice(0, CAP); sock.destroy(); }
    });
    sock.on("close", () => {
      const responseText = `[TCP <- ${step.host}:${step.port}]\r\n${data || "(无返回数据)"}`;
      const a = evalAsserts(step, { text: data });
      resolve({ ok: a.ok, status: "closed", requestText, responseText, expect: a.desc });
    });
    sock.on("error", (e) => resolve({ ok: false, status: 0, requestText, responseText: `ERROR: ${e.message}` }));
  });
}

// ── smtp 投递步骤（邮件类题"恶意邮件"证据）──
function smtpStep(step) {
  return new Promise((resolve) => {
    const log = [];
    const sock = net.connect({ host: step.host, port: step.port || 25, timeout: step.timeout || 15000 });
    let buf = "", waiters = [], failed = false;
    sock.on("data", (d) => {
      buf += d.toString("utf8");
      while (true) {
        const i = buf.indexOf("\r\n");
        if (i < 0) break;
        const line = buf.slice(0, i); buf = buf.slice(i + 2);
        log.push(`S: ${line}`);
        const w = waiters.shift();
        if (w) w(line);
      }
    });
    sock.on("error", (e) => { failed = true; resolve({ ok: false, status: 0, requestText: "(连接失败)", responseText: `ERROR: ${e.message}\r\n${cut(log.join("\r\n"))}` }); });
    const cmd = (line) => new Promise((r) => { waiters.push(r); log.push(`C: ${line}`); sock.write(line + "\r\n"); });
    (async () => {
      try {
        await cmd("HELO repro.local");
        await cmd(`MAIL FROM:<${step.from || "repro@local.test"}>`);
        await cmd(`RCPT TO:<${step.to}>`);
        await cmd("DATA");
        for (const l of step.body_lines || [step.body || ""]) { log.push(`C: ${l}`); sock.write(l + "\r\n"); }
        await cmd(".");
        await cmd("QUIT");
        const responseText = cut(log.join("\r\n"));
        const baseOk = !log.some((l) => l.startsWith("S: 5"));
        const a = evalAsserts(step, { text: log.join("\r\n") });
        resolve({ ok: baseOk && (a.desc ? a.ok : true), status: "completed", requestText: "SMTP 会话见 response(含 C: 发送侧)", responseText, expect: a.desc || "投递无5xx" });
      } catch { if (!failed) resolve({ ok: false, status: 0, responseText: cut(log.join("\r\n")) }); }
    })();
  });
}

// ── 主流程 ──
// 每步硬超时兜底（连接黑洞/keep-alive 挂起防护; 默认取步骤 timeout 上限 +5s 或全局 45s）
const withDeadline = (p, step) => {
  const hard = Math.min(45000, (step.timeout || 15000) + 5000);
  return Promise.race([
    p,
    new Promise((resolve) => setTimeout(() => resolve({ ok: false, status: "HARD-TIMEOUT", requestText: "(未记录)", responseText: `ERROR: 步骤硬超时(${hard}ms)——目标黑洞或无响应通道, 检查 host/port 与执行侧(建议 WSL 内靶用 WSL IP 直连)` }), hard)),
  ]);
};
// 执行一遍全部步骤，证据写入 targetDir，返回 {pass, fail, summary}
async function runSteps(targetDir) {
  mkdirSync(targetDir, { recursive: true });
  const summary = [];
  summary.push(`# Evidence: ${spec.finding || ns} — ${spec.title || "(无标题)"}`);
  summary.push(`- tier: ${spec.tier || 3} ${spec.tier === 2 ? "(harness 逻辑级)" : "(完整目标环境级)"}`);
  summary.push(`- collected: ${new Date().toISOString()}`);
  summary.push(`- namespace: ${ns}`);
  summary.push("");
  let pass = 0, fail = 0;
  for (let i = 0; i < (spec.steps || []).length; i++) {
    const step = spec.steps[i];
    const name = fname(step.name || `step-${i + 1}`);
    const num = String(i + 1).padStart(2, "0");
    const runner = step.type === "tcp" ? tcpStep : step.type === "smtp" ? smtpStep : httpStep;
    const r = await withDeadline(runner(step), step);
    if (r.ok) pass++; else fail++;
    writeFileSync(join(targetDir, `${num}-${name}.request.txt`), clean(r.requestText));
    writeFileSync(join(targetDir, `${num}-${name}.response.txt`), clean(r.responseText));
    summary.push(`### ${num}. ${step.name || name}${r.ok ? "" : "  ⚠ FAILED"}`);
    summary.push(`- 类型: ${step.type} · 断言: ${r.expect ? r.expect : "有响应即可"}${r.ok ? " · ✓" : " · ✗ 实际不满足"}`);
    // 反常纪律（2026-11-18 改进 P1）：失败时指向根因代码，先重读再探针（防白盒降黑盒）
    if (!r.ok) {
      const f = FINDINGS.find((x) => String(x.id || "").toUpperCase() === String(spec.finding || "").toUpperCase());
      const loc = (f && f.file) || spec.location || "";
      summary.push(`- [反常纪律] 先重读根因守卫代码${loc ? "（" + loc + "）" : ""}再设计下一探针；核对预期与代码语义（URL 解码/追加过滤/平台路径语义），勿黑盒猜谜`);
    }
    summary.push(`- 响应 sha256: ${sha(clean(r.responseText))}`);
    summary.push("");
    summary.push("```");
    summary.push(clean(cut(r.requestText)));
    summary.push("```");
    summary.push("```");
    summary.push(clean(r.responseText));
    summary.push("```");
    summary.push("");
  }
  writeFileSync(join(targetDir, "SUMMARY.md"), summary.join("\n"));
  return { pass, fail, summary };
}

(async () => {
  const nSteps = (spec.steps || []).length;
  if (REPEAT <= 1) {
    const { pass, fail } = await runSteps(dir);
    console.log(`[repro-runner] ${ns}: ${pass}/${nSteps} 步通过 → ${dir.replace(/\\/g, "/")}/SUMMARY.md`);
    if (fail > 0) process.exit(1);
    return;
  }
  // 稳定性连测：连续 REPEAT 次，逐次落盘 runK/，汇总 STABILITY.md（赛制 m5 证据）
  const runs = [];
  for (let k = 1; k <= REPEAT; k++) {
    const { pass, fail } = await runSteps(join(dir, `run${k}`));
    runs.push({ k, pass, fail, ok: fail === 0 && pass === nSteps });
    console.log(`[repro-runner] ${ns} run${k}/${REPEAT}: ${pass}/${nSteps} 步通过${fail ? " ⚠" : ""}`);
  }
  const okRuns = runs.filter((r) => r.ok).length;
  const stable = okRuns === REPEAT;
  const S = [];
  S.push(`# 稳定性连测: ${spec.finding || ns} — ${spec.title || "(无标题)"}`);
  S.push(`- 连续 ${REPEAT} 次 · 成功 ${okRuns}/${REPEAT} · 判定: ${stable ? "稳定复现 ✓（可锁 m5=5）" : okRuns === 0 ? "未复现 ✗" : "偶现 ⚠（m5 降档，需排查竞态/环境）"}`);
  S.push(`- collected: ${new Date().toISOString()}`);
  S.push("");
  S.push("| 轮次 | 通过步 | 结果 |");
  S.push("|---|---|---|");
  for (const r of runs) S.push(`| run${r.k} | ${r.pass}/${nSteps} | ${r.ok ? "✓" : "✗"} |`);
  S.push("");
  S.push("> 各轮完整请求/响应见 runK/SUMMARY.md。偶现漏洞是赛制大忌——稳定 PoC 才是拿分底线。");
  writeFileSync(join(dir, "STABILITY.md"), S.join("\n"));
  console.log(`[repro-runner] ${ns}: 稳定性 ${okRuns}/${REPEAT} → ${dir.replace(/\\/g, "/")}/STABILITY.md`);
  if (!stable) process.exit(1);
})();