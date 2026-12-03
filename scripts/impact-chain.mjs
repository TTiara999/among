#!/usr/bin/env node
// impact-chain.mjs — 单根因影响最大化 + 跨根因联动 + 日志完整性（2026-12-02 · 零依赖 Node ≥18 · 只写工作区）
// 回答的问题:
//   1 同一根因沿 IM0~IM5 实际走到哪一级? 天花板被什么挡住?
//   2 多个根因能否按 capability.requires/provides 串成链? 断在哪?
//   3 升级/联动过程的日志与证据是否可复核?
// 用法:
//   node impact-chain.mjs <工作区>                 # 生成 impact-chain.json + IMPACT-CHAIN.md（内部台账）
//   node impact-chain.mjs <工作区> --check         # 校验 impact_ladder / chains.json / 日志，不写文件
//   node impact-chain.mjs <工作区> --check --strict
//        [--top 10] [--depth 4] [--entry unauth,user] [--json]
// 输入:
//   findings.json（v2；可选 impact_ladder / capability，契约见 references/findings-schema.json）
//   chains.json（可选；{version:1, assumptions:[], chains:[]}，契约见 references/chains-schema.json）
//   logs/impact/F-XX/attempts.jsonl、logs/chain/CH-XX/session.jsonl、evidence/**
// 输出:
//   build: impact-chain.json + IMPACT-CHAIN.md
//   check: stdout（--json 输出机器可读）
// 退出码: 0=无 error; 1=有 error; 2=用法/工作区错误
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, isAbsolute } from "node:path";
import {
  loadFindings, rootCauseKey, writeJson, parseArgs, isMainModule, nowIso,
} from "./contest-lib.mjs";

const IM_LEVELS = ["IM0", "IM1", "IM2", "IM3", "IM4", "IM5"];
const IM_LABEL = {
  IM0: "触发", IM1: "行为控制", IM2: "数据读取",
  IM3: "写入/身份/权限", IM4: "执行/主机控制", IM5: "跨界/持久",
};
const RESULTS = new Set(["success", "failed", "blocked", "not_attempted", "skipped"]);

// 高价值终点词表：命中即视为链的收益方向。分数只用于建议排序，不参与定级。
const HIGH_VALUE = [
  { re: /^flag:/, score: 10, label: "flag/目标数据" },
  { re: /^exec:/, score: 10, label: "命令/代码执行" },
  { re: /^auth:admin/, score: 9, label: "管理员权限" },
  { re: /^secret:/, score: 8, label: "凭据/密钥" },
  { re: /^net:(internal|lateral)/, score: 8, label: "内网/横向" },
  { re: /^read:(db|database|any|other-user|tenant)/, score: 7, label: "敏感数据读取" },
  { re: /^write:(db|database|any|other-user|tenant|file|config)/, score: 7, label: "数据/配置写入" },
  { re: /^ui:admin/, score: 6, label: "后台界面" },
  { re: /^read:(file|config)/, score: 5, label: "文件/配置读取" },
];

const SEV_RANK = { Low: 0, Medium: 1, High: 2, Critical: 3 };

const normCap = (v) => String(v || "").trim().toLowerCase().replace(/\s+/g, "");
const capList = (v) => (Array.isArray(v) ? v : v ? [v] : []).map(normCap).filter(Boolean);
const normIm = (v) => {
  const m = /^im([0-5])$/i.exec(String(v || "").trim());
  return m ? `IM${m[1]}` : "";
};
const imRank = (v) => IM_LEVELS.indexOf(normIm(v));
const isConfirmed = (f) => String(f?.status || "").toLowerCase() === "confirmed";

function capParts(c) {
  const s = normCap(c);
  const i = s.indexOf(":");
  return i < 0 ? { domain: s, value: "*" } : { domain: s.slice(0, i), value: s.slice(i + 1) };
}

// 起点 -> 身份的隐含能力：entry:user 视为已持有普通用户会话，entry:admin 视为已具备管理员身份。
// 这样 finding 可以写 requires:["auth:user"]，而不必把"我是怎么拿到账号的"混进能力模型。
const ENTRY_IMPLIES = {
  "entry:user": ["auth:user"],
  "entry:admin": ["entry:user", "auth:user", "auth:admin"],
};

// 能力匹配：精确 / 同域通配 / any / entry 隐含身份。不同域不自动匹配（net:ssrf ≠ net:internal）。
function capMatches(provide, require) {
  const p = capParts(provide), r = capParts(require);
  if (!p.domain || !r.domain) return false;
  if (p.domain === r.domain) {
    if (p.value === "*" || r.value === "*" || p.value === "any" || r.value === "any") return true;
    if (p.value === r.value) return true;
  }
  return (ENTRY_IMPLIES[`${p.domain}:${p.value}`] || []).includes(`${r.domain}:${r.value}`);
}

function capsSatisfied(caps, required) {
  const have = Array.isArray(caps) ? caps : [...caps];
  return capList(required).every((r) => have.some((p) => capMatches(p, r)));
}

function highValueOf(caps) {
  let best = null;
  for (const c of capList(caps)) {
    for (const rule of HIGH_VALUE) {
      if (rule.re.test(c) && (!best || rule.score > best.score)) best = { capability: c, label: rule.label, score: rule.score };
    }
  }
  return best;
}

function normalizeCapability(cap) {
  const c = cap && typeof cap === "object" ? cap : {};
  return {
    requires: capList(c.requires),
    provides: capList(c.provides),
    terminal: !!c.terminal,
  };
}

function normalizeLadder(l) {
  const o = l && typeof l === "object" ? l : {};
  return {
    raw: o,
    achieved: normIm(o.achieved),
    ceiling: normIm(o.ceiling),
    note: String(o.note || ""),
    blocked_by: Array.isArray(o.blocked_by) ? o.blocked_by : [],
    attempts: Array.isArray(o.attempts) ? o.attempts : [],
  };
}

function cleanPath(p) { return String(p || "").split("#")[0].trim(); }

function existsRel(ws, p) {
  const s = cleanPath(p);
  if (!s) return false;
  if (isAbsolute(s)) return existsSync(s);
  return [ws, join(ws, ".."), process.cwd()].some((base) => existsSync(join(base, s)));
}

function resolveRel(ws, p) {
  const s = cleanPath(p);
  if (isAbsolute(s)) return s;
  const cands = [join(ws, s), join(ws, "..", s), join(process.cwd(), s)];
  return cands.find((c) => existsSync(c)) || join(ws, s);
}

function readJsonl(p) {
  const text = readFileSync(p, "utf8");
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  const records = [], errors = [];
  lines.forEach((line, i) => {
    try {
      const o = JSON.parse(line);
      if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error("不是对象");
      records.push(o);
    } catch (e) {
      errors.push(`第 ${i + 1} 行不是合法 JSON: ${e.message}`);
    }
  });
  return { records, errors, lines: lines.length };
}

// prev_hash/hash 连续性：只有两端都存在时才校验，避免把"没写哈希"误判为断链。
function checkHashChain(records) {
  const errs = [];
  let prev = null;
  records.forEach((r, i) => {
    if (r.prev_hash !== undefined && prev !== null && String(r.prev_hash) !== String(prev)) {
      errs.push(`第 ${i + 1} 条 prev_hash 断链（期望 ${prev}，实际 ${r.prev_hash}）`);
    }
    prev = r.hash !== undefined ? r.hash : null;
  });
  return errs;
}

function nextAction(f, next) {
  if (!next) return "已达 IM5：记录跨界/持久证据与授权边界";
  const caps = f._cap.provides;
  if (caps.some((c) => /^net:ssrf/.test(c))) return "SSRF 升级：探测 127.0.0.1/内网/云 metadata，拿内部响应内容（IM2）";
  if (caps.some((c) => /^read:file/.test(c))) return "文件读升级：从已知文件扩到配置/密钥/他人数据，做内容级 canary 匹配（IM2）";
  if (caps.some((c) => /^(exec|code):/.test(c))) return "执行升级：命令输出回显 + canary 文件落地 + 反连会话（IM4）";
  if (caps.some((c) => /^auth:/.test(c))) return "身份升级：用低权身份完成 admin 操作并读取他人数据（IM3）";
  if (caps.some((c) => /^write:/.test(c))) return "写入升级：改他人资源/配置并验证持久生效（IM3）";
  const byLevel = {
    IM1: "先证明行为可控：基线/攻击对照下目标行为发生改变",
    IM2: "升级到数据读取：选越权目标 + 内容级 canary 断言",
    IM3: "升级到写入/身份：写后读回、权限变更生效、会话可用",
    IM4: "升级到执行：命令回显 / canary 文件 / 反连会话",
    IM5: "升级到跨界：跨租户/内网横向/持久化端到端证据",
  };
  return byLevel[next] || "按影响阶梯逐轴升级，并保留日志";
}

function buildLadderRows(findings) {
  return findings.filter(isConfirmed).map((f) => {
    const il = f._il;
    const next = il.achieved ? (IM_LEVELS[imRank(il.achieved) + 1] || null) : "IM1";
    return {
      id: f.id,
      title: f.title || "",
      severity: f.severity || "",
      status: f.status || "",
      achieved: il.achieved || null,
      ceiling: il.ceiling || null,
      next,
      next_action: nextAction(f, next),
      blocked: il.blocked_by.map((b) => `${b.level || "?"}: ${b.reason || ""}${b.guard ? ` @${b.guard}` : ""}`),
      attempts: il.attempts.length,
      evidence: il.attempts.filter((a) => a.evidence).length,
      logs: il.attempts.filter((a) => a.log).length,
      note: il.note,
    };
  });
}

function capabilityGaps(findings, assumptions) {
  const confirmed = findings.filter(isConfirmed);
  const missing = [], unused = [];
  for (const f of confirmed) {
    for (const r of f._cap.requires) {
      if (/^entry:/.test(r)) continue;
      if (capsSatisfied(assumptions, [r])) continue; // 起点假设已满足（含 entry:user -> auth:user）
      const provider = confirmed.find((o) => o._cap.provides.some((p) => capMatches(p, r)));
      if (!provider) missing.push({ finding: f.id, capability: r, hint: "无 finding 提供该能力；链会在此断开" });
    }
  }
  for (const f of confirmed) {
    for (const p of f._cap.provides) {
      const consumer = confirmed.find((o) => o.id !== f.id && o._cap.requires.some((r) => capMatches(p, r)));
      if (!consumer) unused.push({ finding: f.id, capability: p, hint: "未被其他 finding 消费；可作为单根因终点或待发现链" });
    }
  }
  return { missing, unused };
}

function suggestChains(findings, assumptions, opts) {
  const confirmed = findings.filter(isConfirmed);
  const byId = new Map(confirmed.map((f) => [f.id, f]));
  const starts = confirmed.filter((f) => capsSatisfied(assumptions, f._cap.requires));
  const results = [];
  const seen = new Set();
  let steps = 0;
  const MAX_STEPS = 20000;

  const hopDetail = (path) => path.map((f) => ({
    finding: f.id,
    achieved: f._il.achieved || null,
    ceiling: f._il.ceiling || null,
    provides: f._cap.provides,
    hasEvidence: f._il.attempts.some((a) => a.evidence),
    hasLog: f._il.attempts.some((a) => a.log),
  }));

  function record(path, hv) {
    const key = path.map((f) => f.id).join(">");
    if (seen.has(key)) return;
    seen.add(key);
    const roots = new Set(path.map((f) => f._root));
    if (roots.size < 2) return;
    const maxIm = Math.max(...path.map((f) => imRank(f._il.achieved)));
    const score = Number((hv.score + Math.max(maxIm, 0) * 2 - (path.length - 2) * 1.5).toFixed(2));
    results.push({
      id: `SUG-${String(results.length + 1).padStart(2, "0")}`,
      hops: path.map((f) => f.id),
      terminal: hv.capability,
      terminal_label: hv.label,
      score,
      root_keys: [...roots],
      hop_detail: hopDetail(path),
    });
  }

  function dfs(path, visited, caps) {
    if (++steps > MAX_STEPS || results.length > 500) return;
    const last = path[path.length - 1];
    const hv = highValueOf(last._cap.provides);
    if (hv && path.length >= 2) record(path, hv);
    if (path.length >= opts.depth) return;
    for (const n of confirmed) {
      if (visited.has(n.id)) continue;
      if (!n._cap.requires.length) continue;
      // 链 hop 必须依赖一个"非初始"能力，否则只是两个独立发现的拼接。
      if (!n._cap.requires.some((r) => !capsSatisfied(assumptions, [r]))) continue;
      if (!capsSatisfied(caps, n._cap.requires)) continue;
      const nextCaps = new Set(caps);
      for (const p of n._cap.provides) nextCaps.add(p);
      if (nextCaps.size === caps.size) continue; // 没有新增能力 = 不构成推进
      dfs([...path, n], new Set([...visited, n.id]), nextCaps);
    }
  }

  for (const s of starts) {
    const caps = new Set([...assumptions, ...s._cap.provides]);
    dfs([s], new Set([s.id]), caps);
  }
  results.sort((a, b) => b.score - a.score || a.hops.length - b.hops.length);
  return results.slice(0, opts.top);
}

function validateChains(ws, findings, chainsDoc, assumptions, errors, warnings) {
  const byId = new Map(findings.map((f) => [f.id, f]));
  const doc = Array.isArray(chainsDoc)
    ? { version: 1, assumptions, chains: chainsDoc }
    : (chainsDoc && typeof chainsDoc === "object" ? chainsDoc : {});
  const chains = Array.isArray(doc.chains) ? doc.chains : [];
  const rows = [];
  const confirmedChains = chains.filter((c) => String(c?.status || "") === "confirmed");
  if (confirmedChains.length > 3) {
    warnings.push(`已确认联动链 ${confirmedChains.length} 条 > 报告上限 3 条——只详写 3 条，其余降为一句话索引`);
  }

  for (const c of chains) {
    const id = String(c?.id || "");
    const row = {
      id, title: String(c?.title || ""), status: String(c?.status || ""),
      entry: String(c?.entry || ""), terminal: normIm(c?.terminal_impact) || null,
      hops: [], issues: [],
    };
    const pushIssue = (msg, hard = true) => {
      row.issues.push(msg);
      (hard ? errors : warnings).push(`${id || "(无 id)"}: ${msg}`);
    };

    if (!/^CH-\d{2,}$/.test(id)) pushIssue("id 建议 CH-NN 形态", false);
    if (!["planned", "confirmed", "blocked", "dismissed"].includes(row.status)) pushIssue(`status 非法（${row.status}）`);
    if (!row.terminal) pushIssue("terminal_impact 缺失或非法（IM1~IM5）");
    if (!row.entry) pushIssue("缺 entry（链起点能力）");
    if (c?.entry && !assumptions.some((a) => capMatches(a, normCap(c.entry)) || a === normCap(c.entry))) {
      pushIssue(`entry ${c.entry} 不在 assumptions 中`);
    }

    const hops = Array.isArray(c?.hops) ? c.hops : [];
    if (hops.length < 2) pushIssue("联动链至少 2 hop（单 finding 属影响最大化，不是链）");
    const hopIds = hops.map((h) => String(h?.finding || "").toUpperCase());
    if (new Set(hopIds).size !== hopIds.length) pushIssue("同一 finding 在一链中重复（成环）");
    const roots = new Set(hopIds.map((x) => byId.get(x)?._root || `missing:${x}`));
    if (hopIds.length >= 2 && roots.size < 2) pushIssue(`链内 root_key 只有 ${roots.size} 个——同根因变体不构成联动链`);

    const caps = new Set(assumptions);
    hops.forEach((h, i) => {
      const fid = String(h?.finding || "").toUpperCase();
      const f = byId.get(fid);
      if (!f) { pushIssue(`hop${i + 1} 引用不存在的 ${fid}`); return; }
      if (!isConfirmed(f) && row.status === "confirmed") pushIssue(`confirmed 链的 hop${i + 1} ${fid} 状态为 ${f.status}`);
      const req = h?.requires && capList(h.requires).length ? capList(h.requires) : f._cap.requires;
      const prov = h?.provides && capList(h.provides).length ? capList(h.provides) : f._cap.provides;
      if (!req.length) pushIssue(`hop${i + 1} ${fid} 未声明 requires——无法证明前置被满足`, false);
      if (!prov.length) pushIssue(`hop${i + 1} ${fid} 未声明 provides——无法证明能力传递`, false);
      const unmet = req.filter((r) => !capsSatisfied(caps, [r]));
      if (unmet.length) pushIssue(`hop${i + 1} ${fid} 前置 ${unmet.join(",")} 未被前序能力满足`);
      if (i > 0 && !req.some((r) => !capsSatisfied(assumptions, [r]))) {
        pushIssue(`hop${i + 1} ${fid} 的前置全部由初始假设满足——该 hop 与链无依赖，属独立发现拼接`);
      }
      for (const p of prov) caps.add(p);
      row.hops.push({ finding: fid, requires: req, provides: prov });
      if (h?.evidence && !existsRel(ws, h.evidence)) pushIssue(`hop${i + 1} evidence 不存在（${h.evidence}）`);
      if (h?.log && !existsRel(ws, h.log)) pushIssue(`hop${i + 1} log 不存在（${h.log}）`);
      if (row.status === "confirmed" && !h?.evidence && !h?.log) pushIssue(`confirmed 链 hop${i + 1} 缺 evidence/log`);
    });

    if (row.terminal && imRank(row.terminal) < 2 && row.status === "confirmed") {
      pushIssue(`终点 ${row.terminal} 偏低（<IM2），组合链收益有限`, false);
    }
    const lastProv = row.hops.length ? row.hops[row.hops.length - 1].provides : [];
    if (row.status === "confirmed" && !highValueOf(lastProv)) {
      pushIssue("终点 capability 未命中高价值词表（flag/exec/admin/内网/敏感数据）", false);
    }
    const domains = new Set(row.hops.flatMap((h) => h.provides.map((p) => capParts(p).domain)));
    if (domains.size >= 2 && c?.scope_change !== true) {
      pushIssue(`跨 ${domains.size} 个能力域（${[...domains].join(",")}），建议 scope_change=true 并复核 S:C`, false);
    }

    if (row.status === "confirmed") {
      if (!c?.run_log) pushIssue("confirmed 链缺 run_log（一镜到底会话日志）");
      else if (!existsRel(ws, c.run_log)) pushIssue(`run_log 不存在（${c.run_log}）`);
      else {
        const jl = readJsonl(resolveRel(ws, c.run_log));
        if (!jl.lines) pushIssue("run_log 为空");
        if (jl.errors.length) jl.errors.forEach((e) => pushIssue(`run_log ${e}`));
        jl.records.forEach((r, j) => {
          if (!r.ts && !r.time) pushIssue(`run_log 第 ${j + 1} 条缺 ts/time`, false);
        });
        checkHashChain(jl.records).forEach((e) => pushIssue(`run_log ${e}`));
      }
      if (Array.isArray(c?.evidence)) {
        for (const e of c.evidence) if (!existsRel(ws, e)) pushIssue(`evidence 不存在（${e}）`);
      }
    }
    if (findings.some((f) => f.id === id)) pushIssue("链编号与 finding 编号重叠——链不得作为独立发现计数");
    rows.push(row);
  }
  return { count: chains.length, confirmed: confirmedChains.length, rows, assumptions };
}

function validate(ws, findings, chainsDoc, assumptions, opts) {
  const errors = [], warnings = [];
  const confirmed = findings.filter(isConfirmed);

  for (const f of confirmed) {
    if (!f.impact_ladder || typeof f.impact_ladder !== "object") {
      const msg = `${f.id}: 缺 impact_ladder——未记录单根因影响最大化`;
      if (opts.strict && ["High", "Critical"].includes(f.severity)) errors.push(msg);
      else warnings.push(msg);
      continue;
    }
    const il = f._il;
    if (!il.achieved) errors.push(`${f.id}: impact_ladder.achieved 缺失或非法（IM0~IM5）`);
    if (!il.ceiling) warnings.push(`${f.id}: 未声明 ceiling（建议写结构性上限与 blocked_by）`);
    if (il.ceiling && il.achieved && imRank(il.ceiling) < imRank(il.achieved)) {
      errors.push(`${f.id}: ceiling ${il.ceiling} < achieved ${il.achieved}——天花板不能低于已证明等级`);
    }
    if (il.ceiling && il.achieved && imRank(il.ceiling) > imRank(il.achieved)) {
      if (!il.blocked_by.length && !il.note.trim()) {
        const msg = `${f.id}: ceiling ${il.ceiling} > achieved ${il.achieved}，但缺 blocked_by/note 论证`;
        if (opts.strict) errors.push(msg); else warnings.push(msg);
      }
      il.blocked_by.forEach((b, i) => {
        if (!normIm(b?.level)) warnings.push(`${f.id}: blocked_by[${i}] 缺合法 level`);
        if (!String(b?.reason || "").trim()) errors.push(`${f.id}: blocked_by[${i}] 缺 reason`);
        if (!b?.guard && !b?.evidence) {
          const msg = `${f.id}: blocked_by[${i}] 缺 guard(file:line) 或 evidence（天花板论证不可复核）`;
          if (opts.strict) errors.push(msg); else warnings.push(msg);
        }
        if (b?.evidence && !existsRel(ws, b.evidence)) errors.push(`${f.id}: blocked_by[${i}] evidence 不存在（${b.evidence}）`);
      });
    }
    if (il.achieved && il.achieved !== "IM0" && !il.attempts.some((a) => normIm(a.level) === il.achieved)) {
      warnings.push(`${f.id}: achieved ${il.achieved} 无对应 attempts 记录（升级链不可复核）`);
    }
    il.attempts.forEach((a, i) => {
      if (!normIm(a?.level)) errors.push(`${f.id}: attempts[${i}] level 非法`);
      if (!String(a?.action || "").trim()) errors.push(`${f.id}: attempts[${i}] 缺 action`);
      const result = String(a?.result || "").toLowerCase();
      if (!RESULTS.has(result)) warnings.push(`${f.id}: attempts[${i}] result 建议 success/failed/blocked/not_attempted`);
      if (["success", "failed"].includes(result) && !a?.evidence && !a?.log) {
        warnings.push(`${f.id}: attempts[${i}] ${result} 但 evidence/log 均缺`);
      }
      if (a?.evidence && !existsRel(ws, a.evidence)) errors.push(`${f.id}: attempts[${i}] evidence 不存在（${a.evidence}）`);
      if (a?.log) {
        if (!existsRel(ws, a.log)) errors.push(`${f.id}: attempts[${i}] log 不存在（${a.log}）`);
        else {
          const jl = readJsonl(resolveRel(ws, a.log));
          if (!jl.lines) errors.push(`${f.id}: attempts[${i}] log 为空`);
          jl.errors.forEach((e) => errors.push(`${f.id}: attempts[${i}] ${e}`));
          jl.records.forEach((r, j) => {
            if (!r.ts && !r.time) warnings.push(`${f.id}: attempts[${i}] log 第 ${j + 1} 条缺 ts/time`);
            if (!r.action) warnings.push(`${f.id}: attempts[${i}] log 第 ${j + 1} 条缺 action`);
            if (!r.result) warnings.push(`${f.id}: attempts[${i}] log 第 ${j + 1} 条缺 result`);
          });
          checkHashChain(jl.records).forEach((e) => errors.push(`${f.id}: attempts[${i}] ${e}`));
        }
      }
    });
    if (["High", "Critical"].includes(f.severity) && il.achieved && imRank(il.achieved) <= 1) {
      warnings.push(`${f.id}: 声称 ${f.severity} 但 achieved ${il.achieved}（≤IM1 行为控制）——需升级到 IM2+ 内容级证据或降级`);
    }
    if (opts.strict && ["High", "Critical"].includes(f.severity) && (!f._cap.requires.length || !f._cap.provides.length)) {
      errors.push(`${f.id}: --strict：High/Critical 未声明 capability.requires/provides，无法参与联动分析`);
    }
  }

  assumptions.forEach((a) => {
    if (!/^entry:[a-z0-9*_-]+$/.test(a)) warnings.push(`assumptions 非法/非常规起点: ${a}`);
  });
  if (!chainsDoc) warnings.push("未发现 chains.json——跨根因联动未声明（如本题无需联动可忽略）");

  const chains = validateChains(ws, findings, chainsDoc, assumptions, errors, warnings);
  return { errors, warnings, chains };
}

const cell = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").slice(0, 180);

function renderMarkdown(out) {
  const L = [];
  const p = (s = "") => L.push(s);
  p("# 影响最大化与根因联动台账");
  p("");
  p(`> 生成时间：${out.generated_at} · 工作区：\`${out.workspace}\``);
  p("> 内部台账，不默认交付；方法与契约见 `references/impact-chain.md`。");
  p("");

  p("## 1. 单根因影响阶梯");
  p("");
  if (!out.ladder.length) p("（无 confirmed 发现）");
  else {
    p("| 编号 | 标题 | 等级 | 已达 | 天花板 | 下一级动作 | 尝试/证据/日志 |");
    p("|---|---|---|---|---|---|---|");
    for (const r of out.ladder) {
      p(`| ${r.id} | ${cell(r.title)} | ${r.severity || "-"} | ${r.achieved || "未记录"} | ${r.ceiling || "-"} | ${cell(r.next_action)} | ${r.attempts}/${r.evidence}/${r.logs} |`);
    }
    const blocked = out.ladder.filter((r) => r.blocked.length);
    if (blocked.length) {
      p("");
      p("### 天花板论证");
      for (const r of blocked) p(`- **${r.id}**：${cell(r.blocked.join("；"))}`);
    }
  }
  p("");

  p("## 2. 能力缺口");
  p("");
  if (!out.capability_gaps.missing.length && !out.capability_gaps.unused.length) p("（无）");
  if (out.capability_gaps.missing.length) {
    p("### 2.1 前置无人提供（链会断）");
    for (const g of out.capability_gaps.missing) p(`- ${g.finding} requires \`${g.capability}\`：${g.hint}`);
  }
  if (out.capability_gaps.unused.length) {
    p("### 2.2 能力未被消费（可作为终点/待发现链）");
    for (const g of out.capability_gaps.unused) p(`- ${g.finding} provides \`${g.capability}\`：${g.hint}`);
  }
  p("");

  p("## 3. 建议联动链（自动推导 · 未验证）");
  p("");
  if (!out.suggested_chains.length) p("（无：多为单点发现，或 capability 未声明）");
  for (const s of out.suggested_chains) {
    p(`### ${s.id} ${s.hops.join(" → ")}`);
    p(`- 终点：\`${s.terminal}\`（${s.terminal_label}） · 根因数：${s.root_keys.length} · 排序分：${s.score}`);
    const detail = s.hop_detail.map((h) => `${h.finding}(${h.achieved || "未定"}${h.hasEvidence ? "" : "/无证据"}${h.hasLog ? "" : "/无日志"})`).join(" → ");
    p(`- hop 状态：${detail}`);
    p("");
  }

  p("## 4. 已声明联动链");
  p("");
  if (!out.declared_chains.rows.length) p("（未建 chains.json；如需联动分析，按 `references/chains-schema.json` 建）");
  else {
    p("| 编号 | 标题 | 状态 | 入口 | hops | 终点 | 问题 |");
    p("|---|---|---|---|---|---|---|");
    for (const c of out.declared_chains.rows) {
      p(`| ${c.id} | ${cell(c.title)} | ${c.status} | ${cell(c.entry)} | ${c.hops.map((h) => h.finding).join(" → ")} | ${c.terminal || "-"} | ${cell(c.issues.join("；") || "✓")} |`);
    }
  }
  p("");

  p("## 5. 校验结果");
  p("");
  p(`- 状态：**${out.check.ok ? "PASS（无 error）" : "FAIL"}**`);
  if (!out.check.errors.length && !out.check.warnings.length) p("- 无 error / warning");
  for (const e of out.check.errors) p(`- ❌ ${cell(e)}`);
  for (const w of out.check.warnings) p(`- ⚠️ ${cell(w)}`);
  p("");
  return L.join("\n");
}

function printHuman(out) {
  console.log(`影响阶梯/联动校验：${out.workspace}`);
  console.log(`  发现 ${out.summary.findings} 条（confirmed ${out.summary.confirmed}） · impact_ladder ${out.summary.ladder_recorded} 条 · 声明链 ${out.summary.declared_chains} 条（confirmed ${out.summary.confirmed_chains}）`);
  console.log(`  建议链 ${out.suggested_chains.length} 条 · 能力缺口/未消费 ${out.capability_gaps.missing.length + out.capability_gaps.unused.length} 项`);
  console.log(`  ${out.check.ok ? "PASS（无 error）" : "FAIL"}`);
  for (const e of out.check.errors) console.log(`  ❌ ${e}`);
  for (const w of out.check.warnings) console.log(`  ⚠️ ${w}`);
  if (!out.check.errors.length && !out.check.warnings.length) console.log("  无 error / warning");
}

function resolveAssumptions(flags, chainsDoc) {
  if (flags.entry) {
    return String(flags.entry).split(",").map((e) => normCap(String(e).includes(":") ? e : `entry:${e}`)).filter(Boolean);
  }
  const fromDoc = chainsDoc && Array.isArray(chainsDoc.assumptions) ? chainsDoc.assumptions : null;
  return (fromDoc && fromDoc.length ? fromDoc : ["entry:unauth", "entry:user"]).map(normCap).filter(Boolean);
}

function readJsonStrict(p) {
  if (!existsSync(p)) return { exists: false, ok: true, value: null };
  try {
    return { exists: true, ok: true, value: JSON.parse(readFileSync(p, "utf8")) };
  } catch (e) {
    return { exists: true, ok: false, error: e.message, value: null };
  }
}

export function analyzeImpactChain(ws, opts = {}) {
  const findingsFile = readJsonStrict(join(ws, "findings.json"));
  const chainsFile = readJsonStrict(join(ws, "chains.json"));
  const findings = loadFindings(ws).map((f) => ({
    ...f,
    id: String(f.id || "").toUpperCase(),
    _root: rootCauseKey(f),
    _cap: normalizeCapability(f.capability),
    _il: normalizeLadder(f.impact_ladder),
  }));
  const chainsDoc = chainsFile.ok ? chainsFile.value : null;
  const assumptions = opts.assumptions || resolveAssumptions({}, chainsDoc);
  const merged = {
    top: Number(opts.top || 10),
    depth: Number(opts.depth || 4),
    strict: !!opts.strict,
  };
  const ladder = buildLadderRows(findings);
  const gaps = capabilityGaps(findings, assumptions);
  const suggestions = suggestChains(findings, assumptions, merged);
  const check = validate(ws, findings, chainsDoc, assumptions, merged);
  const parseErrors = [];
  if (findingsFile.exists && !findingsFile.ok) parseErrors.push(`findings.json 解析失败: ${findingsFile.error}`);
  if (chainsFile.exists && !chainsFile.ok) parseErrors.push(`chains.json 解析失败: ${chainsFile.error}`);
  if (!findingsFile.exists) parseErrors.push("未发现 findings.json（影响阶梯/联动无从校验）");
  check.errors.unshift(...parseErrors);
  const confirmed = findings.filter(isConfirmed);
  const ladderRecorded = confirmed.filter((f) => f.impact_ladder && f._il.achieved).length;
  return {
    generated_at: nowIso(),
    workspace: ws,
    assumptions,
    summary: {
      findings: findings.length,
      confirmed: confirmed.length,
      ladder_recorded: ladderRecorded,
      declared_chains: check.chains.count,
      confirmed_chains: check.chains.confirmed,
    },
    ladder,
    capability_gaps: gaps,
    suggested_chains: suggestions,
    declared_chains: check.chains,
    check: { ok: check.errors.length === 0, errors: check.errors, warnings: check.warnings },
  };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  if (!pos[0]) {
    console.error("用法: node impact-chain.mjs <工作区> [--check] [--strict] [--top 10] [--depth 4] [--entry unauth,user] [--json]");
    process.exit(2);
  }
  const ws = resolve(pos[0]);
  if (!existsSync(ws)) {
    console.error(`工作区不存在: ${ws}`);
    process.exit(2);
  }
  const checkMode = !!flags.check;
  const assumptions = flags.entry ? resolveAssumptions({ entry: flags.entry }, null) : null;
  const out = analyzeImpactChain(ws, {
    top: flags.top,
    depth: flags.depth,
    strict: flags.strict,
    assumptions,
  });

  if (checkMode) {
    if (flags.json) console.log(JSON.stringify(out, null, 2));
    else printHuman(out);
    process.exit(out.check.errors.length ? 1 : 0);
  }

  writeJson(join(ws, "impact-chain.json"), out);
  writeFileSync(join(ws, "IMPACT-CHAIN.md"), renderMarkdown(out), "utf8");
  console.log(`[✔] impact-chain.json · IMPACT-CHAIN.md（发现 ${out.summary.findings} · confirmed ${out.summary.confirmed} · 建议链 ${out.suggested_chains.length}）`);
  if (out.check.errors.length) console.log(`[!] ${out.check.errors.length} 个 error / ${out.check.warnings.length} 个 warning——详见 IMPACT-CHAIN.md`);
}

if (isMainModule(import.meta.url)) main();