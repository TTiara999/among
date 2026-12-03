#!/usr/bin/env node
// session-chain.mjs — AI 会话记录（JSONL）校验 + 哈希链
// 赛制：会话记录采用 JSONL，逐条记录时间、角色、内容、工具调用与模型信息，以哈希链保证完整性。
// 用法:
//   node session-chain.mjs <session.jsonl>                       # schema 审计
//   node session-chain.mjs <session.jsonl> --chain <chain.json>  # 生成哈希链 sidecar
//   node session-chain.mjs <session.jsonl> --verify <chain.json> # 校验完整性
//   --json 机器可读; --strict 警告也返回 2
// 退出码: 0=通过; 1=用法/文件错误; 2=schema 错误或链校验失败

import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { sha256Text, sha256File, writeJson, parseArgs, isMainModule } from "./contest-lib.mjs";

export function auditSession(file) {
  const text = readFileSync(file, "utf8");
  const lines = text.split(/\r?\n/);
  const errors = [], warnings = [], records = [];
  const types = {}, roles = {}, tools = {}, models = new Set();
  let sessionMeta = null;

  lines.forEach((line, i) => {
    if (!line.trim()) return;
    let o;
    try { o = JSON.parse(line); } catch (e) {
      errors.push(`第 ${i + 1} 行不是合法 JSON: ${e.message}`);
      return;
    }
    if (!o || typeof o !== "object" || Array.isArray(o)) { errors.push(`第 ${i + 1} 行不是对象`); return; }
    if (!o.type) errors.push(`第 ${i + 1} 行缺 type`);
    if (typeof o.time !== "number" && o.type !== "session") warnings.push(`第 ${i + 1} 行缺 time（无法证明时间线）`);
    types[o.type || "?"] = (types[o.type || "?"] || 0) + 1;
    const d = o.data || {};
    const role = d.role || d.message?.role;
    if (role) roles[role] = (roles[role] || 0) + 1;
    if (o.type === "tool/call") {
      const n = d.name || "unknown";
      tools[n] = (tools[n] || 0) + 1;
    } else if (o.type === "tool/result") {
      tools.__results = (tools.__results || 0) + 1;
    }
    const model = d.header?.config?.model || d.message?.source?.model || d.model;
    if (model) models.add(String(model));
    if (!sessionMeta && o.type === "session") {
      sessionMeta = { id: o.id, version: o.version, createdAt: o.createdAt, cwd: o.cwd };
    }
    records.push({ line: i + 1, type: o.type || "?", time: o.time ?? null, role: role || null, model: model || null });
  });

  if (!records.length) errors.push("文件为空");
  if (!Object.keys(roles).length) warnings.push("未发现 user/assistant 角色消息——无法证明会话内容");
  if (!Object.keys(tools).length) warnings.push("未发现 tool/call 或 tool/result——无法证明工具调用");
  if (!models.size) errors.push("未发现模型信息（request/header.config.model / assistant.source.model）");
  if (!sessionMeta) warnings.push("首条不是 session 元信息（可接受，但建议保留）");

  const times = records.map((r) => r.time).filter((t) => typeof t === "number");
  return {
    file: resolve(file),
    file_sha256: sha256File(file),
    bytes: Buffer.byteLength(text, "utf8"),
    lines: records.length,
    session: sessionMeta,
    types, roles, tools, models: [...models],
    time_range: times.length ? { first: Math.min(...times), last: Math.max(...times) } : null,
    errors, warnings,
        records,
  };
}

export function buildChain(file) {
  const text = readFileSync(file, "utf8");
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  let prev = "GENESIS";
  const records = [];
  lines.forEach((line, i) => {
    const hash = sha256Text(`${prev}\n${line}`);
    let type = "?", time = null;
    try { const o = JSON.parse(line); type = o.type || "?"; time = o.time ?? null; } catch { /* audit will report */ }
    records.push({ index: i, type, time, prev, hash });
    prev = hash;
  });
  return {
    format: "among-session-chain",
    version: 1,
    algorithm: "sha256(prev + '\\n' + raw_line)",
    file: resolve(file),
    file_sha256: sha256File(file),
    records: records.length,
    first_hash: records[0]?.hash || null,
    last_hash: prev,
    generated_at: new Date().toISOString(),
    chain: records,
  };
}

export function verifyChain(file, chainFile) {
  const chain = JSON.parse(readFileSync(chainFile, "utf8"));
  const fresh = buildChain(file);
  const problems = [];
  if (chain.file_sha256 !== fresh.file_sha256) problems.push("文件 sha256 与链记录不一致（文件被改动或替换）");
  if (chain.records !== fresh.records) problems.push(`记录数不一致：链 ${chain.records} / 实际 ${fresh.records}`);
  if (chain.last_hash !== fresh.last_hash) problems.push("末哈希不一致（内容被改动）");
  const n = Math.min(chain.chain?.length || 0, fresh.chain.length);
  for (let i = 0; i < n; i++) {
    if (chain.chain[i].hash !== fresh.chain[i].hash) { problems.push(`第 ${i + 1} 条记录哈希不一致（首次偏差）`); break; }
  }
  return { ok: problems.length === 0, problems, chain: fresh };
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const file = pos[0] ? resolve(pos[0]) : "";
  if (!file || !existsSync(file)) {
    console.error("用法: node session-chain.mjs <session.jsonl> [--chain out.json | --verify chain.json] [--json] [--strict]");
    process.exit(1);
  }
  if (flags.verify) {
    const chainFile = resolve(String(flags.verify));
    if (!existsSync(chainFile)) { console.error(`找不到链文件: ${chainFile}`); process.exit(1); }
    const r = verifyChain(file, chainFile);
    if (flags.json) console.log(JSON.stringify(r, null, 2));
    else console.log(r.ok ? `✓ 链校验通过：${r.chain.records} 条，末哈希 ${r.chain.last_hash.slice(0, 16)}…` : `✗ 链校验失败:\n- ${r.problems.join("\n- ")}`);
    process.exit(r.ok ? 0 : 2);
  }
  const audit = auditSession(file);
  if (flags.chain) {
    const out = resolve(String(flags.chain));
    const chain = buildChain(file);
    writeJson(out, chain);
    audit.chain_file = out;
  }
  if (flags.json) console.log(JSON.stringify(audit, null, 2));
  else {
    console.log(`文件: ${audit.file}`);
    console.log(`记录: ${audit.lines} 条 / ${audit.bytes} 字节 / 模型: ${audit.models.join(", ") || "-"}`);
    console.log(`事件: ${Object.entries(audit.types).map(([k, v]) => `${k}=${v}`).join(" ")}`);
    console.log(`角色: ${Object.entries(audit.roles).map(([k, v]) => `${k}=${v}`).join(" ") || "-"}`);
    console.log(`工具: ${Object.entries(audit.tools).slice(0, 8).map(([k, v]) => `${k}=${v}`).join(" ") || "-"}`);
    if (audit.chain_file) console.log(`哈希链: ${audit.chain_file}`);
    for (const e of audit.errors) console.log(`✗ ${e}`);
    for (const w of audit.warnings) console.log(`! ${w}`);
    console.log(audit.errors.length ? "结论: 不合格" : "结论: schema 通过");
  }
  process.exit(audit.errors.length ? 2 : (flags.strict && audit.warnings.length ? 2 : 0));
}

if (isMainModule(import.meta.url)) main();