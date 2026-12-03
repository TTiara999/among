#!/usr/bin/env node
// contest-finalize.mjs — 赛制收口一条命令（D1：装配链零手工）
// 顺序（任一步失败即停并给"下一步补什么"）:
//   findings-lint → cvss31 --write → novelty check(--strict) → portfolio(--strict)
//   → portfolio-optimize(建议) → poc-lint → record-plan(必须 0 待录) → report-contest
//   → report-rubric(建议) → consistency → contest-sync(--sessions) → contest-pack → contest-deliverables
// 用法:
//   node contest-finalize.mjs <工作区> --package <成果根目录> \
//        --team T001 --unit "XX单位" --date 20261211 --sessions <jsonl...> \
//        [--target 赛题1] [--target-name "XX"] [--dry-run] [--force] [--json]
// 退出码: 0=全部通过并出包; 2=某步失败; 1=用法错误

import { join, resolve, dirname } from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { run, writeJson, parseArgs, isMainModule, readJson, loadFindings } from "./contest-lib.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

function sh(script, args, opts = {}) {
  const r = run(process.execPath, [join(HERE, script), ...args], { encoding: "utf8" });
  return { script, code: r.status, out: `${r.stdout || ""}${r.stderr || ""}` };
}

function targetOf(ws) {
  for (const x of loadFindings(ws)) {
    const m = /^(赛题\s*\d+)\//.exec(String(x?.poc?.path || ""));
    if (m) return m[1];
  }
  return null;
}

function main() {
  const { pos, flags } = parseArgs(process.argv.slice(2));
  const ws = resolve(pos[0] || "");
  if (!pos[0] || !existsSync(ws) || !flags.package || !flags.team || !flags.unit) {
    console.error('用法: node contest-finalize.mjs <工作区> --package <成果根目录> --team T001 --unit "XX单位" --date 20261211 --sessions <jsonl,...> [--target 赛题1] [--dry-run]');
    process.exit(1);
  }
  const pkg = resolve(String(flags.package));
  const team = String(flags.team);
  const unit = String(flags.unit);
  const date = String(flags.date || new Date().toISOString().slice(0, 10).replace(/-/g, ""));
  const sessions = String(flags.sessions || "").split(/[,;]+/).map((s) => s.trim()).filter(Boolean);
  const target = flags.target ? String(flags.target) : targetOf(ws);
  const targetName = flags["target-name"] ? String(flags["target-name"]) : (readJson(join(ws, "method.json"), null)?.target?.name || target || "");

  const steps = [];
  const fail = (name, s, hint) => {
    console.log(`✗ [${s.code}] ${name}`);
    const lines = s.out.split(/\r?\n/).filter((l) => l.startsWith("✗") || l.startsWith("!") || l.includes("✗")).slice(0, 8);
    for (const l of lines) console.log(`   ${l}`);
    console.log(`\n下一步: ${hint}`);
    process.exit(2);
  };
  const ok = (name, s) => { steps.push({ name, code: s.code }); console.log(`✓ ${name}`); };

  // 1) findings 契约
  let s = sh("findings-sync.mjs", [ws, "--lint-only"]);
  if (s.code !== 0) fail("findings 契约 lint", s, "补 findings.json 必填字段（version_range/preconditions/effect/root_cause/poc/cvss），或跑 findings-sync 从 notes/registry 合并");
  ok("findings 契约 lint", s);

  // 2) CVSS
  s = sh("cvss31.mjs", [ws, "--write", "--require-all"]);
  if (s.code !== 0) fail("CVSS 3.1 定级", s, "每条 finding 补 cvss.vector 并核对声明分（cvss31 --write 已回写计算值）");
  ok("CVSS 3.1 定级", s);

  // 3) 公开性门
  s = sh("novelty-log.mjs", [ws, "check", "--strict"]);
  if (s.code !== 0) fail("0day 公开性门", s, "疑似公开换洞；unknown 补查后 novelty-log set --result not_public");
  ok("0day 公开性门", s);

  // 4) 根因组合
  s = sh("portfolio.mjs", [ws, "--strict", ...(flags.top ? ["--top", String(flags.top)] : [])]);
  if (s.code !== 0) fail("根因组合（5 个不同根因）", s, "继续找不同缺陷位置的洞——同根因变体只算 1 条");
  ok("根因组合", s);

  // 4.1) 10 槽位组合器（5 计分 + 5 保险；前 6 个 root_key 不同）——建议项，不阻断收口
  s = sh("portfolio-optimize.mjs", [ws, ...(target ? ["--target", target] : [])]);
  if (s.code !== 0) console.log("! 10 槽位组合器未通过（建议检查 findings 的 root_cause/CVSS）");
  else ok("10 槽位组合（5 计分 + 5 保险）", s);

  // 4.2) 变体扫描（可选，给 --target-src 才跑）→ 变体候选必须 triage
  if (flags["target-src"]) {
    s = sh("variant-scan.mjs", [ws, "--target", String(flags["target-src"]), "--all"]);
    if (s.code !== 0) fail("变体扫描", s, "检查 --target-src 路径与种子 root_cause.file/line；--strict 下 0 候选会失败");
    ok("变体扫描", s);
  }

  // 4.3) 新洞质量门：candidate/parked/变体候选必须清零或处置
  s = sh("triage-gate.mjs", [ws, "--include-variants"]);
  if (s.code !== 0) fail("新洞质量门（triage）", s, "候选/待确认/变体必须当场 triage：确认进 findings，或写 disposition{decision,reason_code,reason,by,at}");
  ok("新洞质量门（triage）", s);

  // 4.4) 覆盖负空间（有 auth-matrix 才可算；非严格，仅暴露缺口）
  if (existsSync(join(ws, "auth-matrix.json"))) {
    s = sh("coverage-matrix.mjs", [ws]);
    ok("覆盖矩阵", s);
  }

  // 4.5) 高分洞防遗失门（双重复核的机器执行层）
  s = sh("high-value-guard.mjs", [ws]);
  if (s.code !== 0) fail("高分洞防遗失门（未归属/静默淘汰）", s, "高分洞必须进 selected/buffer，或写 disposition{decision:'dropped',reason,by,at}；并为每个高分洞补 review{by,at,cvss_verified,evidence_verified,root_cause_verified}");
  ok("高分洞防遗失门", s);

  // 4.6) 复核覆盖（默认仅报告；--enforce-review 时阻断）
  s = sh("review-guard.mjs", [ws, ...(flags["enforce-review"] ? ["--enforce"] : [])]);
  if (s.code !== 0) fail("复核覆盖门", s, "按 review-coverage.json 补 review-packet → review-submit；分歧用 review-adjudicate");
  ok("复核覆盖门", s);

  // 5) PoC lint（需包内 PoC；先 sync PoC 再 lint? PoC 在 sync 步生成——顺序：先 sync 再 lint）
  //    但 sync 需要报告存在才不亮缺口；报告在 record-plan 之后。此处先跑 sync（容缺报告），再 lint。
  s = sh("contest-sync.mjs", [ws, "--package", pkg, ...(target ? ["--target", target] : []), ...(sessions.length ? ["--sessions", sessions.join(",")] : []), ...(flags.force ? ["--force"] : [])]);
  if (s.code !== 0) fail("contest-sync 装配（PoC/run.sh/会话/链）", s, "按缺口补：ws/poc/ 放 F-XX 脚本、--sessions 指向 harness 导出的 jsonl、或报告先生成");
  ok("contest-sync 装配", s);

  s = sh("poc-lint.mjs", [target ? join(pkg, target) : pkg]);
  if (s.code !== 0) fail("PoC lint（语法/说明）", s, "修语法错/CRLF/补 run.sh；用 poc-run --lab 试跑");
  ok("PoC lint", s);

  // 6) 录屏队列必须清零
  s = sh("record-plan.mjs", [ws, "--package", pkg, "--fail-on-pending"]);
  if (s.code !== 0) fail("录屏清零", s, "按 record-plan.md 队列逐条 record-video（novelty 过门后录制）");
  ok("录屏清零", s);

  // 7) 报告：优先把人工审阅后的 MD 转 Word；没有 MD 才从 spec 直接生成
  const reportMd = target ? join(pkg, target, `${target}漏洞挖掘报告（初赛）.md`) : null;
  const reportDocx = target ? join(pkg, target, `${target}漏洞挖掘报告（初赛）.docx`) : join(ws, "report.docx");
  if (reportMd && existsSync(reportMd)) {
    s = sh("report-md2docx.mjs", [reportMd, "--out", reportDocx]);
    if (s.code !== 0) fail("报告转换（人工审阅 MD → docx）", s, "检查 md 的 6 章标题/7 字段表；或先跑 report-contest 重新生成 md");
    ok("报告转换（MD → docx）", s);
  } else {
    s = sh("report-contest.mjs", [ws, "--target-name", targetName, "--team", team, "--unit", unit, "--package", pkg, "--docx", ...(target ? ["--target", target] : [])]);
    if (s.code !== 0) fail("报告生成（6 章 7 字段）", s, "按缺口补 method.json/report-sections.json；字数超限删表外文本；陈旧则 report-draft --force 后重试");
    ok("报告生成", s);
  }

  // 7.1) 报告 10 分制自检（启发式；低于 8 分只提示，不阻断）
  {
    if (existsSync(reportDocx)) {
      s = sh("report-rubric.mjs", [ws, "--docx", reportDocx, "--min", "8"]);
      if (s.code !== 0) console.log("! 报告自检低于 8 分或存在硬错误——按 report-rubric.md 补章节厚度/7 字段/根因");
      else ok("报告 10 分自检", s);
    }
  }

  // 8) 二次 sync：幂等补拷报告进包（A1：报告入包不由手工完成）
  s = sh("contest-sync.mjs", [ws, "--package", pkg, ...(target ? ["--target", target] : []), ...(sessions.length ? ["--sessions", sessions.join(",")] : [])]);
  if (s.code !== 0) fail("contest-sync 补拷报告", s, "检查 PoC/会话/编号缺口");
  ok("contest-sync 补拷报告", s);

  // 9) 一致性
  const docx = target ? join(pkg, target, `${target}漏洞挖掘报告（初赛）.docx`) : join(ws, "report.docx");
  s = sh("consistency-check.mjs", [ws, "--docx", docx, "--package", pkg]);
  if (s.code !== 0) fail("三方一致（报告↔findings↔包）", s, "按 consistency.json 修：编号对齐/版本口径/陈旧重跑/占位符清零");
  ok("三方一致", s);

  if (flags["dry-run"]) {
    console.log("\n[dry-run] 到此为止——未打包。下一步去掉 --dry-run 生成 zip。");
    writeJson(join(ws, "finalize-dryrun.json"), { steps, at: new Date().toISOString() });
    return;
  }

  // 10) 打包（含链校验/round-trip）
  s = sh("contest-pack.mjs", [pkg, "--team", team, "--unit", unit, "--date", date, ...(flags.strict ? ["--strict"] : []), ...(flags["min-targets"] ? ["--min-targets", String(flags["min-targets"])] : [])]);
  if (s.code !== 0) fail("contest-pack 打包", s, "按缺口补四类件/链 sidecar；命名 team/unit/date 检查参数");
  ok("contest-pack 打包", s);

  // 11) 总门（--docx 指包内报告：ws/report.docx 在 --package 模式下不更新）
  s = sh("contest-deliverables.mjs", [ws, "--package", pkg, "--docx", docx, "--team", team, "--unit", unit, "--date", date, ...(flags["min-targets"] ? ["--min-targets", String(flags["min-targets"])] : [])]);
  if (s.code !== 0) fail("contest-deliverables 总门", s, "按 contest-deliverables.json 的 hard_failures 逐项补");
  ok("contest-deliverables 总门", s);

  const zip = join(pkg, "..", `${team}-${unit}-初赛成果-${date}.zip`);
  console.log(`\n✅ 收口完成: ${zip}`);
  console.log("   提交前：解压到干净目录复验（PoC 试跑/视频播放/JSONL 解析），保留回执与 zip sha256。");
}

if (isMainModule(import.meta.url)) main();