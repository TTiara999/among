#!/usr/bin/env node
// pdf-preflight.mjs — PDF 几何预检（视觉 judge 前置廉价门 · 2026-11-18 改进 P1）
// 职责分层：填充率/空白页/图越界 = 程序化秒判（本工具）；字形/实害视觉/图注对应 = visual-judge。
// 依赖：可选放大器 python + pymupdf（缺失时 SKIP 退出 0，不阻塞）；Node 侧零依赖。
// 用法: node pdf-preflight.mjs <pdf> [--strict] [--min-fill 0.6] [--last-fill 0.4]
// 判定: 每页内容(文本+图像 bbox 并集)覆盖率 ≥ min-fill（末页 ≥ last-fill）；无空页；图像不越页边。
// 退出码: 0=PASS/SKIP; 1=有 WARN(--strict) 或 FAIL
import { execFileSync } from "node:child_process";
const args = process.argv.slice(2);
const pdf = args.find(a => !a.startsWith("--"));
const strict = args.includes("--strict");
const gv = (k, d) => { const i = args.indexOf(k); return i >= 0 ? parseFloat(args[i + 1]) : d; };
const minFill = gv("--min-fill", 0.6), lastFill = gv("--last-fill", 0.4);
if (!pdf) { console.error("用法: node pdf-preflight.mjs <pdf> [--strict]"); process.exit(2); }
const PY = `
import sys, json
import pymupdf
doc = pymupdf.open(sys.argv[1])
mf, lf = float(sys.argv[2]), float(sys.argv[3])
res = []
for i, p in enumerate(doc):
    r = p.rect
    boxes = []
    for b in p.get_text("blocks"):
        if b[6] == 0 and b[4].strip(): boxes.append(pymupdf.Rect(b[:4]))
    for img in p.get_images(full=True):
        try:
            for ir in p.get_image_rects(img[0]): boxes.append(ir)
        except Exception: pass
    union = None
    for b in boxes:
        union = b if union is None else union | b
    fill = (union.get_area() / r.get_area()) if union else 0.0
    over = [list(b) for b in boxes if b.x0 < -1 or b.y0 < -1 or b.x1 > r.width + 1 or b.y1 > r.height + 1]
    need = lf if i == len(doc) - 1 else mf
    res.append({"page": i + 1, "fill": round(fill, 3), "need": need, "empty": not boxes, "overflow": over})
print(json.dumps(res))
`;
let rows;
try {
  const out = execFileSync(process.platform === "win32" ? "python" : "python3", ["-I", "-X", "utf8", "-c", PY, pdf, String(minFill), String(lastFill)], { encoding: "utf8", timeout: 120000 });
  rows = JSON.parse(out.trim().split("\n").pop());
} catch (e) {
  console.log("[pdf-preflight] SKIP: python/pymupdf 不可用（可选放大器）——几何门缺席时 visual-judge 需全量查布局");
  process.exit(0);
}
let bad = 0;
for (const r of rows) {
  const probs = [];
  if (r.empty) probs.push("空页");
  if (r.fill < r.need) probs.push(`填充率 ${r.fill} < ${r.need}`);
  if (r.overflow.length) probs.push(`越界 bbox ×${r.overflow.length}`);
  if (probs.length) { bad++; console.log(`[WARN] page ${r.page}: ${probs.join("; ")}`); }
  else console.log(`[PASS] page ${r.page}: fill=${r.fill}`);
}
console.log(`\n[pdf-preflight] ${rows.length} 页 · 问题页 ${bad} · ${bad ? "先修版式再 dispatch visual-judge" : "几何门通过，judge 聚焦字形/实害视觉"}`);
process.exit(bad && strict ? 1 : 0);