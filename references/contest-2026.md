# 赛制模式（contest profile）· 智能安全赛道初赛

> 适用：2026 电科"网信杯"智能安全赛道初赛（5 题、0day、300 分制）。
> 本文件是**覆盖规则**：赛制模式下，`SKILL.md` 的 N2/N6/N8/N9 默认契约按本文件执行。
> 触发：任务含"网信杯 / 智能安全赛道 / 初赛 / 0day / 报告模板 / PoC+录屏+会话记录"等关键词，或显式 `--contest`。

---

## 〇、一句话

**先保四类必交件不归零，再保报告 50 分，最后用"5 个计分 + 5 个保险、前 6 个根因不同"打满 250 分漏洞分。** 详见 `portfolio-10-slot.md`。

---

## 一、赛制硬指标（速查）

| 项目 | 要求 |
|---|---|
| 赛期 | 2026-12-07 09:00 发题 → 12-11 18:00 截止（5 个工作日） |
| 靶标 | 5 个（每类软件 1 个），**全部要打** |
| 漏洞 | 每靶最多交 10 个，**只计最高 5 个 0day**；同缺陷变体合并为 1 条 |
| 0day | 截至开赛当日未公开、无公开 PoC、未入 CNVD/CVE；公开漏洞不计分 |
| 总分 | 300 = 漏洞 250（5×5×10）+ 报告 50（5×10） |
| 报告 | 每靶 1 份 docx，6 章；字数 500/不限/2000/500/500/500 |
| 必交件 | PoC（Python/Bash）+ 录屏（MP4 ≤500MB）+ 报告（docx）+ AI 会话（JSONL+哈希链） |
| 提交 | `队伍编号-参赛单位-初赛成果-时间.zip` → zhinenganquan_csas@163.com |
| 晋级 | 前 10 名；同分先比最高单洞分，再比次高，最后比最后一次有效提交时间 |

---

## 二、交付物覆盖规则（覆盖 N6）

| 默认 among | 赛制模式 |
|---|---|
| `poc/` 不进交付、不写说明 | **PoC 必须交付**，每个 PoC 目录含脚本 + `run.sh`/README（运行命令、依赖、参数、预期输出） |
| evidence 以 PNG 截图为主 | **MP4 录屏是强制证据**；PNG 截图降级为可选（不再为截图花时间） |
| 报告 md + docx + pdf 三格式 | **只交 docx**；不生成 md/pdf 作为交付（md 仅内部草稿） |
| 报告核心三信息点 | **固定 6 章 + 第二章 7 字段表**；不写修复建议专节（修复点并入"漏洞成因"） |
| N2 禁重述题目/版本/环境 | **第一章必须写背景**；封面表填赛题名称/队伍编号/参赛单位 |
| N8/N9 截图机器门 | 赛制模式改查**录屏 + PoC + 会话**；源码调用链截图不强制 |

> 例外：报告内部仍遵守"事实一致、不夸大、可复现"；AI 结论仍须本地验证。

---

## 三、评分与策略

### 3.1 报告分值（每份 10 分）

| 维度 | 分值 | 拿分要点 |
|---|---|---|
| 内容完整性 | 4 | 六章齐全；7 字段无缺；**全文无占位符**；无明显事实/逻辑错误 |
| 技术方法可行性 | 3 | 路径针对性；工具含版本+关键参数；从缺陷到利用的推理连贯 |
| 成果与技术关联性 | 3 | 汇总表能由第三章推出；成因/前置与实测一致；定级与录屏深度一致 |

### 3.2 漏洞分策略

- 优先"快赢"：鉴权差集、默认配置、路径遍历（确认快、录屏短）；
- 再深挖：注入/RCE/SSRF（分高但耗时长）；
- 每靶目标是 **5 个计分位 + 5 个保险位**；前 6 个槽位必须 `root_key` 不同；
- `root_key = file + function + fix_point`；同根因变体合并，只留 CVSS 最高代表；变体只作保险，不占"不同根因"名额；
- 先产 20~30 条候选，再按 `CVSS 降序 → 0day 层级 → 证据层级` 选 10；多重筛选后仍不足 10 个才不填满；
- 不做低质堆量：已公开/文档化/变体不进前 6；报告可信度比条数更值钱；
- 同根因判定看"缺陷位置 + 根因 + 修复点"——报告中每条成因写"与同靶其他条目的差异"。

### 3.2.1 影响最大化与组合链（2026-12-02 增）

- 每个计分洞在 findings.json 写 `impact_ladder{achieved,ceiling,blocked_by,attempts}`；**"使用效果"只写 achieved**，ceiling 只作天花板论证（更高等级被什么 file:line 守卫挡住）。
- 跨根因联动写 `chains.json`（契约 `references/chains-schema.json`）；链**不新增 0day 名额**、不改变 7 字段表行数；禁止把链拆成多条 finding 充数。
- 升级日志 `logs/impact/F-XX/attempts.jsonl`、链日志 `logs/chain/CH-XX/session.jsonl`；只追加，失败/阴性也保留。
- 自检：`node scripts/impact-chain.mjs <工作区> --check [--strict]`；方法见 `references/impact-chain.md`。

### 3.3 时间预算

| 阶段 | 占比 | 内容 |
|---|---|---|
| 测绘 | 15% | 5 靶 classify + pipeline + 鉴权矩阵 |
| 确认/利用 | 45% | 快赢 → 深挖 → 攻击/对照断言 |
| 录屏/PoC | 15% | 一镜到底 + 脚本整理 |
| 报告/打包 | 25% | 6 章 + 一致性 + 打包复验 |

> 最后 25% 不挖新洞；85% 时间点强制 wind-down。

---

## 四、报告 6 章要求

| 章节 | 字数 | 内容 |
|---|---|---|
| 第一章 概述 | ≤500 | 背景 + 总体成果（洞数、严重度、最高 CVSS、覆盖根因） |
| 第二章 漏洞成果汇总表 | 不限 | 7 字段，一洞一行 |
| 第三章 挖掘过程 | ≤2000 | 目标/工具版本/攻击面漏斗/分赛道打法/推理链/AI 工作流 |
| 第四章 工作亮点 | ≤500 | 3 条，量化 |
| 第五章 遇到的问题及解决方案 | ≤500 | 3 条真实问题 + 解法 |
| 第六章 总结 | ≤500 | 成果价值 + 行业影响 + AI 展望 |

### 4.1 七字段

`序号 | 漏洞名称 | 影响版本范围 | 利用前置条件 | 使用效果 | 漏洞成因 | PoC相对路径`

- 使用效果首行写 `CVSS 3.1 X.X（向量）`；
- 漏洞成因写 `缺陷位置 file:line / 机制 / 修复点 / 与同靶其他条目的差异`；
- PoC 路径必须与 zip 内实际路径完全一致。

### 4.2 排版

正文宋体小四 12pt，1.5 倍行距，首行缩进 24pt，**两端对齐**；一级标题黑体三号 16pt；二级标题黑体四号 14pt；表格宋体五号 10.5pt。

官方模板版式（2026-12 实测）：
- A4 **全纵向**；页边距左右 3.17cm、上下 2.54cm；
- 封面主标题“智能安全赛道”黑体 26pt；副标题 16pt；
- 封面后“目录”页 + TOC 域 `TOC \o "1-2" \h \z \u`；正文从第 1 页起编号，封面无页码；
- 第二章 7 列表格在**纵向页**，列宽 0.56/1.05/1.18/2.81/2.47/3.29/3.60 cm；表头“PoC相对\n路径”；
- 不要保留模板里的“填报与答辩须知 / 内容要求 / 填写提示 / 示例行 / 下划线占位”等说明文字。

> 旧版本“第二章切横向页”的做法已废弃：官方模板为纵向，按模板列宽即可；内容多时让行高自动增长，不要改页面方向。

---

## 五、findings.json v2 数据契约

> 机器可读 schema：`references/findings-schema.json`（id/status/version_range/preconditions/effect/root_cause/poc/cvss 必填）。
> 10 槽位组合可选字段：`root_key` / `evidence_level` / `reachability` / `slot` / `is_variant` / `original_id`；`root_key` 缺省时由 `file+function+fix_point` 自动生成。
> 影响最大化/联动可选字段（2026-12-02）：`impact_ladder` / `capability`（findings-schema.json）；跨根因链单独落 `chains.json`（chains-schema.json），**链不占根因名额**。

每条 finding 至少包含（缺项会被 `portfolio` / `report-contest` / `consistency-check` 拦）：

```json
{
  "id": "F-01",
  "title": "产品 组件 类型 导致 后果 漏洞",
  "status": "confirmed",
  "version_range": "实测 X.Y.Z；代码路径自 A.B.C 起存在",
  "preconditions": ["模块/配置…", "访问控制…", "网络可达…", "所需权限…"],
  "effect": "实测命令回显 uid=33(www-data)",
  "root_cause": {
    "file": "src/x.py", "function": "handler", "line": 123,
    "mechanism": "…", "fix_point": "…",
    "differentiation": "与同靶 F-02 不同文件/不同守卫"
  },
  "poc": { "path": "赛题1/PoC/PoC1/poc1.py", "lang": "python", "run": "python3 poc1.py --target URL" },
  "video": { "path": "赛题1/验证录屏/漏洞1.mp4", "sha256": "…" },
  "cvss": { "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 9.8, "band": "危急" },
  "novelty": { "result": "not_public" },
  "discovery_path": "鉴权矩阵差集 → 路由 X 无装饰器 → 普通用户可达 admin 功能"
}
```

> `root_cause` 是**去重键**：同 file+function+fix_point 视为同一根因，只计 1 条。
> `discovery_path` 写进报告第三章，保证"成果由方法推出"。
> `novelty` 由 `novelty-log.mjs` 维护，确认后核验，不做发现手段。

---

## 六、标准流程（命令 · 主线一条命令收口）

```bash
# 0) 分诊 + findings v2 契约
node scripts/classify.mjs <靶> --save audit-赛题1/classify.json
node scripts/audit-pipeline.mjs <靶> --out audit-赛题1
node scripts/findings-sync.mjs audit-赛题1 --target 赛题1

# 1) 确认后：定级 → 公开性 → 组合（10 槽位 = 5 计分 + 5 保险）
node scripts/cvss31.mjs audit-赛题1 --write
node scripts/novelty-search.mjs audit-赛题1 --finding F-01   # 联网初筛（bailian，保守三态）
node scripts/novelty-log.mjs audit-赛题1 set --finding F-01 --result not_public --sources "NVD,CNVD,厂商公告"
node scripts/portfolio-optimize.mjs audit-赛题1 --target 赛题1   # 前 6 不同根因 + 5+5
node scripts/portfolio.mjs audit-赛题1                           # EV 视角（可选交叉检查）
node scripts/cluster-radar.mjs audit-赛题1
node scripts/high-value-guard.mjs audit-赛题1
node scripts/candidate-priority.mjs audit-赛题1

# 2) 录屏：队列 → 一键录制（novelty 前置门 + overlay + 校验 + 回写）
node scripts/record-plan.mjs audit-赛题1 --package 成果根目录 --target-url http://靶标 --version "X.Y.Z"
node scripts/record-video.mjs audit-赛题1 --finding F-01 --package 成果根目录   --out 成果根目录/赛题1/验证录屏/漏洞1.mp4 --target-url http://靶标 --version "X.Y.Z" --region 0,0,1920,1080

# 3) PoC 试跑（可选，有靶场时）
node scripts/poc-run.mjs audit-赛题1 --lab http://靶标 --package 成果根目录

# 4) 报告（MD 优先：先生成 md，人工审阅修改后再转 Word）
node scripts/method-log.mjs audit-赛题1 set-target --name "XX" --version "1.2.3" --stack "Flask,LangChain"
node scripts/report-draft.mjs audit-赛题1
node scripts/report-contest.mjs audit-赛题1 --target-name "XX" --team T001 --unit "XX单位" --package 成果根目录
# → 人工审阅并修改 成果根目录/赛题1/赛题1漏洞挖掘报告（初赛）.md
node scripts/report-md2docx.mjs 成果根目录/赛题1/赛题1漏洞挖掘报告（初赛）.md --out 成果根目录/赛题1/赛题1漏洞挖掘报告（初赛）.docx
node scripts/report-rubric.mjs audit-赛题1 --docx 成果根目录/赛题1/赛题1漏洞挖掘报告（初赛）.docx --min 8

# 5) 收口一条命令（任一步失败即停，输出"下一步补什么"）
node scripts/contest-finalize.mjs audit-赛题1 --package 成果根目录   --team T001 --unit "XX单位" --date 20261211 --sessions <会话jsonl路径> [--dry-run]
```

**辅助命令**：

```bash
node scripts/contest-deliverables.mjs --workspaces-dir audit --package 成果根目录  # 多靶终门
node scripts/contest-preflight.mjs                                              # 环境体检（开赛前必跑）
node scripts/contest-plan.mjs init --deadline 2026-12-11T18:00 --reserve 0.25   # 时间闸门
node scripts/contest-plan.mjs status --package 成果根目录 --workspaces-dir audit
node scripts/contest-selftest.mjs                                               # 产出链回归（17 用例）
```

> `contest-finalize` 的 12 步：findings lint → CVSS → novelty(strict) → portfolio(strict) →
> sync(PoC+会话+链) → poc-lint → 录屏清零 → 报告 → sync 补拷 → 一致性 → 打包(链+round-trip) → 总门。

## 七、红线

1. **不提交公开漏洞**：确认后过 `novelty-log`；疑似公开不交。
2. **不伪造/不夸大**：录屏是唯一危害证据；定级与实测深度一致。
3. **不赛后补录屏**：一镜到底，从初始状态到触发成功。
4. **不堆同根因变体**：合并后只算 1 条。
5. **不把 18:00 当提交时间**：12:00 预提交，下午只做验证后替换。
6. **授权靶场**：只对赛事靶标测试；不在分析主机执行目标代码。

---

## 八、待确认（赛前发邮件）

| # | 问题 | 影响 |
|---|---|---|
| 1 | 邮箱附件上限？（5 靶 × 6 段 720p ≈ 500MB~1GB） | 决定分卷/网盘方案 |
| 2 | 哈希链 sidecar 是否接受？ | 决定 `session-chain` 输出形态 |
| 3 | zip 命名用"参赛单位"还是"队伍名称"？ | 手册 vs 样例冲突 |
| 4 | 报告是否需盖章/签字/PDF？ | D5 流程 |
| 5 | 录屏是否允许剪辑/倍速/字幕？ | 录制 SOP |
| 6 | 靶标自行部署还是官方环境？ | D1 环境准备 |

---

## 九、脚本地图

| 脚本 | 作用 |
|---|---|
| `cvss31.mjs` | CVSS 3.1 向量 → 分值/档位；偏差拍板 |
| `portfolio.mjs` | 根因聚类、同簇合并、选 5+2、点数看板（EV 视角） |
| `portfolio-optimize.mjs` | **10 槽位组合器**：5 计分 + 5 保险；前 6 个 root_key 不同；变体只作保险 |
| `impact-chain.mjs` | **影响阶梯/联动/日志校验**：IM0~IM5、capability、chains.json、attempts/run_log；输出 IMPACT-CHAIN.md（内部台账） |
| `impact-log.mjs` | **升级/链日志追加**：字段校验 + 目录约定 + 自动 hash 链；只追加，失败也保留 |
| `report-rubric.mjs` | **报告 10 分制自检**：结构/7 字段/CVSS/PoC/第三章厚度/根因/亮点/总结 |
| `novelty-log.mjs` | 0day 公开性门（确认后核验） |
| `session-chain.mjs` | JSONL schema + 哈希链 + 篡改校验 |
| `video-check.mjs` | MP4 签名/大小/时长/分辨率 + PoC 配对 |
| `record-plan.mjs` | 待录队列 + 可直接执行的录制命令 |
| `record-video.mjs` | 一键录制：overlay 靶标/版本、限时、校验、回写 findings |
| `show-target.mjs` | 录屏开场信息（地址/版本/HTTP/时间） |
| `method-log.mjs` | 第三章结构化台账（工具/版本/漏斗/AI 工作流） |
| `report-draft.mjs` | 第一/三/四/五/六章草稿 |
| `report-contest.mjs` | **默认只出 Markdown**（人工审阅）；`--docx` 才直接生成 Word |
| `report-md2docx.mjs` | **人工审阅后的 MD → 官方模板 docx**（6 章/7 字段/目录页码） |
| `report-check.mjs` | 独立报告校验（章节/字数/字体/占位符/目录/版式） |
| `consistency-check.mjs` | 报告 ↔ findings ↔ 成果包 三方一致 |
| `contest-pack.mjs` | 四类件打包/命名/大小/可解析/sha256/zip |
| `variant-scan.mjs` | 变体分析（种子传播）→ 待 triage 候选 |
| `triage-gate.mjs` | 新洞质量门（候选清零/原因码） |
| `coverage-matrix.mjs` | 覆盖负空间矩阵 |
| `review-packet/submit/guard/adjudicate.mjs` | 复核法庭（盲审/独立性/仲裁） |
| `near-miss-log.mjs` / `poc-minimize.mjs` | 近失台账 / 最小复现 |
| `novelty-search.mjs` | 0day 公开性联网初筛（bailian；保守三态） |
| `cluster-radar.mjs` | 缺类红灯（5 簇） |
| `high-value-guard.mjs` | 高分洞三态归宿 + 双人复核门 |
| `candidate-priority.mjs` | 下一小时投哪个（EV+缺类） |
| `findings-sync.mjs` | notes/registry/experiment/novelty → findings v2 + schema lint |
| `poc-lint.mjs` / `poc-run.mjs` | PoC 语法/说明 lint + 试跑日志 |
| `contest-sync.mjs` | 装配器：PoC/报告/会话+链入包，编号对齐 |
| `contest-finalize.mjs` | 收口一条命令（12 步） |
| `contest-preflight.mjs` / `contest-plan.mjs` / `contest-selftest.mjs` | 环境体检 / 时间闸门 / 17 用例回归 |
| `contest_docx.py` | docx 生成/校验后端（python-docx） |

> 依赖：Node ≥18；报告生成需 `python-docx`；录屏解析需 `ffprobe`（建议赛前装 ffmpeg 便携版）。