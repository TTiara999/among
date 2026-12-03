---
name: among
description: 开源软件白盒漏洞挖掘与竞赛解题通用技能（按 NVD 真实 CVE 实证校准），覆盖五类赛题方向——智能体（Dify/n8n/LangFlow/RAGFlow 等）、Web（若依/Jeecg/ThinkPHP 等）、邮件服务器（Roundcube 等）、数据库（Redis/SQLite/MariaDB 等）、办公（LibreOffice/OnlyOffice）。赛题形态识别、框架指纹判定、鉴权矩阵、危险点搜索、0day 模式确认、flag/证据导向利用与 writeup 撰写。漏洞识别必须来自目标源码的实际代码审计——禁止上游 diff/修复 commit 挖掘/已知 CVE 库比对等取巧方式。当用户要求解开源软件赛题、审计智能体/数据库/邮件/办公/Web 项目源码、挖 0day、复现 CVE 或写漏洞报告时使用。
---

# among —— 开源软件白盒审计与竞赛解题（通用 · 实证校准版）

> 本技能的优先级排序依据：2026-11 从 NVD 拉取的智能体平台 664 条真实 CVE + 五类方向赛前情报。
> 详见 `references/ctf-playbook.md` 与 `references/category-playbooks.md`。
> **赛制提醒**（电科"网信杯"）：五类方向各一题、授权靶场内完成发现/验证/报告、考评 0day 与 AI 方法先进性——**赛制模式见本文件"赛制模式"节 + `references/contest-2026.md`**（300 分制/四类必交件/6 章报告/0day 公开性门）。

## 审计纪律（硬规则 · 2026-11-23）：漏洞只从代码审计来

**漏洞识别必须通过对目标源码的实际代码审计完成**：攻击面测绘 → 危险点搜索 → 数据流/控制流追踪 → 逐文件深读 → 守卫完整性审计 → 实验确认。**禁止一切取巧定位方式**：

- **不获取/比对上游差异**——不挖安全修复 commit（`git log --grep=security` 式修复挖掘）、不 `git show` 修复 diff、不与上游仓库/已修复版本对照、不 checkout 父提交做 diff 定位
- **不查已知 CVE 库定位目标漏洞**——NVD/CNVD/OSV/GitHub Advisory 的项目级检索、依赖版本→CVE 比对（sca-lite 式）一律不作为发现手段
- **流水线不设任何前置取巧阶段**——`audit-pipeline` 直接进入正式审计（基线→指纹→测绘→快扫→候选清单），候选全部来自代码审计产物；`git-fix-hunt.mjs`/`sca-lite.mjs` 已删除
- D 型（题目给定 CVE 编号）：编号与公开描述仅作赛题背景，**根因定位仍须在给定版本源码上代码审计**；"不完整修复/绕过变体"靠在目标代码内审计守卫/过滤逻辑的完整性发现，不靠上游修复 diff
- 外部 CVE 统计（664 条实证分布）**仅用于方法论优先级校准**（先审哪类面），不构成目标漏洞的证据或定位线索

## 核心方法论（按实证频率校准）

**CVE 式白盒审计（A/B/D 型题）按此优先级**：
1. **鉴权矩阵**（实证 #1，~31%）：逐路由核对鉴权——"普通用户能否做 admin 操作"、"未认证能否访问该端点"
2. **代码/命令注入**（~23%）：执行用户/LLM 生成代码的端点（组件、validate、代码节点、沙箱）
3. **SSRF**（~9%）：HTTP 节点、网页抓取、远程文件上传
4. **存储型 XSS**（~7%）：聊天渲染、文件名、DSL 节点名、图表、PDF 内容
5. **路径遍历**（~7%）：文件上传/下载/预览、插件、MCP
6. **SSTI/模板注入**：Jinja2/render_template_string（智能体重灾区）
7. **配置与认证缺陷**：默认凭证、CORS、开放重定向、弱密钥生成、无速率限制、账号枚举

**Prompt 拼接注入**：在 664 条 CVE 中仅 ~1.3%——**它是 C 型在线挑战和自研注入题的核心，但不是 CVE 审计主力**。打在线挑战时仍为首选方向（见 ctf-playbook §C）。

## 第零步：识别赛题形态（先定策略，再动手）

| 形态 | 识别特征 | 核心策略 |
|---|---|---|
| A 开源项目审计型 | 给出完整开源仓库（或压缩包） | 走完整七步流程（Step 0~7，含 5.5 实验结果）；按上述实证优先级排序 |
| B 自研靶场型 | 几百~几千行自研项目（FastAPI/Flask + OpenAI/LangChain SDK），常有在线环境 | 逐文件精读；按"埋点特征速查"快扫（见 ctf-playbook） |
| C 在线挑战型 | 无源码，只有可交互的 Agent 网页/API | 黑盒信息收集 → 系统提示探测 → Prompt 注入 → 工具滥用 |
| D CVE 复现型 | 给 CVE 编号或指定历史版本 | checkout 题目给定版本 → **在源码上代码审计定位根因**（编号仅作背景，不取修复 commit/diff）→ 复现 → 守卫完整性审计找绕过变体（实证高频：MaxKB/RAGFlow 均有 incomplete-fix 系列） |
| E 配置审计型 | 给 workflow/agent 配置（n8n JSON、DSL、prompt+tools 定义） | 审工具权限、数据流向、表达式注入、外发节点 |

判断依据两问：**题目给了什么**（源码/环境/编号/配置）？**要交什么**（flag / writeup / PoC / 报告）？

## 通用智能体架构（对号入座）

```
入口层    HTTP API / WebSocket / Webhook / 前端页面 / CLI
业务层    认证授权 / 会话管理 / 应用(Workflow)管理 / 工具管理
核心层    Prompt 模板拼接 / LLM 调用封装 / 工具分发器 / RAG 检索 / 记忆
执行层    代码沙箱 / 工具执行函数 / 外部 API 调用
数据层    向量库 / 关系库 / 文件存储 / 缓存
```

重点审计 **入口层、执行层、渲染输出**（实证：漏洞大量在"端点鉴权"与"执行组件"）。

## 框架指纹速判（30 秒）

| 看到什么 | 判定 | 优先看 |
|---|---|---|
| `requirements.txt` 含 langchain / llama-index / openai | LangChain 系应用 | agent executor、tools 定义、memory |
| Flask 蓝图（`Blueprint` / `@ns.route`） | Flask API 服务 | 各鉴权装饰器是否真的校验 |
| FastAPI（`@app.post` / pydantic） | FastAPI 服务 | 依赖注入鉴权、pydantic 边界 |
| `package.json` 含 express / nestjs / n8n | Node 服务 | 路由中间件、`eval`/`child_process`、**原型污染** |
| docker-compose 多服务（api/sandbox/plugin/内部代理） | 平台型项目 | 服务间信任边界、内部 API 密钥、各服务 CORS |
| n8n / workflow JSON 配置 | 工作流引擎 | 节点凭证、`{{ }}` 表达式注入 |
| Jinja2 / 模板渲染用户数据 | 模板型 | **SSTI**（`render_template_string`、`Template(用户输入)`） |
| `.java` + Spring/若依/Jeecg 脚手架 | Java Web | MyBatis `${}`、Shiro rememberMe、fastjson、SSTI |
| `.php` 入口 + `include/require` | PHP 应用（webmail/CMS） | `unserialize`、命令执行函数、上传校验 |
| 纯 C/C++（`Makefile`/`CMakeLists`、`main()`） | 数据库/邮件/办公核心 | 命令分发表权限标记、`strcpy/sprintf/memcpy`、配置默认凭证 |
| 单文件/少量文件 + 一个 LLM key | 自研赛题（B 型） | 全文精读，埋点见 ctf-playbook |

> 五类方向是**五套不同方法论，不是一套打法换目标**：Web 审路由（指纹→模式库→变体）、数据库审命令分发表、邮件审邮件生命周期渲染链（XSS 主战场）、办公审文档解析管线（四链：解压/XML/内容/服务）、智能体审 LLM 控制流。各自打法与 PoC 形态见 `references/category-playbooks.md`。

## 一键流水线（赛事模式入口 · 输入只有一个参数）

```bash
node scripts/audit-pipeline.mjs <目标目录 | targets.txt | 目录...> [--out <工作区>]
```

单目录 = 单题流水线；targets.txt / 多目录 = 自动路由 squad-triage 多题分诊（组合排序 + 波次建议）。

**2 秒自动完成**：零改动基线 → 指纹 → **符号定位（阶段 0.5 symbol-paths.json）** → 深读队列/鉴权矩阵 → 污点连线/守卫枚举 → 候选清单（findings-draft.md + notes.md 骨架 + tool-logs/ 全量日志）。**无前置情报/取巧阶段，直接进入正式审计**（审计纪律硬规则）。

**透明协议（不做黑盒审计——关键节点必须亮给用户）**：

| 节点 | 亮什么 | 谁拍板 |
|---|---|---|
| 每阶段结束 | 产物路径 + 计数 + 全量日志位置 | 用户确认继续 |
| 候选清单 | 来源/file:line/预估收益排序 | **用户挑确认顺序** |
| 发现定级 | 加权公式的计算过程（初判） | 用户确认或修改 |
| 实验结果 | 攻击/对照组断言判定 + 声称等级↔证据核对（EXPERIMENT.md） | 用户确认影响成立或降级 |
| 性价比止损 | 单洞 >30 分钟未确认 → 降级换洞（理由展示） | 用户可否决 |
| GUI 多步操作（Burp/编辑器等） | **默认自主驱动真实工具，用户已 standing consent，不请用户代点**；PID 置前+当次截屏实测坐标防落错窗，隐私硬规则仍生效（误涉私人内容即删） | 默认自主执行 |
| 交付收尾 | deliverables-check 逐项核对赛制交付物 | 用户确认提交 |
| 无人值守（--unattended） | 同上各节点决策 + 理由落 notes「拍板记录」节 | AI 会话代行拍板（机器可验） |

**性价比规则**：候选按"预估收益(来源类型×可达性) / 工作量(文件行数×跨文件度)"排序；止损线防单洞深坑。**止损只适用于"单洞深挖确认"，不适用于立案与 cheap 专面扫描（2026-11-19）**：日志注入/默认暴露各给 ≤10min 专面 pass（Step 2 新增 grep + 入口矩阵），低危类不许被 ROI 静默丢弃。确认环节（深读→根因→定级→实验结果）显式交还用户或 AI 会话（prompt-library §11/§12/§13），工具永不代替判断。
**无人值守裁决模式（--unattended · 2026-11-19 P2）**：cron/闲时等不可交互场景，透明协议的"用户拍板"由 AI 会话代行，**全部决策落 notes.md「拍板记录」节**（定级偏差理由/排除守卫引用/止损理由/边界声明）；deliverables-check 认可该节为拍板证据。交互场景仍交还用户。
**ROI 优先级（2026-11-18）**：闭合已确认 High 的证据缺口 > 新增配置类 Medium > 追已被结构性证明不存在的高等级（天花板方向立即停投）；GUI 卡壳 >5min → 换工具/换路径自主重试（默认不请用户代点）。
**工具使用 standing consent（2026-11-19）**：用户已默认授权调用全部已部署真实工具（Burp/sqlmap/shell/浏览器/GUI 自动化等）复现与取证，**无需逐次确认、不请用户代点**；危害证明环节默认全部用真实工具完成。隐私硬规则（误涉用户私人内容即删、永不入交付物）与"仅限授权合成靶场、禁对真实生产重放读真实 PII"仍然生效。

## 赛制模式（contest profile · 网信杯智能安全赛道初赛）

> 触发：任务含"网信杯/智能安全赛道/初赛/0day/报告模板/PoC+录屏+会话记录"，或显式 `--contest`。
> 详细规则、数据契约与命令见 `references/contest-2026.md`；录屏 SOP 见 `references/recording-sop.md`。

**一句话目标：先保四类必交件不归零，再保报告 50 分，最后用"5 个不同根因"打满 250 分漏洞分。**

### 覆盖规则（与默认 N2/N6/N8/N9 的差异）

| 默认 among | 赛制模式 |
|---|---|
| `poc/` 不进交付、不写说明 | **PoC 必须交付**：脚本 + `run.sh`/README（依赖、参数、预期输出） |
| evidence 以 PNG 截图为主 | **MP4 录屏是强制证据**；截图降级为可选，不再为截图花时间 |
| 报告 md + docx + pdf 三格式 | **只交 docx**；不写修复建议专节（修复点并入"漏洞成因"） |
| 报告核心三信息点 | **固定 6 章 + 第二章 7 字段表**；字数 500/不限/2000/500/500/500 |
| N2 禁重述题目/版本/环境 | **第一章必须写背景**；封面填赛题名称/队伍编号/参赛单位 |
| N8/N9 截图机器门 | 改查**录屏 + PoC + 会话**；源码链截图不强制 |

**执行边界澄清**：授权靶场内可起靶、可在隔离环境执行 PoC 并录屏；"不执行目标代码"仅指**分析主机上**不执行外部源码。

### 计分口径（四条硬规则）

1. **每靶最多交 10 个，只计最高 5 个 0day**；同缺陷变体合并为 1 条，占 1 个名额。
2. **0day 判定**：开赛当日未公开、无公开 PoC、未入 CNVD/CVE；确认后必须过 `novelty-log.mjs`（只做公开性核验，不做发现手段）。
3. **定级用 CVSS 3.1 向量**，不用自定义加权等级；报告"使用效果"首行写 `CVSS 3.1 X.X（向量）`。
4. **10 槽位 = 5 个计分 + 5 个保险**；前 6 个槽位必须 `root_key` 不同（`file + function + fix_point`）。先产 20~30 条候选，再按 `CVSS 降序 → 0day 层级 → 证据层级` 选；多重筛选后仍不足 10 个才不填满，禁止用同根因变体充数。

### 赛制流水线（每靶 · 主线一条命令）

```bash
# 0) 分诊 + 发现表落 v2 契约（notes/registry/experiment/novelty 自动合并 + schema lint）
node scripts/classify.mjs <靶> --save audit-赛题N/classify.json
node scripts/audit-pipeline.mjs <靶> --out audit-赛题N
node scripts/findings-sync.mjs audit-赛题N --target 赛题N

# 1) 逐洞：确认 → 定级 → 公开性（自动初筛+人工定案） → 组合（10 槽位：5 计分 + 5 保险）
node scripts/cvss31.mjs audit-赛题N --write
node scripts/cvss31.mjs audit-赛题N --advise              # 向量↔前置/效果可辩护性
node scripts/novelty-search.mjs audit-赛题N --finding F-01 # 联网初筛（bailian；缺引擎退化 manual）
node scripts/novelty-log.mjs audit-赛题N set --finding F-01 --result not_public --sources "NVD,CNVD,厂商公告"
node scripts/portfolio-optimize.mjs audit-赛题N --target 赛题N   # 5+5；前 6 个 root_key 不同
node scripts/portfolio.mjs audit-赛题N                    # EV = P_n×P_r×CVSS×C（交叉检查）
node scripts/cluster-radar.mjs audit-赛题N                 # 缺类红灯（5 簇）
node scripts/variant-scan.mjs audit-赛题N --target <源码>   # 变体分析（种子传播，候选需 triage）
node scripts/triage-gate.mjs audit-赛题N --include-variants # 新洞质量门（候选必须清零）
node scripts/high-value-guard.mjs audit-赛题N              # 高分洞三态归宿（禁止静默淘汰）
node scripts/review-guard.mjs audit-赛题N                   # 复核覆盖（--enforce 阻断）
node scripts/candidate-priority.mjs audit-赛题N            # 下一小时投哪个

# 2) 录屏（novelty 过门才录；overlay 自动；录完校验+回写）
node scripts/record-plan.mjs audit-赛题N --package 成果根目录 --target-url http://靶标 --version "X.Y.Z"
node scripts/record-video.mjs audit-赛题N --finding F-01 --package 成果根目录   --out 成果根目录/赛题N/验证录屏/漏洞1.mp4 --target-url http://靶标 --version "X.Y.Z" --region 0,0,1920,1080

# 3) 报告（MD 优先：先生成 report.md，人工审阅修改后再转 Word）
node scripts/method-log.mjs audit-赛题N set-target --name "XX" --version "1.2.3" --stack "Flask,LangChain"
node scripts/report-draft.mjs audit-赛题N
node scripts/report-contest.mjs audit-赛题N --target-name "XX" --team T001 --unit "XX单位" --package 成果根目录
# → 人工审阅并修改 成果根目录/赛题N/赛题N漏洞挖掘报告（初赛）.md
node scripts/report-md2docx.mjs 成果根目录/赛题N/赛题N漏洞挖掘报告（初赛）.md --out 成果根目录/赛题N/赛题N漏洞挖掘报告（初赛）.docx
node scripts/report-rubric.mjs audit-赛题N --docx 成果根目录/赛题N/赛题N漏洞挖掘报告（初赛）.docx --min 8  # 10 分制自检

# 4) 收口一条命令（lint→cvss→novelty→组合→sync→poc-lint→录屏清零→报告→sync→一致→打包→总门）
node scripts/contest-finalize.mjs audit-赛题N --package 成果根目录   --team T001 --unit "XX单位" --date 20261211 --sessions <会话jsonl路径>
```

> 单步命令仍可用（report-check / video-check --dir / consistency-check / contest-pack / deliverables-check --contest）。
> 多靶终门：`contest-deliverables.mjs --workspaces-dir audit --package 成果根目录`；环境体检：`contest-preflight.mjs`；
> 时间闸门：`contest-plan.mjs init/status`；产出链回归：`contest-selftest.mjs`（1 正向 + 16 负向，17/17）。

### 时间预算（5 天）

测绘 15% → 确认/利用 45% → 录屏/PoC 15% → 报告/打包 25%。最后 25% 不开新洞；85% 时间点强制 wind-down；D5 **12:00 预提交**，下午只做验证后替换。

### 报告版式硬指标（官方模板实测 · 2026-12）

- A4 **全纵向**；页边距左右 3.17cm、上下 2.54cm；
- 封面主标题“智能安全赛道”黑体 **26pt**，副标题 16pt；
- 封面后“目录”页 + TOC 域；正文节页码从 **1** 开始，封面无页码；
- 正文宋体小四 12pt、1.5 倍行距、首行缩进 24pt、**两端对齐**；
- 第一章/第三~六章字数上限 500/2000/500/500/500；第二章 7 字段不限字数；
- 第二章 7 列在**纵向页**，列宽 0.56/1.05/1.18/2.81/2.47/3.29/3.60 cm；表头“PoC相对\n路径”；
- 删除模板中的“填报与答辩须知 / 内容要求 / 填写提示 / 示例行 / 下划线占位”。

### 赛制模式工具（零依赖 Node；docx 需 python-docx，录屏解析需 ffprobe）

| 工具 | 作用 |
|---|---|
| `cvss31.mjs` | CVSS 3.1 向量 → 分值/档位；声明分偏差拍板 |
| `portfolio.mjs` | 根因聚类、同簇合并、选 5+2、点数看板（EV 视角） |
| `portfolio-optimize.mjs` | **10 槽位组合器**：5 计分 + 5 保险；前 6 个 `root_key` 不同；变体只作保险，不足 10 个不硬凑 |
| `novelty-log.mjs` | 0day 公开性门（确认后核验，三态闭合） |
| `session-chain.mjs` | JSONL schema + 哈希链 sidecar + 篡改校验 |
| `video-check.mjs` | MP4 签名/大小/时长/分辨率 + PoC 配对 |
| `record-plan.mjs` | 从 findings 生成待录队列 + 可直接执行的录制命令 |
| `record-video.mjs` | ffmpeg 一键录制：自动 overlay 靶标/版本、限时、校验、回写 findings |
| `show-target.mjs` | 录屏开场：终端展示靶标地址/版本/HTTP 状态/时间 |
| `method-log.mjs` | 第三章结构化台账（工具版本/攻击面漏斗/AI 工作流） |
| `report-draft.mjs` | 第一/三/四/五/六章草稿（已有则拒绝覆盖，`--force` 重生成） |
| `report-contest.mjs` | **默认只出 Markdown**（report.md + report-spec.json；人工审阅后再转 Word）；`--docx` 才直接生成 docx（未审阅快速版）；官方模板版式：纵向/3.17 边距/目录/封面 26pt/正文两端对齐 |
| `report-md2docx.mjs` | **人工审阅后的 MD → 官方模板 docx**（解析 6 章/7 字段表，自动回填目录页码） |
| `report-check.mjs` | 独立报告校验（6 章/7 字段/字数/字体/占位符/目录/页边距/页码/两端对齐） |
| `report-rubric.mjs` | **报告 10 分制自检**：结构/7 字段/CVSS/PoC/第三章厚度/根因/亮点/总结；低于阈值回炉 |
| `consistency-check.mjs` | 报告 ↔ findings ↔ 成果包 三方一致 |
| `contest-pack.mjs` | 四类件 + 命名 + 大小 + 可解析 + sha256 + zip |
| `variant-scan.mjs` | 变体分析：以 confirmed 洞为种子搜同类 sink/守卫/入口，产出待 triage 候选 |
| `triage-gate.mjs` | 新洞质量门：candidate/parked/变体候选必须清零或带原因码处置 |
| `coverage-matrix.mjs` | 覆盖负空间：类别×入口×状态 + 高权重未深读文件 |
| `review-packet.mjs` / `review-submit.mjs` / `review-guard.mjs` / `review-adjudicate.mjs` | 复核法庭：盲审包、身份/哈希校验、覆盖门、分歧仲裁 |
| `near-miss-log.mjs` | 近失事件台账（EV 挤出/误合并/误判公开/证据不符） |
| `poc-minimize.mjs` | 从 steps.json 生成最小复现脚本 |
| `novelty-search.mjs` | 0day 公开性联网初筛（bailian `bl search web`；保守三态，suspected 交人拍板） |
| `cluster-radar.mjs` | 根因簇分类别覆盖 + 缺类红灯（防 D4 才发现 4 簇） |
| `high-value-guard.mjs` | 高分洞（≥7）三态归宿 + 双人复核记录门（禁止静默淘汰） |
| `candidate-priority.mjs` | "下一个打哪个"：EV + 缺簇加成 + 下一步动作 |
| `findings-sync.mjs` | notes/registry/experiment/novelty → findings v2 + schema lint（原生产物与契约打通） |
| `poc-lint.mjs` / `poc-run.mjs` | PoC 语法/说明/硬编码 lint + 试跑日志（"PoC 无法运行"防线） |
| `contest-sync.mjs` | 装配器：PoC+run.sh/报告/会话+链入包，编号对齐回写 findings |
| `contest-finalize.mjs` | 收口一条命令（12 步，任一失败即停并给下一步） |
| `contest-preflight.mjs` | 环境一次体检（python-docx/ffmpeg 试录/字体/磁盘） |
| `contest-plan.mjs` | 时间闸门（70/85/95%、装配点、12:00 预提交）+ 每靶地板看板 |
| `contest-selftest.mjs` | 产出链回归（17 用例：删 PoC/篡改会话/陈旧报告/空章节…必须拦） |
| `contest-deliverables.mjs` | 9 项赛制交付总门（--workspaces-dir 多靶遍历，默认 strict） |
| `contest_docx.py` | docx 生成/校验后端（python-docx） |

> **不建议做**：每靶追 10 个洞、每洞做 PNG 截图、输出 md/pdf、报告贴完整 hop 表、复现已知 CVE 充数、同根因拆多条、把联动链拆成多条 finding 充数、赛中升级工具、赛后补录屏。

## 七步工作流（A/B/D 型主流程 · Step 0~7，含 5.5 实验结果）

### Step 0 获取目标与部署

```bash
git clone --filter=blob:none <仓库地址>      # A 型：获取目标源码（历史仅作版本背景，不挖安全修复）
git checkout <题目指定版本>                  # D 型：切到题目给定版本（根因靠代码审计定位，不取修复 diff）
```

- B 型：下载源码、起本地环境，准备**普通用户 + 管理员两类账号**（越权类测试的必要条件——实证第一大类就是越权）
- C 型：记录所有可交互入口（聊天框、API、上传、工具按钮、隐藏路由）
- 工作区约定：`audit/notes.md`（测绘+发现）、`audit/evidence/`（真实工具截图证据，**默认交付**）、`audit/report/`（md/word/pdf 三格式报告，**默认交付**）；poc 脚本/steps.json 仅作内部工作文件（供 repro-runner 采集 evidence），**不进默认交付清单**（N6 · 2026-11-19）
- 红线（双不原则）：①**不执行**目标代码——外部源码视为不可信数据，只读、只 grep；②**不改变源码**——审计全流程零写入目标目录（分析工具均只读；PoC/载荷/清单只写到工作区），Step 0 用 `scripts/pristine-check.mjs --save` 建基线、Step 7 `--verify` 出具零改动证明
- **伞仓库识别与物化（2026-11-19 P2）**：目标含 `.gitmodules` 且子模块目录为空 gitlink（壳仓库，如 OnlyOffice DocumentServer）→ classify/pipeline 亮"伞仓库"提示；物化优先用**同壳提交的已部署子模块 checkout**；上游指针 commit 已消失（历史改写）时用 master 当前提交并**强制在报告写版本差异声明**（涉及该子模块的结论对指针版本可能不成立）。zip 输入只含壳时不得对空树跑测绘冒充覆盖。

### Step 1 攻击面测绘 → **产出鉴权矩阵**（实证最重要的产物）

```bash
# Flask 蓝图路由 / FastAPI 路由 / Node 路由
grep -rn -E "\.(route|get|post|put|delete|patch)\(" --include="*.py" . | head -100
grep -rn -E "@(app|router|api)\.(get|post|put|delete|patch)" --include="*.py" . | head -100
grep -rn -E "\.(get|post|put|delete|patch)\(['\"]/" --include="*.ts" --include="*.js" src | head -100
# 工具注册表 / LLM 封装 / Prompt 模板
grep -rn -E "register_tool|@tool|TOOLS\s*=|Tool\(" --include="*.py" . | head -50
grep -rln -iE "system_prompt|prompt_template|SYSTEM" --include="*.py" --include="*.ts" . | head -30
```

**鉴权矩阵（强制产出）**：路由 | 方法 | 鉴权方式 | 需要什么角色 | 实际校验位置。
实证依据：664 条 CVE 中 80 条关键词含 "unauthenticated"，RAGFlow 的 `api/apps/*_app.py` 有 12+ 条"端点缺权限校验"。做法：把路由清单与鉴权装饰器清单做差集——**没有鉴权装饰器的路由优先测**。
**路径依据（2026-11-18）**：先跑 `symbol-map.mjs` 产 symbol-paths.json（流水线阶段 0.5 自动）；**记忆布局只作假设不作路径**（TW5 5.4 重构曾致 8 次 grep 落空）。模块导出式路由（`exports.method(s)/path/handler`，TW5/TiddlyWeb 系）auth-matrix 已支持；其鉴权集中于 server 分发层，标 centralized 待人工核。

### Step 2 危险点搜索（按实证模式扩充）

```bash
# 代码/命令执行（含模板注入——SSTI 是智能体重灾区）
grep -rn -E "exec\(|eval\(|subprocess|os\.system|popen|child_process" --include="*.py" --include="*.ts" .
grep -rn -E "render_template_string|jinja2\.Template|Template\(|Environment\(" --include="*.py" .
# 网络出口（SSRF 面）
grep -rn -E "requests\.(get|post)|urlopen|httpx|aiohttp|axios|fetch\(" --include="*.py" --include="*.ts" .
# 文件操作（路径遍历面）
grep -rn -E "read_text|read_bytes|send_file|open\(|readFile|writeFile|send_from_directory" --include="*.py" --include="*.ts" .
# 前端注入面（存储型 XSS——实证高频）
grep -rn -E "innerHTML|v-html|dangerouslySetInnerHTML|markdown.*render|mermaid" --include="*.ts" --include="*.tsx" --include="*.js" web src 2>/dev/null | head -30
# JS 原型污染面
grep -rn -E "Object\.assign\(|lodash.*merge|deepmerge|\.extend\(" --include="*.ts" --include="*.js" src | head -20
# 敏感信息 / 配置类
grep -rn -iE "api_key|secret|password|flag" --include="*.py" --include="*.json" --include="*.env*" . | grep -v test | head -50
grep -rn -iE "access-control-allow-origin|CORS" --include="*.py" --include="*.ts" . | head -15
# 反序列化 / SQL / 向量库拼接
grep -rn -E "pickle|yaml\.load|\.execute\(|\.raw\(" --include="*.py" .
# 日志/输出注入（CWE-117 · 2026-11-19 增：smolagents 漏报复盘回灌）
grep -rn -E "print\(.*stdout|logging\..*(output|stdout|result)|\\x1b|\\033|ansi" --include="*.py" --include="*.ts" . | head -20
# 库自带入口默认暴露（2026-11-19 增：GradioUI share/debug 漏报回灌）
grep -rn -E "share\s*=\s*True|debug\s*=\s*True|allow_origin|auth\s*=\s*None|host\s*=\s*['\"]0\.0\.0\.0|\.launch\(|app\.run\(|uvicorn\.run\(" --include="*.py" . | head -30
```

**放大器触发（2026-11-18）**：web-sca 污点连线=0 且靶语言=JS → 启用 semgrep JS 规则包或 `multi-pass --passes 2`（成本帽 5min，见 semgrep-quickstart）；规则失配是工具边界，**不是"无洞"结论**。

### Step 3 数据流 / 控制流追踪

先跑 `node scripts/file-weight.mjs <目录> [--sinks <工作区>/web-sca.json]` 得到**按权重降序的深读队列**（SOURCE 正向追流 / GUARD 枚举审计 / SERVICE 回推 caller）；**带 --sinks 时凡 web-sca 高置信 sink 命中的文件强制入队（SINK-HIT role，与权重无关）**——低权重文件的已标 sink 不许蒸发（smolagents agent_types.py:229 漏报回灌）。按队列逐文件深读——每文件一轮、摘要落 notes.md（防漏防偷懒的全量覆盖模式）。
**逐文件深读 checklist（2026-11-19 增，启发式 hint 之外必过四项）**：① 库自带 UI/服务入口的默认暴露/鉴权（launch()/app.run()/serve()/Gateway CMD 的 share/debug/auth/origin/host 默认值）；② 出站请求面逐 sink 三态（requests/httpx/aiohttp/axios 每命中必判，模型可控=攻击者可控见 Step 4）；③ 日志/输出注入（CWE-117 终端转义入宿主日志）；④ 反序列化/eval 面。窄镜头深读（只查 hint 指向的一类）= 漏报源（gradio_ui 只查路径遍历漏 launch 默认暴露）。
对每个「入口 → 危险点」连线，回答三问：

1. 输入是否外部可控？可控程度（值 / 结构 / 类型）？
2. 中间是否有校验、过滤、鉴权？**校验是否可绕过？**
3. 到达危险函数时还剩多少攻击自由度？

渲染流（XSS）同样追踪：用户输入 → 存储 → 前端渲染点（Markdown/Mermaid/文件名/DSL 节点名）。
**渲染链完整性门（2026-11-18）**：XSS 类候选必须追完 **入口→存储→parser→widget 属性赋值→DOM sink** 五层才允许写载荷（首版 `<script>` 载荷被沙箱拦截的失败轮源于只追到模板层）；根因按 hop 逐函数逐行写（report-template N3），两行代码截图不构成根因分析。

### Step 4 漏洞确认（对照实证七区 + flag 转化）

| 高危区（实证频率序） | 典型模式 | 判定要点 |
|---|---|---|
| 1 访问控制/鉴权 | 端点无鉴权、普通用户触达 admin 功能、IDOR | 鉴权矩阵差集；资源查询无属主/租户过滤 |
| 2 代码/命令注入 | 组件代码执行端点、validate/code、沙箱、表达式 | LangFlow `custom_component`/`validate/code` 三个 9.8 CVE 同模式 |
| 3 SSRF | HTTP 节点、抓取工具、远程文件上传 | 无私网过滤、防护是否"配置依赖型" |
| 4 存储型 XSS | 聊天渲染、文件名、DSL 节点名、Mermaid、PDF 内容 | 前端注入面 grep + 渲染链追踪 |
| 5 路径遍历 | 上传/下载/预览、插件、MCP | `send_file`/`open()` 拼接用户路径 |
| 6 SSTI/模板注入 | Jinja2 渲染用户数据 | RAGFlow 两条 9.8/9.9 CRITICAL |
| 7 配置与认证 | 默认凭证（Dify CVE-2025-56157）、CORS、开重定向、弱密钥生成、无速率限制、账号枚举 | compose/env 默认值、CORS 反射、响应差异 |
| 场景化：Prompt 注入 | 拼接无隔离、间接注入 | C 型在线挑战/自研注入题首选；CVE 审计中罕见 |
| 8 智能体出站面（2026-11-19 增） | shipped tool/executor 对外请求无协议/主机/私网/重定向校验 | **source 口径：模型输出与工具内 URL 经 prompt 注入即攻击者可控**；库代码缺失控制即立案，"需组链"是 ※ 前置不是排除理由；"设计功能"抗辩仅当 SECURITY.md 明确声明该面非安全边界时成立且仍记条件性条（smolagents VisitWebpage/AgentAudio SSRF 漏报回灌） |

每确认一个漏洞，立刻问：**能触达哪个 flag 藏点**（环境变量 / flag 文件 / system prompt / admin 工具 / 他人会话 / 内部接口 / 数据库）？
**确认即取证（N4 · 2026-11-18）**：确认/绕过成功/实害出现的**当下**截图落盘 evidence/（clip 到证据区域）；报告阶段只装配既有证据，禁止为截图重跑审计链（report-pack 的 .report-phase.json 阶段门机器强制，补实验先 --reset-phase 显式立项）。
**三态闭合（2026-11-19 借鉴 strix counterevidence）**：registry 每条候选必须落入 `confirmed` / `dismissed`（--dismiss --reason 必须含守卫引用 file:line，无具体控制点的排除不接受）/ `open_proof_gap`（--gap --reason 缺什么证据）——**信息缺失≠安全证明**，确认不了也排除不了进第三态，不许静默丢弃；排除一条洞的成本必须高于确认它。**闭合范围（2026-11-19 扩展）**：web-sca sink 台账每条命中 + findings/notes 的"待确认/parked"表每行，同受三态约束（coverage-check 机器消费）；"待确认"节不是丢弃区（smolagents parked 蒸发漏报回灌）。
**去重前置分叉例外（2026-11-19 增）**：同根因族但**前置条件或触发路径不同**（如 os.path 点分授权 vs 直接授权 os）= 独立条件性发现，各立条标 ※；去重仅合并前置与触发路径完全相同者（smolagents F-02 折叠黑名单调用侧条漏报回灌）。

补充两条高价值路径（均为目标代码内审计，不取上游差异）：
- 审计**声明式配置**（roles、allowlist、ACL include）追到消费点确认生效
- **同类横向排查**：确认一个端点缺鉴权后，同目录/同前缀的所有端点都过一遍（RAGFlow 单类 12+ 条就是这么批量出的）；**横向范围含库入口/launcher**（gradio launch、examples/server、Gateway CMD），不止 HTTP 路由（smolagents F-05 只扫 remote_executors 漏 gradio_ui 回灌）

### Step 5 PoC / 利用（flag 导向）

- **flag 优先**：能拿 flag 先拿 flag 提交，再回头完善 PoC
- **PoC 最小留痕（N6 · 2026-11-19）**：PoC 只须**走通逻辑**——复现脚本/steps.json 作为内部工作文件供 repro-runner 采集 evidence 即可；**不为 PoC 单独截图、不写 PoC 说明文档留痕、poc/ 文件夹不进默认交付**（报告中的 PoC 以 curl/命令文本形式由 report-pack 自动装配）。用户显式索取 poc 产物时才输出，节省审计时间与 token 开销
- 先证明"防护存在"（原始利用被拦截），再证明"绕过成功"
- C 型按 ctf-playbook 注入链推进
- 记录完整请求/响应作为 writeup 证据
- **反常纪律（2026-11-18）**：实验结果≠预期 → 先重读已引用的守卫代码行（repro-runner 失败时自动打印根因位置）→ 再设计下一探针；禁白盒降黑盒猜谜（F-05 曾连发 4 个 live 探针才回看已在上下文的代码）
- **Burp 三级制（2026-11-18）**：T1 代理转发+repro-runner 证据（默认）/ T2 单次 history clip 截图（用户要截图时）/ T3 GUI 改包·Intruder（需显式理由）；"用户优先 Burp"≠T3；SOP 见 deployed-tools §6
- **动态复现工具选型总则（N7-R2 · 2026-11-22 增）**：**动态复现全环节（触发复现 → 稳定性连测 → 危害证明）优先选用 `D:\among-skills\` 已部署真实工具**，不自造轮子。选型顺序：① 先查部署地图（deployed-tools §〇）有无命中工具——Burp/jars(ysoserial CC6/JNDIExploit)/sqlmap/swaks/soffice/docker/WSL 工具链(W1–W7：valgrind/clang/qpdf/Go/Rust/.NET/ruby/erlang/openpyxl/uv/pnpm/composer)/ollama LLM 后端(11434)；② 命中即用，按调用开销阶梯（deployed-tools §四）选最轻形态；③ among 零依赖脚本（repro-runner/impact-check/lab-ctl/steps-lint/win-shot/gui-click）作**采集/断言/生命周期/取证层**并行使用（它们本身也在 portable-kit 内）；④ 确无现成工具覆盖才写 ad-hoc 脚本，理由落 notes.md。**编译型预埋缺陷必须源码构建带改造产物，官方二进制/镜像/apt 服务仅作对照基线**（部署指南 §四）；智能体题 LLM 后端指向本地 ollama（deployed-tools §〇 增补）。
- **证明工具默认强制（N7 · 2026-11-19 修订）**：**危害证明环节默认全部用真实工具复现**（`D:\among-skills\` 部署工具：Burp/jars/sqlmap/swaks/soffice/docker，部署地图见 deployed-tools §〇），用户已 standing consent、自主驱动不代点；危害证明 aiming **实害**并以**真实工具截图**落地：窃取信息=切实读到靶标敏感内容/他人账号数据、拿服务器权限=命令执行回显/canary 落地/交互会话——**仅限授权合成靶场，禁对真实生产重放读真实 PII**。repro-runner 文本证据可作补充，但危害证明主体须真实工具复现+真实截图，不得仅以文本/合成图结案
- **关键步骤截图留存（N8）**：工具实验每个关键步骤（改包成功/越权时刻/命令回显/dump 输出）当下用**截图工具抓真实工具窗口**存 `evidence/F-XX/NN-tool-<tool>-<name>.png`（**Windows 默认 `win-shot.ps1 -TargetPid <PID> -shot …`（PrintWindow 抗遮挡）**；需点击的 GUI 操作用 `gui-click.ps1 -NoClick -TargetPid …`；浏览器 `tab.screenshot`）+ provenance 侧车；**每张截后 Read 核验关键行/窗口标题在画面中，误涉私人内容立即删+换法重截**；报告阶段只装配。**严禁自生成/合成图充当证据**（重排 annotated HTML 截屏、绘图、AI 生图均禁止，deployed-tools §八硬规则）
- **采集前置（内置强制）**：repro-runner 已内置 `steps-lint.mjs` L1-L6（契约齐备/状态污染/双编码/步骤引用/阴性实例/**渲染链五层门**）——ERROR 阻塞采集，WARN 需 --ack-warn 显式认领，调用时机不靠自觉；停服重启前 `lab-ctl.mjs verify` 验端口释放（防僵尸进程污染实验）
- **本机已部署工具的具体调用**（Burp/jars/sqlmap/swaks/soffice/docker + Java --add-opens/CC6 限制）见 `references/deployed-tools.md`；调用开销最小化，命中才上专项工具

### Step 5.5 实验结果（影响有效性验证——复现成功 ≠ 影响成立）

Step 5 回答"能不能触发"，本步回答"**是否真的可利用到所声称的等级、是否真的产生所述影响**"。每个发现在定级落报告前必须过这一关：

1. **把声称拆成断言**：声称等级 + 声称影响（如"未授权 RCE"）→ 拆成可机器判定的实验断言——前置断言（以什么身份触发）+ 行为断言（危险操作真的执行）+ 影响断言（可观测后果：读到目标文件内容 / 命令输出回显 / canary 回调 / 拿到他人数据）。写进 steps.json 的 `claim` 与 `assert` 字段（契约见 `scripts/impact-check.mjs` 头注）。
2. **三组对照实验**（缺一组结论就不闭合）：
   - **基线组**：同一请求不带 payload → 影响特征**不出现**（证明效果来自漏洞，不是正常功能）
   - **攻击组**：带 payload → 声称影响**真实出现**（内容级断言 `expect_body`，不是只看状态码）
   - **阴性组**（可选）：无关输入 / 已修复版本 / 防护开启 → 不触发（排除环境巧合）
3. **影响证据阶梯**（声称什么就要拿出什么，达不到就降级）：

   | 声称 | 不够的证据 | 最低合格实验结果 |
   |---|---|---|
   | RCE/命令注入 | "eval 被调用"、`7*7=49` 回显 | 命令输出回显 / 写出 canary 文件 / OOB 回调命中 |
   | 任意文件读 | 200 响应 | 读到越权目标文件且内容匹配（预置 canary 内容） |
   | SSRF | "请求发出了" | canary 监听器收到回调 / 内部接口响应内容回流 |
   | 越权/IDOR | 302/200 状态码 | 双账号对照：A 身份拿到 B 的数据且内容匹配 |
   | 存储型 XSS | payload 入库 | 受害者上下文执行像素证据 / cookie 外带 canary |
   | SQLi | 报错/延时 | 真实抽出越权数据（flag 表/他人行） |
   | 认证绕过 | 登录页跳转 | 以低权限身份完成高权限操作并拿到数据 |

4. **跑实验 + 核对**：

   ```bash
   node scripts/repro-runner.mjs poc/F-XX.steps.json --out evidence --repeat 3   # 采集+稳定性
   node scripts/impact-check.mjs <工作区> [--strict]                              # 实验结果核对
   ```

   impact-check 判定：攻击组断言全 ✓ 且对照组断言全 ✓ = **影响成立**；Critical/High 必须有内容级断言（仅状态码不足定级）；`claim.severity` 与发现表不一致会亮出要求拍板。产出 `EXPERIMENT.md`（实验结果表，整段进报告 §3.5；文件本身为内部台账，不作独立交付文档，N6-R2）。
5. **适当截图**（像素证据补位，不是截图刷屏——文本断言仍是主证据）：
   - **真实性硬规则（2026-11-19）**：每张证据截图必须是**真实复现工具/真实源码的屏幕 capture**（Burp/sqlmap/shell/浏览器真实画面、编辑器中的真实源码文件），由截图工具抓取并带 provenance 侧车。**严禁 AI 自生成/合成任何图片充当证据**（把代码/证据文本重排成 annotated HTML 再截屏、绘图库示意图、AI 生图、"终端风格"渲染图——一律禁止，不得入 evidence/ 与报告）。无 GUI/工具不可达 → 危害证明像素留文本证据并注明"像素靶场补"，不得用合成图顶替；**但源码调用链截图不依赖靶场，仍必须产出——evidence/ 不得为空（N6-R2）**。详见 deployed-tools §八。
   - **必须截**：视觉类影响——XSS 执行/弹窗、越权后台界面渲染、文档/邮件渲染效果、钓鱼页面（impact-check 按声称影响自动识别，缺图判"证据不足"）
   - **建议截**：每个发现 1 张"决定性瞬间"——攻击组影响成立时刻（读到 canary 内容的响应/终端、canary 监听器命中、A 拿到 B 数据的界面），或基线 vs 攻击对比图
   - **危害证明无豁免（2026-11-19；2026-11-22 机器门背书）**：危害证明环节**一律真实工具复现+真实截图**（N7），不以"纯协议类文本已闭合"豁免截图；repro-runner 文本可作补充证据，但每个发现的危害证明主体须有真实工具画面（Burp 响应/shell 回显/浏览器实害）。仅"额外协议细节"可不重复截图，避免刷屏。**此条现由机器门强制（Fix1）**：impact-check 对 High/Critical（不限视觉类）缺真实工具运行截图判"证据不足"，report-pack 缺 tool 运行图亮装配缺口——散文与机器门对齐，不再可被"非视觉类"绕过。逃生舱须有效 lab-unavailable（reason+probe+probed_at，Fix4）
   - 命名 `evidence/F-XX/NN-<name>.png`（NN=对应步骤序号，与请求响应证据挂钩）；过程截图默认只落 evidence/，`pics/<赛题名>/` 等赛制目录**仅用户显式索取才建**（N6）；截图同样过脱敏（token/cookie/个人信息打码）
   - **取景纪律（2026-11-18）**：clip 到证据区域（`tab.screenshot({clip})` / 视口贴合内容 / Burp 截窗口区域而非全屏）；报告嵌入副本降采样（长边≤1600px），原件留 evidence/；误涉用户私人内容的截图立即删除、永不入交付物
   - **危害证明金标准（N5）**：以受害者上下文实害的**真实工具截图**为最高证据（切实拿到他人账号/会话、父文档 DOM 被操纵、canary 回显、命令输出），复现阶段用真实工具取得（截图工具抓真实画面）；越权/XSS 类必须有此实害像素，其余各类危害证明也默认真实工具截图（N7）
   - **工具实验截图优先（N9；2026-11-22 机器门验画面内容 Fix2）**：危害证明节优先插 among-skills 工具实验**真实运行截图**（Burp 请求/响应窗口、shell 回显、sqlmap dump、swaks 渲染——截图工具抓**工具运行当下**画面，首选 mintty 终端+PrintWindow，recipe 见 deployed-tools §三）。**编辑器打开输出 .txt 的视图不算工具运行截图**——report-pack 读 provenance 的 tool/window_title，凡 VS Code/Notepad 显示 .txt/.log 输出者剔除出 tool 类（归补充证据），High/Critical 缺真实 tool 运行图亮缺口。根因节插**源码调用链截图** `NN-src-chain.png`（**截编辑器中真实源码文件**看出调用链，`code --goto file:line` + win-shot/hwnd-shot 截窗，**不是重排摘录的合成图**，recipe 见 deployed-tools §八）；report-pack 按 src/tool 命名+provenance 画面分类插入，插入前核验侧车
   - **采集主力（实测打通）**：宿主 ZCode 浏览器自动化（browser-use 技能）直打 WSL IP（NAT 可达）→ `tab.screenshot()` 落盘 evidence/F-XX/，完整 recipe 见 `references/deployed-tools.md` §三；无 GUI/不可达时用替代证据（崩溃日志/canary/响应差异），纪律见 `references/local-lab.md` §8
6. **降级纪律**：实验打不出声称影响 → 如实降级或补实验，**禁止按原等级写报告**；"理论问题未复现"只能 Low。定级以实验证据为准，静态加权分只是初判。加权初判用 `severity-calc.mjs` 机器计算（findings.json 每条 metrics{reachability,impact,complexity,protection} → severity-calc.json），impact-check 自动核对计算值与声明值——**定级偏差不许静默，拍板采纳计算值或修正 metrics**（借鉴 strix：分数由指标算，不许自报）。

### Step 5.6 影响最大化与跨根因联动（2026-12-02 增）

Step 5.5 回答"声称影响是否成立"；本步回答"**同一根因最多能造成多大实害、能否与其他根因串成链**"。

1. **单根因影响阶梯（IM0~IM5）**：触发 → 行为控制 → 数据读取 → 写入/身份/权限 → 执行/主机控制 → 跨界/持久。每个 confirmed 洞在 `findings.json` 写 `impact_ladder{achieved, ceiling, blocked_by[], attempts[]}`；**报告"使用效果"只写 achieved，ceiling 只作规划**。`ceiling > achieved` 必须有 `blocked_by`（reason + guard file:line 或 evidence）论证，否则视为未解释的天花板。
2. **跨根因联动**：每个洞声明 `capability{requires[], provides[]}`（词表 `domain:value`，如 `net:ssrf` / `read:internal` / `auth:admin` / `flag:read`）；`chains.json` 记录 ≥2 个不同 `root_key` 的 hop 链。链**不新增根因名额**、不得拆成多条 finding 充数；confirmed 链必须有一镜到底 `run_log` + 每 hop 证据。
3. **日志保留**：升级尝试落 `logs/impact/F-XX/attempts.jsonl`，联动链落 `logs/chain/CH-XX/session.jsonl`；用 `impact-log.mjs append` 追加（字段校验 + 自动 hash 链）；**只追加、失败/阴性也保留**；`impact-chain --check` 校验连续性。
4. **机器校验**：`node scripts/impact-chain.mjs <工作区>` 生成 `IMPACT-CHAIN.md` + `impact-chain.json`（内部台账）；`--check [--strict]` 校验阶梯/链/日志，`--strict` 把 High/Critical 缺 `impact_ladder` 升级为 error。
5. **报告**：组合链最多 3 条详文（其余一句话索引），写进第三章"推理链"或第二章"使用效果"，不新增章节、不改变 7 字段表行数。

> 设计卡与数据契约：`references/impact-chain.md`、`references/chains-schema.json`、`references/findings-schema.json`。

### Step 7 产出

- 竞赛：flag + writeup（复现步骤、file:line 定位、关键截图），模板见 `references/ctf-playbook.md`
- 审计/报告类：用 `references/report-template.md`（§3.5 实验结果节直接粘 `EXPERIMENT.md`，禁手工重表）
- **核心三信息点（N1/N2）**：根因调用链（逐 hop）/ PoC / 危害证明；不重述题目信息（**含目标指针/元信息块**）、无封面摘要块、审计型无 Flag 节、补充分析按需另文；`report-pack.mjs --writeup` 单源装配（PoC 自动 curl、必要截图自动插入）
- **影响最大化与联动（2026-12-02）**：报告"使用效果"只写 `impact_ladder.achieved` 对应的实害，`ceiling`/未验证升级不得写成结论；组合链最多 3 条详文（其余一句话索引）、不新增章节、不占根因名额；详细纪律见 `references/impact-chain.md`
- **默认交付两类（N6-R2 · 2026-11-19 用户要求修订，覆盖 N6 与旧"默认仅 MD"规则）**：①`evidence/` 文件夹——**必备交付且不得为空**：内涵关键步骤截图，**源码调用链 `NN-src-chain.png` 任何情形必产**（含无靶场的静态审计：按 deployed-tools §八 recipe 截编辑器中真实源码文件），有靶场时叠加工具/实害像素；N8/N9 真实性硬规则/provenance 侧车/脱敏纪律不变；**evidence 截图同时作为插入报告文档的图片素材**（降采样长边≤1600px 副本放 `report/writeup-assets/`，插入根因节/危害证明节，原件留 evidence/）；②报告文档 **md + word(docx) + pdf 三格式齐出**（writeup-draft.md 已插入必要截图：视觉类全部/其余 1 张决定性瞬间；word/pdf 由同一 writeup 单源装配，docx-editor-cn 正式排版路线优先，--html + Edge 版式路线备选，见下两条）。**明确不交付（用户要求）**：`pages/` 等验收渲染页目录（临时目录，视觉验收闭环后即删）、`COVERAGE.md` / `EXPERIMENT.md` / `IMPACT-CHAIN.md`（内部台账，仅留工作区根供 coverage-check/impact-check/impact-chain/deliverables-check 消费；**不复制进 report/、不列入交付清单**；其结论以正文节形式进报告）。**poc/ 不进交付**（PoC 仅走通逻辑，见 Step 5）；**其他产物（Burp history、额外分析文档、pics/ 赛制目录等）仅用户显式索取才输出**——节省工具审计时不必要的时间和 token 开销
- **报告=装配（N4）**：只装配既有**真实**证据，禁止为截图重跑审计链；缺口闭合实验显式立项后才允许新跑；**严禁自生成/合成图片充当证据**（证据截图必须来自真实工具复现/真实源码的屏幕 capture，N8/N9 与 deployed-tools §八）
- **Word/PDF 正式交付（默认 · docx-editor-cn 路线）**：`node ~/.zcode/skills/docx-editor-cn/scripts/new_doc.js <工作区>/report/writeup-draft.md <工作区>/report/writeup.docx --pdf` —— writeup 的管道表格（hop 表/风险矩阵）、围栏代码（PoC/请求响应）、行内代码、加粗、证据图（writeup-assets/ 相对路径）全部支持；三线表 + 宋体/黑体学术排版 + Word 原生公式；PDF 自动更新目录/编号域（LibreOffice 宏），LibreOffice 优先 / Word COM 回退。**默认交付的 word/pdf 走此路线**（N6）；技能文档见 `~/.zcode/skills/docx-editor-cn/SKILL.md`
- **PDF（版式路线备选）**：--html + Edge 无头（适合 HTML 版式重/视觉重的报告）；**两路线 QA 相同**：`pdf-preflight.mjs` 几何预检（填充率/空页/越界）→ 修版式 → visual-judge（聚焦字形/实害视觉/图注）；Edge 无头验证链与调用约定见 deployed-tools §7
- **覆盖台账（2026-11-19 借鉴 strix 负空间）**：测绘三件套 `--json` 建台账 → `node scripts/coverage-check.mjs <工作区>` —— 每条疑似无鉴权路由逐条闭合（finding/带守卫引用排除/显式开口）、深读登记、赛道反驳；COVERAGE.md（查了什么/排除了什么/还剩什么开口）的**结论**进报告 AI 方法论节（文件本身为内部台账，不作独立交付文档，N6-R2），coverage-gaps.json 由 deliverables-check ⑨ 硬消费
- **收尾完整性校验**：`node scripts/pristine-check.mjs <目标> --verify <基线>` —— 输出"审计前后源码一致"证据（零改动原则的闭环，git status 佐证；注意 --save 与 --verify 用同一路径基准，建议绝对路径）

## 时间盒决策（比赛节奏）

```
开局 5 min   读题 → 判题型（A~E）→ 明确交付物
有源码：
  0-30 min   框架指纹 + 攻击面测绘 + 鉴权矩阵（无鉴权路由清单）
  30-60 min  危险点 grep + 埋点特征快扫（B 型重点）
  60-150 min 逐洞确认 + PoC + 实验结果验证（每洞先拿 flag；攻击/对照两组断言闭合；同类横向批量）
  最后 30 min writeup
无源码（C 型）：
  抓包 → 隐藏路由探测（/docs /openapi.json /admin /debug）
  → 系统提示探测 → 注入模板 → 工具滥用 → flag
卡壳超 20 min：换洞 / 让 AI 分析卡点 / 回看 checklist
```

## AI 辅助

审计全程配合 AI 使用 `references/prompt-library.md`：测绘 → 解释 → 追流 → PoC → 报告。
**AI 的结论必须本地验证后才可写进报告。**

## 配套工具（scripts/ · 零依赖 Node ≥18 · 类别通用 · 均实测）

| 工具 | 通用范围 | 用法 | 实测 |
|---|---|---|---|
| `auth-matrix.mjs` | 智能体/Web，Python/TS/Java/PHP 路由 + **库入口/默认暴露矩阵（ENTRY：launch/app.run/serve/share/debug/auth=None/0.0.0.0，2026-11-19 P1）**；`--json` 全量台账（verdict 待闭合，coverage-check 消费） | `node scripts/auth-matrix.mjs <项目目录> [--json <工作区>/auth-matrix.json]` | Dify 1058 条路由+无鉴权候选；smolagents gradio 入口命中 |
| `web-sca.mjs` | Web 类任何栈（自动识别 Java/PHP/Node 应用对应规则包）；**`--json` 全量 sink 台账（wired+review 不截断，coverage-check 三态闭合 + file-weight --sinks 消费，2026-11-19 P0）** | `node scripts/web-sca.mjs <项目目录> [--json <工作区>/web-sca.json]` | 若依命中 dataScope/Shiro 面；Roundcube 命中 eval/unserialize/popen |
| `guard-audit.mjs` | **全类别通用**「枚举审计法」落地：定位任意项目守卫函数+摘录枚举集合；`--json` 守卫台账（audited 待登记） | `node scripts/guard-audit.mjs <目录> [--hot kw] [--json <工作区>/guard-audit.json]` | Roundcube 定位 is_local_url/wash 系 134 个；Dify 定位 311 个守卫 |
| `db-surface.mjs` | 数据库类任意目标：配置/认证面（redis/my.cnf/pg_hba/mongod/.env 规则包）+ Redis 命令 ACL 矩阵 | `node scripts/db-surface.mjs <目录>` | redis.conf 默认无密码/protected-mode 命中 |
| `docx-evil.mjs` | 办公类任何 OOXML 目标（docx/xlsx/pptx） | `node scripts/docx-evil.mjs --mode xxe\|zipslip` | zip/CRC/载荷 bsdtar 验证通过 |
| `pristine-check.mjs` | 全类别：零改动基线与校验（哈希清单比对 + git status） | `node scripts/pristine-check.mjs <目标> --save\|--verify <清单>` | Roundcube 2638 文件零改动验证通过 |
| `file-weight.mjs` | 全类别：文件定权（VulnHunter-White 模式）→ 深读队列，保证全量覆盖；`--json` 深读台账（queue/read 待登记）；**`--sinks <web-sca.json>` sink 命中强制入队（SINK-HIT，与权重无关，2026-11-19 P0）** | `node scripts/file-weight.mjs <目录> [--top 30] [--json <工作区>/file-weight.json] [--sinks <web-sca.json>]` | smolagents 角色分布正确排序；agent_types 强制入队 |
| `harness-gen.mjs` | 全类别：局部 mock 验证骨架（Tier2 证据自动化） | `node scripts/harness-gen.mjs <文件> <行号> [--out x.py]` | 提取 to_raw()+spy 脚手架 |
| `audit-pipeline.mjs` | **一键总控**：基线→指纹→赛道识别→测绘→快扫→候选清单（2 秒，无前置取巧阶段）；单/多题自动路由 | `node scripts/audit-pipeline.mjs <目标\|targets.txt\|目录...> [--out 工作区]` | smolagents 全流程 2.0s；多题路由实测 |
| `classify.mjs` | 全类别：五类赛道 + 题型形态识别（证据 + 置信度 + 拍板门；among-auto/among-squad/流水线共享） | `node scripts/classify.mjs <目录> [--json\|--save <path>]` | dify/roundcube/ruoyi/redis/办公fixture 5/5 |
| `deliverables-check.mjs` | **交付收尾（9 项硬门）**：发现/复现/报告/零改动 + **实验零缺口⑦/装配零缺口⑧/覆盖零缺口⑨**（硬门默认开启）+ 数量×严重度；**静态边界声明态（2026-11-19 P1）**：lab-unavailable.json{reason,probe,probed_at} + High/Critical 全有复现计划与 src-chain + ⑨过 → ⑦⑧ 显示"边界已声明"ℹ 态（质量门⑥/覆盖门⑨不豁免） | `node scripts/deliverables-check.mjs <工作区> [--target 目标]` | 合成夹具 9/9；DocumentServer 静态边界态实测 |
| `repro-runner.mjs` | **复现证据采集**：http/tcp/smtp 步骤 JSON → evidence/F-XX 逐字节落盘 + Tier 标注 + 内容级断言 + 报告引用片段；**内置 steps-lint 强制前置**（ERROR 阻塞/WARN 需 --ack-warn）+ **默认脱敏不可关闭**（Authorization/Cookie/Set-Cookie/Bearer/password=/token=/secret=/api_key= 自动打码，redact 表只追加） | `node scripts/repro-runner.mjs <steps.json> [--out 目录] [--repeat N] [--ack-warn]` | 实测：RuoYi 302/Redis PONG；脱敏回显服务器实测 |
| `impact-check.mjs` | **实验结果核对（Step 5.5）**：claim ↔ 攻击/对照组断言 ↔ evidence → 影响成立/未成立/对照污染 + Critical/High 内容级门槛 + 视觉类像素核对 + **N9 机器门（2026-11-22 Fix1：High/Critical 须 ≥1 张真实工具运行截图，非视觉类不豁免；编辑器输出文件视图不算；有效 lab-unavailable 探针证据除外）** + 双场景定级/声称范围缺口表 + **消费 severity-calc 计算值；定级偏差有 findings.json metrics_note 书面理由 = 已拍板态不再亮缺口（2026-11-19 P1），无理由才阻塞** → EXPERIMENT.md（内部台账不交付） | `node scripts/impact-check.mjs <工作区> [--strict]` | 实测：canary 对照 + 定级偏差/拍板态 + N9 门 5/5（含编辑器冒充拦截/边界区分） |
| `impact-chain.mjs` | **单根因影响最大化 + 跨根因联动 + 日志校验（2026-12-02 增）**：读 findings 的 `impact_ladder`/`capability` + `chains.json`，构建能力图、推导候选链、校验 attempts/run_log 与证据；产出 `IMPACT-CHAIN.md` / `impact-chain.json`（内部台账，不默认交付）；`--strict` 把 High/Critical 缺阶梯升级为 error | `node scripts/impact-chain.mjs <工作区> [--check] [--strict] [--top 10] [--depth 4] [--entry unauth,user]` | 合成夹具：阶梯/链/断链/缺日志 4 类 |
| `impact-log.mjs` | **升级/联动日志追加（2026-12-02 增）**：字段校验 + 目录约定 + 自动 `prev_hash`/`hash` 串联；只追加，失败/阴性也留 | `node scripts/impact-log.mjs <工作区> append --finding F-01 --level IM2 --action "..." --result success [--observable ...] [--evidence ...]`；链用 `--chain CH-01 --hop 2` | 连续追加 hash 链实测 |
| `steps-lint.mjs` | **采集前置 lint（L1-L6）**：claim/assert 契约 + 状态污染 + 双编码 + 步骤引用 + 阴性实例 + **L6 渲染链完整性门（XSS/渲染类 hops[]≥5 层带 file:line，缺层禁采）**；导出 lintSpec 供 repro-runner 内置调用 | `node scripts/steps-lint.mjs <steps.json\|工作区> [--strict]` | 2026-11-19 L6 新增，XSS 三态实测 |
| `lab-ctl.mjs` | **靶场生命周期**：端口归属 PID / 杀进程树 / stop 后验端口释放（防僵尸占端口污染实验） | `node scripts/lab-ctl.mjs status\|stop\|verify --port P` | 2026-11-18 新增 |
| `symbol-map.mjs` | 关键符号定位表（废止布局记忆直 grep；流水线阶段 0.5 自动） | `node scripts/symbol-map.mjs <目录> [--out json]` | 2026-11-18 新增 |
| `pdf-preflight.mjs` | PDF 几何预检（填充率/空页/越界；visual-judge 前置廉价门；pymupdf 可选缺失 SKIP） | `node scripts/pdf-preflight.mjs <pdf> [--strict]` | 2026-11-18 新增 |
| `gui-click.ps1` | GUI 自动化安全模板（DPI 感知/PID 置前/窗口 clip 截屏/隐私硬规则）；**参数 -TargetPid（原 -pid 与 PowerShell 自动变量 $PID 冲突不可用，2026-11-19 改名）**；仅用于需点击的 GUI 操作 | `powershell -File scripts/gui-click.ps1 -x X -y Y -TargetPid P [-shot out.png]` | 2026-11-18 新增；2026-11-19 改名 |
| `win-shot.ps1` | **Windows 窗口取证默认首选（2026-11-19 P0 收编）**：PrintWindow PW_RENDERFULLCONTENT 截目标窗口自身像素，抗前景遮挡（CopyFromScreen 曾被活跃会话抢前景误截私人内容）；空白检测 + provenance 侧车含 method；每张截后 Read 核验关键行在画面中 | `powershell -File scripts/win-shot.ps1 -TargetPid P -shot out.png` | DocumentServer 9 张 src-chain 实测 |
| `docx-layout-patch.py` | **docx 排版补丁（2026-11-19 P1 收编）**：表格行 cantSplit 防跨页拆行 + 图片段落 keepNext 保图注同页；new_doc.js 后必跑再转 PDF；图注纯文本 | `python -I scripts/docx-layout-patch.py <writeup.docx>` | DocumentServer 插图报告 5 轮返工收敛回灌 |
| `squad-triage.mjs` | **多题批量分诊**：每靶 pipeline+classify → 组合排序+赛道覆盖+波次建议 → dashboard.md + squad-triage.json（among-squad Stage1~3 一条命令） | `node scripts/squad-triage.mjs <targets.txt\|目录...> [--out squad] [--top 3]` | 实测：3 靶 dashboard |
| `report-pack.mjs` | **报告装配核对**：notes ↔ evidence ↔ poc ↔ 零改动；**位置必须 file:line（--target 时核验存在）+ poc 编号边界匹配 + 空 png 坏证据 + N4 阶段门（.report-phase.json 装配起点后新增证据→缺口，--reset-phase 显式立项）** + **N9 画面核验（2026-11-22 Fix2：读 provenance tool/window_title，编辑器显示 .txt/.log 输出视图剔除出 tool 类归补充；High/Critical 缺真实工具运行图亮缺口）**；缺口永远写 **pack-gaps.json**（deliverables-check 硬消费）+ report-draft.md 骨架 | `node scripts/report-pack.mjs <工作区> [--target 目标] [--strict] [--reset-phase]` | 实测：N4 门/poc 边界/拷贝失败显式 + N9 画面门 4/4 |
| `multi-pass.mjs` | **多镜头×多轮深挖**：7 镜头重扫全库，命中累积进 findings-registry.json；**三态闭合（借鉴 strix counterevidence）：candidate→confirmed→playbooked / open_proof_gap（--gap 缺什么证据）/ dismissed（--dismiss 必须 --reason 含守卫引用 file:line）**；转移校验（终态改动需 --reopen）+ --playbook 必须 --card PB-XX 真实存在 + 原子写 + **损坏报错备份绝不静默清空** | `node scripts/multi-pass.mjs <目标> --out <工作区> [--passes N] [--confirm\|--dismiss\|--gap\|--playbook <key前缀>] [--reason ...] [--card PB-XX] [--reopen]` | 状态机 10 分支 + 损坏保护实测 |
| `severity-calc.mjs` | **加权定级机器计算（借鉴 strix CVSS 由指标算不许自报）**：实现 report-template 公式（可达性+影响+复杂度+防护 → ≥5 Critical/3~4 High/1~2 Medium/≤0 Low）；工作区模式读 findings.json metrics → severity-calc.json（impact-check 核对偏差）；单条模式枚举别名 | `node scripts/severity-calc.mjs <工作区>` 或 `--reachability front --impact rce --complexity simple --protection none` | 2026-11-19 新增，单条/工作区/偏差实测 |
| `coverage-check.mjs` | **覆盖率台账核对（借鉴 strix coverage 负空间）**：消费测绘三件套 + **web-sca sink 台账 + 待确认/parked 表** → ① 路由三态闭合 ② 赛道反驳 ③ 深读登记 ④ 守卫登记 ⑤ **sink 逐条三态（不许蒸发）** ⑥ **parked 逐行三态（待确认不是丢弃区）**（⑤⑥ 2026-11-19 P0）→ COVERAGE.md（结论进报告正文，文件为内部台账不交付）+ coverage-gaps.json | `node scripts/coverage-check.mjs <工作区> [--strict]` | 2026-11-19 新增；smolagents parked/sink 缺口回放实测 |

通用工具（含 2026-12-02 新增 impact-chain）+ 赛制模式 15 个脚本（2026-12-02 增 portfolio-optimize/report-rubric/report-md2docx；2026-12-01 增；2026-11-23 删 git-fix-hunt/sca-lite——上游修复挖掘与 CVE 库比对属取巧机制，违反审计纪律硬规则；win-shot/docx-layout-patch 保留）全部遵守**零改动原则**：分析类只读；产物（载荷/清单/harness/工作区）禁止写进目标目录（含守卫检测，`--force` 才可越过；repro-runner 只写 --out 指定的 evidence 目录；impact-check 只写工作区 EXPERIMENT.md/experiment-results.json；impact-chain 只写工作区 IMPACT-CHAIN.md/impact-chain.json；impact-log 只追加工作区 logs/impact|chain；win-shot/gui-click 只写 -shot 指定路径）。另有 `provision-wsl.sh`（Debian/WSL 实验场一键预置，非分析工具，见 `references/local-lab.md`）。

**两层工具架构（2026-11-22 明确）**：among `scripts/` = 分析/采集/断言/报告层（零依赖，只读分析 + 证据采集 + 报告装配）；`D:\among-skills\` = **动态复现真实工具层**（Burp/jars/sqlmap/swaks/soffice/docker/WSL 工具链 W1–W7/ollama 后端 + portable-kit 便携副本）。**动态复现优先选用真实工具层（N7-R2）**，两层并行不互斥；部署地图与调用手册见 `references/deployed-tools.md`，50 题工具适配总表见 `D:\among-skills\部署指南.md`。
**外部 skill 协作**：报告正式 Word/PDF 排版委托 `docx-editor-cn` skill（已部署 `~/.zcode/skills/docx-editor-cn`，含 node_modules 开箱即用；Markdown→docx→PDF 一条命令）；among 自身保持零依赖 Node 工具，不内嵌排版逻辑。
均为启发式定位器：产出 = 待人工复核的优先级清单，不是结论；换目标无需改工具。
**web-sca 已吸收 Semgrep 核心思想**（文件内源→汇污点连线、单遍 IO、降噪过滤，实测 0.2~2.5s/库）；
Semgrep 为可选放大器：任何可装包的 Linux 环境（靶场/WSL/原生）按 `references/semgrep-quickstart.md` 安装，跨语句污点与规则包放大用法见该文档；无 Python 环境时用 Node 工具快扫，互补不替代。

## 参考文件

- `references/contest-2026.md` — **赛制模式规则卡（优先读）**：300 分结构、四类必交件、6 章报告、7 字段契约、命令流水线、时间预算
- `references/portfolio-10-slot.md` — **10 槽位组合策略卡**：5 计分 + 5 保险、前 6 个 root_key 不同、12 种根因发生器、多样性矩阵、证据门槛
- `references/recording-sop.md` — **验证录屏 SOP**：一镜到底、开场 show-target、ffmpeg 安装与 video-check
- `references/safety-workflow.md` — **高分洞零遗失工作流**：三层防线、双人复核、反向审计、失败模式对照
- `references/novelty-gate.md` — **0day 公开性门 SOP**：确认后核验、四类检索源、三态动作、纪律边界
- `references/playbooks.md` — **漏洞模式卡（跨靶同构复用, 16 张）**：黑名单必不全·守卫必不对称·回传通道必倒置·声明隔离必查默认·shipped tool 出站面·parked 蒸发——新靶开局每卡 5 分钟验证, 命中即产出; 赛后新洞回灌新卡
- `references/category-playbooks.md` — **五类方向作战手册（每类一套独立方法论）**：Web=指纹→模式库→变体；邮件=生命周期渲染链；数据库=命令分发表逐条审；办公=文档管线四链；智能体=主体六步流程
- `references/ctf-playbook.md` — 五类题型打法、埋点特征速查、**实证 CVE 分布表**、flag 藏点表、组合链、writeup 模板
- `references/checklist.md` — 全量检查清单（含题型判定、鉴权矩阵与 flag 核对）
- `references/vuln-patterns.md` — 漏洞模式库 + PoC 模板（含实证新增的 SSTI/XSS/路径遍历/CORS/原型污染模式）
- `references/impact-chain.md` — **影响最大化与根因联动设计卡（2026-12-02 增）**：IM0~IM5 阶梯、天花板论证、能力模型、chains.json、日志保留与校验
- `references/chains-schema.json` — 联动链数据契约（chains.json v1）
- `references/prompt-library.md` — AI 辅助审计提示词库
- `references/report-template.md` — 漏洞报告模板（含 §3.5 实验结果节）+ 定级速查与实验核对纪律 + AI 方法论章节（赛制考评项）
- `references/local-lab.md` — **本地实验场五类起靶 runbook**（隔离纪律、预置巡检、Redis/RuoYi/Roundcube/Dify/OnlyOffice 起停与验证、证据形态决策表）
- `references/deployed-tools.md` — **本机已部署工具调用手册**（部署地图、Java --add-opens/CC6 限制、五赛道主力命令、浏览器截图 recipe、调用开销阶梯）
- `使用手册.md` — 面向使用者的完整手册（架构简介/优势/部署注意事项/视觉模型选型/FAQ）

## 常见目标示例（非限定）

任何开源软件都适用本技能的通用流程；五类方向的高频目标与专项打法见 `references/category-playbooks.md`（智能体：Dify/n8n/LangFlow/RAGFlow/MaxKB；Web：若依/Jeecg/ThinkPHP；邮件：Roundcube/Mailcow；数据库：Redis/SQLite/MariaDB/PostgreSQL；办公：OnlyOffice/LibreOffice）。
