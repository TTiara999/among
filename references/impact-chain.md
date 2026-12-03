# 影响最大化与根因联动（Impact Escalation & Chain · 2026-12-02）

> 回答三个问题：**同一根因最多能造成多大实害？多个根因能否串成一条链？全过程日志是否可复核？**
> 定位：Step 5.5 的下一步——5.5 证明"声称影响成立"，本卡证明"影响能到多大、能否组合"。
> 机器入口：`node scripts/impact-chain.mjs <工作区>`（生成台账）· `--check [--strict]`（校验阶梯/链/日志）· `node scripts/impact-log.mjs append`（追加日志）。
> **硬边界**：仅授权合成靶场；不对真实生产重放；不读真实 PII；破坏性/持久化实验须隔离且可回滚；所有升级与联动尝试**保留日志（失败也保留）**。

## 0. 三个概念先分清

| 概念 | 定义 | 名额/计分 | 证据形态 |
|---|---|---|---|
| **单根因影响最大化** | 同一个 `root_key`，沿影响阶梯向上验证到实际可达的最高实害 | 只算 1 个根因名额；等级按 `achieved` | 每级 attempts + 内容级断言 + 日志 |
| **跨根因联动（链）** | ≥2 个不同 `root_key` 的能力串联，前序输出满足后序前置 | **不新增根因名额**；只作报告组合链/风险说明 | 一镜到底会话 + 每 hop 证据 + 链日志 |
| **同根因变体** | 同一修复点的不同触发路径/入口 | 合并或只作保险，不占"不同根因"名额 | 可共用代表洞证据 |

三条纪律：

1. **链不是洞**：链的终点再严重，也不能拆成多条 finding 充 0day 名额；链内每个根因仍按各自 `root_key` 计。
2. **上限不是声称**：`ceiling` 只用于规划和止损；报告"使用效果"只能写 `achieved` 对应的实害。
3. **失败也要留痕**：升级失败、链断点、阴性结果同样是资产——它们证明"天花板在哪里"，防止下一轮重复踩坑。

---

## 1. 单根因影响最大化（Impact Ladder）

### 1.1 六级阶梯（机器可读 `IM0`~`IM5`）

| 级别 | 名称 | 含义 | 最低证据（内容级） | 典型定级上限 |
|---|---|---|---|---|
| `IM0` | 触发 | 请求/输入走到了非预期路径（异常、状态码、日志行） | 请求/响应或异常栈；**不足以定级** | Low |
| `IM1` | 行为控制 | 改变了目标行为，但只影响自身/回显（SSRF 请求发出、反射 XSS 自触发、读自身文件） | 基线/攻击对照差异 | Medium |
| `IM2` | 数据读取 | 读到非本人/非公开数据（跨用户、配置、密钥、内部接口响应） | 内容级匹配：canary 值/目标文件片段/他人数据 | High |
| `IM3` | 写入/身份/权限 | 修改他人资源、越权操作、拿到会话/凭证、低权完成 admin 操作 | 写后读回、权限变更生效、会话可用 | High |
| `IM4` | 执行/主机控制 | 命令执行回显、代码执行、文件落地、容器/沙箱逃逸 | 命令输出 / canary 文件 / 反连会话 | Critical |
| `IM5` | 跨界/持久 | 跨租户批量、内网横向、持久化、供应链/宿主级影响 | 端到端跨边界证据 + 影响范围清单 | Critical |

> 定级上限只是速查；最终以 CVSS 向量 + 实验证据为准（impact-check / cvss31）。

### 1.2 天花板（`ceiling`）判定：四查

`ceiling` = 在目标代码权限、数据边界、执行环境、网络位置约束下，**结构上可达**的最高级别。四查缺一不可：

1. **权限上限**：sink 以什么身份执行？进程/租户/数据库账号能触达哪些对象？
2. **数据边界**：能读写的最大范围是单条、单用户、单租户还是全库？有无租户过滤/属主校验？
3. **执行环境**：代码在沙箱/容器/宿主哪一层？有无 seccomp、只读挂载、网络策略、SELinux？
4. **网络边界**：出站能否到内网/云 metadata？入站能否被外部直接触发？有无 SSRF 过滤/重定向限制？

判定结果写成结构化证据，**不能只写一句"应该可以"**：

```json
"impact_ladder": {
  "achieved": "IM2",
  "ceiling": "IM3",
  "blocked_by": [
    {"level": "IM3", "reason": "写接口要求 CSRF token 且 token 绑定会话", "guard": "app/auth.py:42", "evidence": "evidence/F-01/05-guard-code.png"},
    {"level": "IM4", "reason": "执行发生在只读 seccomp 沙箱，无网络", "guard": "sandbox/policy.yaml:17"}
  ],
  "attempts": [
    {"ts": "2026-12-02T02:10:00Z", "level": "IM1", "action": "SSRF 打 canary 监听器", "result": "success", "observable": "canary 收到 GET /probe", "evidence": "evidence/F-01/02-tool-burp-canary.png", "log": "logs/impact/F-01/attempts.jsonl"},
    {"ts": "2026-12-02T02:18:00Z", "level": "IM2", "action": "SSRF 读内部配置接口", "result": "success", "observable": "响应含 DB_HOST=internal-db", "evidence": "evidence/F-01/03-tool-burp-config.png", "log": "logs/impact/F-01/attempts.jsonl"}
  ]
}
```

**差距必须论证**：`ceiling > achieved` 时，`blocked_by` 至少一条要给出 `reason` + `guard`（file:line）或 `evidence`；否则视为"未解释的天花板"，`--check` 亮缺口。`ceiling < achieved` 直接判数据错误。

### 1.3 升级方法：一次只动一个轴

不要一次改五个变量，否则失败无法归因。按轴逐级推进：

| 轴 | 升级方向 | 例子 |
|---|---|---|
| 身份 | unauth → user → admin → system | 未认证 SSRF → 带普通用户 cookie → 打 admin 接口 |
| 对象 | self → other user → tenant → host | 读自己的文件 → 读他人上传 → 读全租户 → 读宿主配置 |
| 动作 | read → write → execute | 任意文件读 → 写配置 → 命令执行 |
| 范围 | single → batch → cross-tenant | 单条 IDOR → 枚举批量 → 跨租户全量 |
| 持久 | transient → persistent | 一次性请求 → 写 webshell/定时任务/后门账号 |

推荐流程：

1. **锁定根因**：先按 Step 5.5 闭合当前级别（基线/攻击/对照三组）。
2. **画能力边界**：写出 sink 的权限、数据、环境、网络四查结论。
3. **选下一个轴**：只升一个轴，写清预期可观测后果（内容级断言）。
4. **设计最小实验**：能用一个请求证明就不写脚本；能读 canary 就不读真实数据。
5. **保留日志与证据**：attempts 追加一行 + evidence 截图 + 原始请求响应。
6. **判定**：成功 → 更新 `achieved`；失败 → 记录 `result:"failed"` 与失败现象；撞到结构性守卫 → 写 `blocked_by` 并停。

### 1.4 每级都要三组对照

沿用 Step 5.5 的基线/攻击/阴性三组，不得因为"上一级成功了"就跳过下一级对照：

- **基线组**：同请求不带 payload → 目标后果不出现。
- **攻击组**：带 payload → 声称的**内容级**后果出现。
- **阴性组**（可选）：无关输入/防护开启/已修复版本 → 不触发。

`IM2` 及以上必须有内容级断言；`IM3` 及以上必须有"操作生效"的前后对照（写前读不到、写后读得到）；`IM4` 必须有命令输出/canary 文件/反连会话之一。

### 1.5 停机规则（安全与 ROI）

满足任一条件立即停手并记录：

1. 已到 `ceiling` 且结构性守卫有 `file:line` 证据。
2. 同一轴连续 2 次失败，或单级投入 >30 分钟无新信息。
3. 下一步需要越过授权靶场边界（真实生产、真实用户、真实 PII、外部网络）。
4. 下一步具有破坏性/不可回滚（删库、勒索、持久化后门）且未获显式授权。
5. 需要读取/外传真实敏感数据才能证明——改用 canary/合成数据。
6. 目标出现不稳定/降级（服务不可用、数据污染）→ 立即停并记录环境状态。
7. 盾方告警/蓝队介入（比赛/演练场景）→ 按规则停手。
8. 已达成报告所需证据，继续升级只增加风险不增加分数 → 停。

### 1.6 记录与校验

- 发现表：`findings.json` 的 `impact_ladder`（契约见 `references/findings-schema.json`）。
- 尝试日志：`logs/impact/F-XX/attempts.jsonl`，一行一次尝试，只追加不删。
- 证据：`evidence/F-XX/NN-tool-<tool>-<name>.png` + provenance 侧车。
- 校验：`node scripts/impact-chain.mjs <工作区> --check [--strict]`。

---

## 2. 跨根因联动（Chain）

### 2.1 能力模型：`capability.requires` / `provides`

每个 finding 声明它**需要什么前置能力**、**产出什么后置能力**。词表用 `domain:value`，全部小写：

| 域 | 常用值 | 含义 |
|---|---|---|
| `entry` | `unauth` / `user` / `admin` / `local` | 攻击者起点（初始假设，不是 finding 产出） |
| `auth` | `user` / `admin` / `session` | 身份/会话/权限 |
| `read` | `file` / `config` / `db` / `other-user` / `tenant` / `any` | 数据读取能力 |
| `write` | `file` / `config` / `db` / `other-user` / `tenant` / `any` | 数据/配置写入能力 |
| `exec` | `command` / `code` / `shell` | 命令/代码执行 |
| `net` | `ssrf` / `internal` / `lateral` / `outbound` | 网络位置/出站/横向 |
| `secret` | `credential` / `token` / `key` | 凭据/密钥 |
| `flag` | `read` / `any` | 目标数据/flag |
| `ui` | `admin` / `debug` | 管理/调试界面 |

匹配规则（`impact-chain.mjs` 实现）：

- 精确匹配：`read:file` ↔ `read:file`。
- 域通配：`read:*` 匹配同域任意值。
- `any`：`read:any` 与 `read:file` 互相满足（"能读任意"满足"能读文件"，反之亦表示"至少能读一类"）。
- 不同域不匹配：`net:ssrf` 不自动满足 `net:internal`——SSRF 只是"能发出请求"，能否到内网要单独证明；需要内网能力时请显式声明 `net:internal`。

```json
"capability": {
  "requires": ["entry:unauth"],
  "provides": ["net:ssrf"]
}
```

### 2.2 一条链成立的条件

1. **起点可达**：第一 hop 的 `requires` 被初始假设满足（`chains.json.assumptions`，默认 `entry:unauth` + `entry:user`，可用 `--entry` 覆盖）。
2. **能力传递**：每一 hop 的 `requires` 被"初始假设 + 前序所有 `provides`"满足；不满足即断链。
3. **根因多样**：链内至少 2 个不同 `root_key`；同一 finding 不重复出现（无环）。
4. **终点高价值**：最后一 hop 产出高价值能力（`flag:*` / `exec:*` / `auth:admin` / `secret:*` / `net:internal` / 敏感 `read:*`）。
5. **证据闭合**：confirmed 链必须有一镜到底的 `run_log` + 每 hop 证据；planned 链可暂缺，但必须列出缺口。

> 常见误区：把"同一个 SSRF 换了三个内部 URL"当三条链——那是单根因影响最大化（IM2 的多次读取），不是联动。

### 2.3 常见链型（按利用逻辑）

| 链型 | 前序能力 | 后序利用 | 典型例子 |
|---|---|---|---|
| 权限提升链 | `auth:user` / `secret:credential` | `auth:admin` | 普通用户越权改角色 → admin 面板 → 全量数据 |
| 信任边界链 | `net:ssrf` / `net:internal` | `read:internal` / `exec:command` | SSRF → 内网未鉴权服务 → RCE |
| 数据+密钥链 | `read:file` / `read:config` | `secret:credential` → `auth:admin` | 任意文件读 → 配置文件密钥 → 签名伪造 |
| 会话链 | `read:other-user` / XSS | `auth:session` | IDOR 读他人会话 → 会话劫持 → 冒充操作 |
| 写入链 | `write:config` / `write:file` | `exec:code` | 写模板/插件/计划任务 → 代码执行 |
| 网络横向链 | `exec:command` | `net:lateral` → `read:db` | 命令执行 → 内网扫描 → 数据库 |
| 前端链 | XSS（`ui:*`） | `auth:session` / `write:other-user` | 存储型 XSS → 管理员会话 → 后台操作 |
| 供应链链 | `write:file` / 插件上传 | `exec:code`（宿主） | 上传恶意插件 → 宿主加载 → 宿主 RCE |

### 2.4 链的验证与定级

- **一镜到底**：从初始身份到终点影响，在一个连续会话里完成；每 hop 记录请求/响应/时间/工具，不用拼接多次无关实验冒充。
- **每 hop 证据**：至少一条内容级断言（前序能力真的拿到了）；不能只写"理论上可以"。
- **终点断言**：终点影响必须是内容级（读到 flag/他人数据、命令回显、admin 操作生效），并配基线对照。
- **链级 CVSS**：以终点影响为主，前置按链的实际起点（通常 `PR:N`/`PR:L`）；跨信任边界（用户→admin、应用→内网、租户→租户）标 `S:C`；不要把链内各洞 CVSS 相加。
- **不新增名额**：链不产生新的 `root_key`，不占 10 槽位；报告只把它写成"组合利用/风险放大"。
- **失败链保留**：断在哪一 hop、缺什么能力、被什么守卫挡住，写入 `chains.json` 的 `notes` 与日志；这是下一轮审计的输入。

### 2.5 `chains.json` 契约

```json
{
  "version": 1,
  "generated_at": "2026-12-02T02:30:00Z",
  "assumptions": ["entry:unauth", "entry:user"],
  "chains": [
    {
      "id": "CH-01",
      "title": "未认证 SSRF → 内网 admin 接口 → 读取全量配置",
      "status": "confirmed",
      "entry": "entry:unauth",
      "hops": [
        {
          "finding": "F-01",
          "requires": ["entry:unauth"],
          "provides": ["net:ssrf"],
          "result": "success",
          "evidence": "evidence/F-01/02-tool-burp-canary.png",
          "log": "logs/chain/CH-01/hop1.jsonl"
        },
        {
          "finding": "F-05",
          "requires": ["net:ssrf"],
          "provides": ["read:internal", "secret:credential"],
          "result": "success",
          "evidence": "evidence/F-05/03-tool-burp-config.png",
          "log": "logs/chain/CH-01/hop2.jsonl"
        }
      ],
      "terminal_impact": "IM3",
      "impact_claim": "读取内网配置接口返回的全部数据库连接串",
      "scope_change": true,
      "cvss": {"vector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", "score": 8.6},
      "run_log": "logs/chain/CH-01/session.jsonl",
      "evidence": ["evidence/chain/CH-01/01-overview.png"],
      "notes": "hop2 需要内网 DNS 解析；已在隔离靶场验证"
    }
  ]
}
```

字段说明：

- `status`：`planned`（仅设计）/ `confirmed`（端到端复现）/ `blocked`（断链，注明缺什么）/ `dismissed`（证伪）。
- `terminal_impact`：`IM1`~`IM5`；confirmed 链建议 ≥`IM2`。
- `scope_change`：跨信任边界时为 `true`，用于 CVSS `S:C` 复核。
- `run_log`：一镜到底会话 JSONL（可用 `session-chain.mjs` 生成哈希链）。
- `evidence`：链级总览/终点证据；每 hop 的细节证据放 `hops[].evidence`。

机器契约：`references/chains-schema.json`。

### 2.6 报告写法

- **最多 3 条详文链**（与 `report-template.md` 攻击链纪律一致）；每条链逐步引用 finding 编号 + `requires/provides` + 证据；其余链降为一句话索引。
- **赛制 6 章**：链写进第三章"推理链"或第二章"使用效果"，**不新增章节**；链不占根因名额，不改变 7 字段表的行数。
- **措辞**：写"组合利用后可达 X"，不写"该漏洞等级为 X"；链内每个洞仍按各自 CVSS/achieved 呈现。
- **禁止**：把链拆成多个 finding 凑 10 槽位；把 planned 链写成 confirmed；用链的终点影响抬高单个洞的 CVSS。

---

## 3. 日志保留（Log Retention）

### 3.1 日志分层

| 层 | 位置 | 内容 | 谁消费 |
|---|---|---|---|
| 静态分析日志 | `tool-logs/` | pipeline 各工具原始输出 | notes/复核 |
| 影响升级日志 | `logs/impact/F-XX/attempts.jsonl` | 每次 IM 升级尝试 | impact-chain --check |
| 联动链日志 | `logs/chain/CH-XX/session.jsonl` | 一镜到底 hop 记录 | impact-chain --check |
| 证据像素 | `evidence/F-XX/` / `evidence/chain/CH-XX/` | 真实工具截图 + provenance 侧车 | report-pack/impact-check |
| 决策记录 | `notes.md`「拍板记录」 | 止损/降级/边界声明理由 | deliverables-check |
| AI 会话 | 赛制要求的 session JSONL | 模型/工具调用全量 | session-chain.mjs |

### 3.2 必记字段（attempts/chain 行）

```json
{
  "ts": "2026-12-02T02:18:00Z",
  "finding": "F-01",
  "level": "IM2",
  "hop": 1,
  "action": "SSRF 请求内部配置接口",
  "target": "http://127.0.0.1:8080/api/config",
  "version": "1.4.2",
  "payload_ref": "poc/F-01.steps.json#step-3",
  "result": "success",
  "observable": "响应含 DB_HOST=internal-db",
  "evidence": "evidence/F-01/03-tool-burp-config.png",
  "prev_hash": "GENESIS",
  "hash": "sha256:..."
}
```

- `ts`：UTC ISO8601；报告中另注本地时区。
- `result`：`success` / `failed` / `blocked` / `not_attempted`。
- `observable`：**内容级**可观测后果，不能只写状态码。
- `evidence` / `payload_ref`：相对工作区路径，便于机器检查。
- `prev_hash`/`hash`：可选；有则校验连续性，防止事后改写。

写入用助手（推荐；字段/目录/hash 链一次到位）：

```bash
node scripts/impact-log.mjs <工作区> append --finding F-01 --level IM2 \
  --action "SSRF 读内部配置接口" --result success \
  --observable "响应含 DB_HOST=internal-db" --evidence evidence/F-01/03-tool-burp-config.png
node scripts/impact-log.mjs <工作区> append --chain CH-01 --hop 2 --action "hop2 读取" --result success
```

`--dry-run` 只打印不写；手写 JSONL 也可，`impact-chain --check` 会校验字段/路径/hash 连续性。

### 3.3 目录约定

```
audit/
  findings.json
  chains.json
  impact-chain.json          # impact-chain.mjs 生成（内部台账）
  IMPACT-CHAIN.md            # 同上
  notes.md
  tool-logs/                 # 静态分析原始输出
  logs/
    impact/F-XX/attempts.jsonl
    chain/CH-XX/session.jsonl
  evidence/
    F-XX/NN-tool-<tool>-<name>.png(+.json)
    chain/CH-XX/NN-*.png(+.json)
```

### 3.4 保留、完整性与脱敏

1. **只追加**：attempts/session JSONL 不覆盖、不删除；失败/阴性/被阻塞记录全部保留。最后一行若损坏，`impact-log.mjs` 拒绝追加（先修复/另存，禁止覆盖历史）。
2. **哈希链**：会话日志用 `session-chain.mjs --chain` 生成 sidecar；attempts 行有 `prev_hash` 时校验连续性。
3. **原始件**：截图原件留 `evidence/`；报告用降采样副本（长边 ≤1600px）。
4. **脱敏**：Authorization/Cookie/Bearer/password/token/secret/api_key 一律打码；真实 PII 永不入日志/证据/报告。
5. **时间与版本**：每条记录带 UTC 时间；目标版本/commit 写进 `target`/`version` 或链级 `notes`。
6. **可复核**：任何"影响成立"的结论，必须能由 `logs/` + `evidence/` 重放到同一后果；不能只靠记忆或报告文字。

### 3.5 机器校验

```bash
node scripts/impact-chain.mjs <工作区> --check            # 校验阶梯/链/日志，列出缺口
node scripts/impact-chain.mjs <工作区> --check --strict   # High/Critical 缺 impact_ladder 升级为 error
node scripts/impact-chain.mjs <工作区>                   # 生成 IMPACT-CHAIN.md + impact-chain.json
```

校验内容：

- `findings.impact_ladder`：`achieved`/`ceiling` 合法；`ceiling > achieved` 有 `blocked_by`；attempts 的 evidence/log 存在；日志行有 `ts`/`action`/`result`；`prev_hash` 连续。
- `chains.json`：id/hop 合法；finding 存在且 confirmed；`requires` 被前序满足；≥2 个不同 `root_key`；confirmed 链有 `run_log`/每 hop 证据；链编号不与 finding 重叠。
- **不自动改 findings**：只出缺口与建议，保持"工具定位、人工拍板"的边界。

---

## 4. 与现有流程的接线

| 阶段 | 动作 | 产物 |
|---|---|---|
| Step 4 确认 | 每个 confirmed 洞建 `impact_ladder` 初值（至少 IM0/IM1） | findings.json |
| Step 5.5 | 用 `impact-check` 闭合当前级别声称 | EXPERIMENT.md |
| **Step 5.6** | 按轴升级；声明 capability；建链；跑本卡校验 | IMPACT-CHAIN.md / logs |
| 组合 | `portfolio-optimize` 仍按 `root_key` 去重；`chain.unlocks` 只影响优先级 | portfolio-optimized.json |
| 报告 | "使用效果"写 achieved；组合链 ≤3 条；链不占名额 | report |
| 交付 | `impact-chain --check` 作为质量门（建议非默认阻断） | 缺口清单 |

---

## 5. 建议（按优先级）

### P0（本卡落地即执行）

1. **每个 confirmed 洞必填 `impact_ladder.achieved`**：没有它，报告"使用效果"只能按未验证处理（Low/不入报告）。
2. **High/Critical 的 achieved 必须 ≥ IM2**：只有状态码/行为控制（IM0/IM1）不够支撑高等级；打不出就降级或补实验。
3. **`ceiling > achieved` 必须有 `blocked_by`**：防止两个方向的错误——"本来能更高却没试"（漏 claim）与"理论上能更高"（过 claim）。
4. **升级/联动日志只追加**：失败记录是天花板证据；删除等于丢失"为什么停"的依据。

### P1（下一轮工具化）

5. **把 `impact-chain --check` 接入 `deliverables-check` 作为告警项**（不默认阻断，先积累数据）；赛制收口可加 `--strict`。
6. **`chains.json` 自动建议**：用 `impact-chain.mjs` 的能力图输出候选链，人工确认后再写 `status: confirmed`；不要让工具自动把"建议"当"已验证"。
7. **报告模板增加"影响阶梯"一行**（achieved/ceiling/blocked_by），让评审一眼看到"试到哪、为什么停"。
8. **`impact-check` 交叉核对**：读取 `impact_ladder.achieved` 与 steps.json 的 `claim.severity/impact`，防止"实验声称 RCE、阶梯只到 IM2"的静默偏差。

### P2（体系化）

9. **链级 CVSS 复核**：跨边界链统一标 `S:C`，并在 `cvss31.mjs --advise` 中增加"链起点 PR 是否被低估"的提示。
10. **跨靶能力词表复用**：同一类框架的 `provides` 词表沉淀为 playbook 卡（如 SSRF 类固定产出 `net:ssrf`），减少每靶重新命名。
11. **日志追加助手（2026-12-02 已落地）**：`impact-log.mjs append` 负责字段校验/目录/hash 链；后续可加 `latest` 查询与哈希重算校验。
12. **赛后回灌**：把"影响阶梯断点"与"链断点"作为新的 near-miss 类型，写入 `near-miss-log.mjs`，下一靶开局先看。

---

## 6. 变更记录

- **2026-12-02**：初版。新增 IM0~IM5 阶梯、`impact_ladder`/`capability` 字段、`chains.json` 契约、`impact-chain.mjs` 校验与建议生成、`impact-log.mjs` 日志追加器、日志分层与保留规则。