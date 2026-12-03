# 高分洞零遗失工作流（双重复核 · 机器门执行版）

> 目标：**已进入 findings 的高分洞，不允许被排序、名额、合并、装配任何环节静默丢掉。**
> 保证边界：发现本身是概率性的，任何流程不能保证"挖到所有洞"；但可以保证"**已确认的高分洞 100% 有明确归宿**"（计分 / 补位 / 双人签字放弃）。

---

## 〇、先看一个真实失败模式（本次 buffer 测试暴露）

F-07：CVSS 8.2（默认凭证→管理员接管），因为还没跑实验，`P_repro=0.6`，EV = 8.2×0.6×1.2 = **5.9**，在 6 簇里排第 6——只能当 buffer；如果当时 buffer=0 或候选更多，这个 8.2 就被静默淘汰了。
**EV 排序是"选槽工具"，不是"处置权"。** 高分洞的归宿必须由人签字，机器只负责逼出这个签字。

---

## 一、三层防线

| 层 | 谁执行 | 作用 | 机器门 |
|---|---|---|---|
| L1 机器门 | 脚本 | 结构/格式/公开性/概率/名额 | portfolio / novelty / cvss31 / consistency / pack |
| L2 双人复核 | 靶主 + 独立复核人 | 定级、公开性、根因独立、证据真实性 | `review{by,at,cvss_verified,evidence_verified,root_cause_verified}` |
| L3 反向审计 | 交付负责人 + 技术负责人 | 从提交物反查 findings，从 findings 反查提交物 | `high-value-guard` + consistency 反向映射 + contest-finalize |

**关键规则：任何高分洞（默认 CVSS ≥7.0）只能有三种归宿**
1. `selected`（计分槽）；
2. `buffer`（补位槽，配齐四件套含报告行）；
3. `dropped`（人工签字：`disposition{decision,reason,by,at}`，且 by ≠ 靶主）。

没有第四种状态。`high-value-guard.mjs` 对"第四种状态"直接 exit 2，`contest-finalize` 会因此停住。

---

## 二、双人复核的具体分工

| 复核项 | 第一人（R） | 第二人（A） | 冲突处理 |
|---|---|---|---|
| CVSS 定级 | 靶主按指标算 | 技术负责人独立算一遍；差值 >0.5 → 仲裁 | 以证据为准，写 metrics_note |
| 公开性 | 靶主 novelty-search 初筛 | 交付/情报复核 sources 与 published_at | 冲突由技术负责人三查 |
| 根因独立 | 靶主写 differentiation | 技术负责人核对簇（同文件/同函数/同修复点=合并） | 有争议按"合并"保守处理并可申诉 |
| 证据真实性 | 靶主录屏 + repeat-3 | 复核人**亲眼看视频**并跑一次 PoC | 不一致 → 重录/降级 |
| 报告事实 | 靶主写 | 报告统稿核对 7 字段与实测 | consistency 机器门兜底 |

> 双人复核不是"再看一眼"，而是**独立重算 + 独立重跑**；第二人必须能在 findings 里留下 review 记录，否则 `high-value-guard --strict` 会拦。

---

## 三、日常"零遗失"仪式（每靶每天 10 分钟）

```bash
node scripts/portfolio.mjs <ws>          # 重排 EV，更新 selected/buffer
node scripts/high-value-guard.mjs <ws>   # 高分洞必须全部有归宿
node scripts/cluster-radar.mjs <ws>      # 缺类情况
node scripts/candidate-priority.mjs <ws> # 下一个打哪个
```

看三件事：
1. **未归属高分洞 = 0**（否则立刻处置：补实验升 P_r、补公开性、进 buffer、或签字放弃）；
2. **在险高分洞**（novelty≠not_public 或 P_r<0.8）逐条有动作；
3. **缺类**不超过 1 类（5 簇目标）。

---

## 四、提交前反向审计（D5 必做）

**正向**：findings → 报告表 → 包内文件 → zip。
**反向**（新增机器门）：
1. 报告表每一行必须能映射回 findings（consistency 已实现反向映射，防"表里有、库里无"）；
2. 每个计分/buffer 洞必须有 PoC 文件、run.sh、录屏、报告行（consistency + pack）；
3. 每个高分洞必须在 selected/buffer/dropped 三态之一（high-value-guard）；
4. 包内每个 PoC/录屏编号必须与 findings 编号闭环（consistency 编号校验）；
5. zip 解压到干净目录再跑一次四类件检查（contest-pack round-trip）。

**红队模拟**（人工 30 分钟）：让一个人扮演评价智能体，对 5+1 条逐条找拒稿理由——非 0day？同根因？不可复现？定级夸大？找到一条就修一条。这是最便宜的"得分保险"。

---

## 五、失败模式 → 控制点对照

| 失败模式 | 后果 | 控制点 |
|---|---|---|
| 高分洞被 EV 排到第 7 位 | 丢 4~10 分 | high-value-guard（三态归宿）+ 在险清单 |
| 被误判同根因合并 | 名额塌缩 | 双人根因复核 + differentiation 字段 + 申诉材料 |
| 被误判公开而放弃 | 丢洞 | 保守三态（suspected 不自动删）+ 双人公开性复核 + 时间戳留证 |
| 实验没跑导致 P_r 低 | 排序下滑 | 在险清单强制"补实验或签字"；guard 显示 P_r |
| 报告表漏行（buffer 顶上） | 关联性失分 | 报告 6 行 + 双向一致性 + 行数对账 |
| 报告文案陈旧（计数错） | 真实性扣分 | 第一章由 report-contest 实时生成（不再读 sections） |
| PoC 跑不通 | 整包无效 | poc-lint + poc-run + 复核人重跑 |
| 视频与声称不符 | 关联性/诚信风险 | 复核人看片 + repeat-3 + sha 对账 |
| 打包漏文件/损坏 | 整包无效 | 白名单 + round-trip + 解压复验 |
| 会话链缺失/篡改 | 完整性主张落空 | 链 verify 进 pack 硬门 |

---

## 六、角色与"不可单人完成"的动作

| 动作 | 必须两人 |
|---|---|
| 高分洞签字放弃 | 靶主提议 + 技术负责人签字（disposition.by） |
| 高分洞定级 | 靶主 + 技术负责人独立计算 |
| 公开性可疑洞的最终处置 | 靶主 + 交付/情报，冲突加技术负责人 |
| 提交包最终放行 | 交付负责人 + 技术负责人（finalize 全绿 + 回执） |

---

## 七、与现有脚本的接线

| 脚本 | 新增/已具备 | 作用 |
|---|---|---|
| `high-value-guard.mjs` | 新增 | 高分洞三态归宿 + 双人复核记录门 |
| `portfolio.mjs` | 已改 | EV 排序；输出 selected/buffer/在险信息 |
| `consistency-check.mjs` | 已改 | 双向映射、计数对账、编号闭环、sha 对账 |
| `report-contest.mjs` | 已改 | 第一章实时生成（计数不陈旧）；buffer 进报告行 |
| `contest-finalize.mjs` | 已改 | portfolio 后自动跑高分门；失败即停 |
| `cluster-radar.mjs` | 新增 | 缺类红灯 |
| `candidate-priority.mjs` | 新增 | 下一小时投哪个（EV + 缺类加成） |
| `novelty-search.mjs` | 新增 | 公开性联网初筛（保守三态） |

---

## 八、一句话

**不能用"更努力"保证不丢洞，只能用"没有第四种状态"保证不丢洞**——高分洞要么计分、要么补位、要么双人签字放弃；机器每天把这句话执行一遍。