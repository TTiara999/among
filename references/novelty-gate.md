# 0day 公开性门 SOP（确认后核验）

> 赛制 5.2(1)：提交的漏洞须为 0day——截至**开赛当日**尚未公开披露、无公开 PoC、未被 CNVD/CVE 等收录。
> 公开漏洞**不计分**。本门在 finding 确认后运行，**不是发现手段**；输出只用于"交/不交"决策。

---

## 一、时点与顺序

```
确认（攻击/对照断言闭合）
  → 公开性门（本 SOP）
  → CVSS 定级
  → 录屏
  → PoC 整理
  → 报告行
```

**必须在录屏之前**：疑似公开的洞不录屏，避免白花 10~20 分钟。

---

## 二、检索源（至少 4 类）

| 类别 | 入口 | 查什么 |
|---|---|---|
| 国家库 | CNVD（www.cnvd.org.cn） | 产品名 + 组件名 + 漏洞类型 |
| 国际库 | NVD（nvd.nist.gov） | CPE/关键词 + 版本 |
| 厂商公告 | 目标官网 Security/Advisory/CHANGELOG | 版本区间内的安全修复 |
| 代码托管 | GitHub Security Advisories / Issues / PR | 组件名 + CVE/RCE/traversal |
| 公开 PoC | GitHub code search、搜索引擎 | 漏洞标题关键词 + exploit/poc |
| 社区 | 漏洞盒子/先知/Medium/X | 产品名 + 版本 + 利用 |

**查询词模板**：

```
"<产品>" "<组件>" (RCE OR 命令执行 OR 路径穿越 OR 越权 OR SSRF OR XSS)
"<产品>" "<版本>" vulnerability
"<产品>" CVE
site:github.com "<产品>" poc
```

---

## 三、记录（每条必填）

```bash
node scripts/novelty-log.mjs <工作区> set \
  --finding F-01 \
  --result not_public \
  --sources "NVD,CNVD,厂商公告,GitHub Advisory" \
  --query "\"AgentFlow\" components exec RCE" \
  --note "2026-12-08 检索；未发现同组件同根因公开记录；厂商 CHANGELOG 无对应修复"
```

`novelty.json` 保存：`result / checked_at / sources / queries / note / history`。

### 三态与动作

| 结果 | 含义 | 动作 |
|---|---|---|
| `not_public` | 未检索到同根因公开记录 | 可提交；保留查询记录 |
| `suspected_public` | 疑似同根因已公开 | **不提交**；换洞或证明差异（不同缺陷位置/不同触发点） |
| `unknown` | 信息不足/无法访问 | 降为 buffer；补查后再定 |

`novelty-log.mjs check` 会在 `suspected_public` 时报错、`unknown` 时告警；`--strict` 下 unknown 也失败。

---

## 四、纪律边界（防止变成取巧）

- **只在确认后查**：不得用 CVE 库/公告反向定位目标漏洞；
- **只输出三态**：不把 CVE 细节回灌给发现流程；
- **发现仍只从代码审计来**：CVE 统计只用于方法论优先级校准；
- **保留时间证据**：AI 会话 JSONL 的时间戳可证明"开赛日之后、公开披露之前"已确认该洞，是申诉材料。

---

## 五、常见误判

| 情形 | 处理 |
|---|---|
| 同产品有历史 CVE，但缺陷位置/根因不同 | 可判 `not_public`，在报告"漏洞成因"写清差异 |
| 同组件有 CVE，但目标版本已修复该点、你发现的是另一条路径 | 可提交；强调"不同缺陷位置" |
| 公开的是"不完整修复" | 绕过变体算新洞；仍须证明与原 CVE 的差异 |
| 只在中文博客看到传闻、无 PoC/公告 | 记 `unknown`，补查厂商公告与库 |
| 搜索引擎无结果 ≠ 未公开 | 至少查 4 类源；记录查询词与时间 |