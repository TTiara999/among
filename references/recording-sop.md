# 验证录屏 SOP（赛制 · 自动录制 + 一镜到底）

> 赛制要求：完整录制从靶标初始状态到漏洞触发成功的全过程；画面须清晰展示靶标地址、版本信息及利用效果；MP4，≤500MB。
> 录屏是"整包无效"三项之一，也是唯一能证明"利用效果"的载体。**确认即录屏**，不要赛后再补。

---

## 一、一条命令录一个洞（推荐）

```bash
# 1) 生成待录队列（按 CVSS 降序，给出可直接跑的命令）
node scripts/record-plan.mjs audit-赛题1 \
  --package 成果根目录 \
  --target-url http://127.0.0.1:8080 \
  --version "1.2.3"

# 2) 按队列逐条录（录制中按 Enter 停止；到 --duration 自动停）
node scripts/record-video.mjs audit-赛题1 \
  --finding F-01 \
  --package 成果根目录 \
  --out 成果根目录/赛题1/验证录屏/漏洞1.mp4 \
  --target-url http://127.0.0.1:8080 \
  --version "1.2.3" \
  --duration 180 \
  --region 0,0,1920,1080
```

`record-video.mjs` 自动完成四件事：

1. **叠加靶标信息**：画面左上角烧录 `Finding / Target / Version / Time`，满足"展示地址与版本"；
2. **限时防跑飞**：到 `--duration` 自动停止；
3. **录完即校验**：调 `video-check` 检查 MP4 签名、大小、时长、分辨率；
4. **回写 findings**：校验通过后写 `video.path / sha256 / duration / recorded_at`，后续 `consistency-check` 直接可用。

> 仍建议开场 3 秒在终端跑一次 `node scripts/show-target.mjs <url> --version 1.2.3`，让"地址+版本"在画面里出现两次（overlay + 终端），避免评审争议。

---

## 二、录制前 30 秒检查（含两道机器门）

- `record-video` 已内置：**公开性门**（suspected_public 拒录；unknown 需 `--force`）与**版本门**（`--version` 与 method.json 不一致需 `--force-version`）；无 `--region` 需 `--allow-fullscreen`。



- [ ] 靶标已从**初始状态**启动（重启/快照恢复），无残留 payload
- [ ] PoC 已 `--repeat 3` 稳定复现
- [ ] 实验窗口已摆好：终端（字号 ≥14）+ 浏览器 + 效果窗口，全部落在 `--region` 内
- [ ] 关闭私人窗口/通知；`--region` 只框实验区域（避免录到隐私内容）
- [ ] 磁盘 ≥2GB
- [ ] 视频保存到 `赛题N/验证录屏/漏洞N.mp4`，与 `PoC/PoCN/pocN.py|sh` 编号一致

---

## 三、录制脚本（一镜到底）

1. 跑 `record-video`，看到 `recording` 提示；
2. 切到实验窗口，先展示攻击前状态（未登录/低权限、目标文件不存在、配置正常）；
3. 完整执行 PoC，保留命令与回显；
4. 停留 5 秒展示实害：命令回显、文件内容、canary 回调、他人数据、admin 页面；
5. 切回终端按 **Enter** 停止；
6. 看脚本输出：`✓ 视频校验通过` + `✓ 已回写 findings.json`。

> 失败就恢复快照/重启靶标，重开一镜；不要接在旧视频后面。

---

## 四、纪律

| 必须 | 禁止 |
|---|---|
| 一镜到底，从初始状态开始 | 剪辑、拼接、加速、跳切 |
| 画面含靶标地址与版本（overlay + 终端） | 只录结果、不录过程 |
| 真实工具/真实靶标画面 | 合成图、终端风格渲染图、AI 生图 |
| 文件名 `漏洞N.mp4` 与 PoC 编号一致 | 一个视频塞多个洞 |
| 失败后恢复初始状态再重录 | 在已污染环境上继续录 |

---

## 五、批量录制（省时间）

- **同一靶集中录**：一次环境会话录完该靶 5~7 条，减少起停靶开销；
- **按队列录**：`record-plan.mjs` 已按 CVSS 降序排好，先录高分洞；
- **只录确认洞**：`candidate/parked` 不录；公开性门未过不录；
- **录完即回写**：不要等最后统一登记，避免漏链。

预计耗时：熟练后 **3~5 分钟/洞**（含起靶、录制、校验）；25 洞约 1.5~2 小时。

---

## 六、手动 fallback（ffmpeg 不可用时）

| 工具 | 参数 |
|---|---|
| OBS Studio | MP4 / H.264 / 1280×720 / 30fps / 码率 1~2Mbps；场景只含实验窗口 |
| Windows Game Bar | `Win+G` → 录制；录完用 `video-check` 校验 |
| PowerPoint 录屏 | 仅应急；画质与可解析性较差 |

手动录完仍要跑：

```bash
node scripts/video-check.mjs 赛题1/验证录屏/漏洞1.mp4
node scripts/video-check.mjs --dir 赛题1/验证录屏
```

---

## 七、ffmpeg 安装（当前机器未装）

- Windows：下载 ffmpeg 便携版解压到 `D:\among-skills\ffmpeg\bin\`，把该目录加入 PATH；或设置 `FFMPEG` / `FFPROBE` 环境变量。
- 校验：`ffmpeg -version`、`ffprobe -version`。
- `record-video` / `video-check` 会自动在 PATH、`D:/among-skills/ffmpeg/bin/`、`C:/ffmpeg/bin/` 查找；也可 `--ffmpeg <path>` / `--ffprobe <path>` 指定。
- 没有 ffmpeg 时：`record-video --dry-run` 可查看将执行的命令；手动录制后用 `video-check` 只做大小/签名检查并给出警告。
- **零管理员权限的临时方案**：`python -m pip install --target <临时目录> imageio-ffmpeg`，把 `FFMPEG` 指向 `<临时目录>/imageio_ffmpeg/binaries/ffmpeg-*.exe`；该包不含 ffprobe，但 `video-check` 会自动退化为 `ffmpeg -i` 解析时长/分辨率。

---

## 八、常见问题

| 现象 | 处理 |
|---|---|
| 文件超过 500MB | 降 `--region` 分辨率、`--duration` 压到 PoC 实际时长+30s；仍超则降 fps 到 24 |
| overlay 中文变方框 | 换 `C:/Windows/Fonts/simhei.ttf` 或 `--no-overlay`，改用终端 `show-target` |
| 录制中想放弃 | 按 Enter 停止后删文件重录；不要保留失败片段 |
| 录不到浏览器 | `--region` 覆盖浏览器窗口；或不用 region 录全屏（先关私人窗口） |
| 视频无声音 | 赛制未要求音轨；有讲解更好，无也不阻断 |
| 版本信息在页面里 | 开场 `show-target --version` 或 overlay 已包含 |