# gui-click.ps1 — among GUI 自动化安全模板（2026-11-18 改进 P0 · 源自 TiddlyWiki5 审计盲点击三连坑）
# 用法: powershell -NoProfile -ExecutionPolicy Bypass -File gui-click.ps1 -x 250 -y 55 -TargetPid 28632 [-shot out.png] [-clip "x,y,w,h"] [-NoClick]
#   -NoClick: 证据截图模式——只置前目标窗口+截屏，不点击（用于 Burp/编辑器等真实工具画面取证，2026-11-19）
#   -shot 会同时写 provenance 侧车 <shot>.json（工具PID/窗口标题/时间/捕获区域），证明截图来自真实屏幕画面
# 安全协议（硬规则）:
#   1 DPI 感知：坐标=物理像素，与当次截屏实测一致（勿用 DPI-unaware 虚拟坐标）
#   2 点击前按 PID 句柄置前目标窗口（防通知弹窗抢焦点落错窗）
#   3 截屏默认 clip 到目标窗口区域而非全屏；用户活跃桌面上全屏截屏先审后存
#   4 隐私硬规则：误涉用户私人内容（聊天/邮件等）立即删除该截图，永不入交付物/报告
#   5 坐标以当次截屏实测为准；窗口最大化/移动后旧坐标作废
#   6 证据真实性：本工具只做真实屏幕 capture（CopyFromScreen）；严禁用合成/自生成图充当证据（deployed-tools §八）
param([int]$x, [int]$y, [int]$targetPid = 0, [string]$shot = "", [string]$clip = "", [switch]$NoClick)
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Gui {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  public const uint LEFTDOWN = 0x0002, LEFTUP = 0x0004;
  public static void Click(int x, int y) {
    SetCursorPos(x, y); System.Threading.Thread.Sleep(150);
    mouse_event(LEFTDOWN, 0, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(80);
    mouse_event(LEFTUP, 0, 0, 0, UIntPtr.Zero);
  }
}
"@
[Gui]::SetProcessDPIAware() | Out-Null
$h = [IntPtr]::Zero
if ($targetPid -gt 0) {
  $p = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
  if ($p) { $h = $p.MainWindowHandle }
}
if ($h -eq [IntPtr]::Zero) {
  $p = Get-Process | Where-Object { $_.MainWindowTitle -ne "" } | Select-Object -First 0
  Write-Output "WARN: 未获得目标窗口句柄，放弃点击（防落错窗）"; exit 1
}
[Gui]::ShowWindowAsync($h, 3) | Out-Null   # SW_MAXIMIZE（如需保持原状改 9=SW_RESTORE）
Start-Sleep -Milliseconds 400
[Gui]::SetForegroundWindow($h) | Out-Null
Start-Sleep -Milliseconds 500
if (-not $NoClick) {
  [Gui]::Click($x, $y)
  Start-Sleep -Milliseconds 900
}
if ($shot -ne "") {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  if ($clip -ne "") {
    $c = $clip.Split(","); $rx = [int]$c[0]; $ry = [int]$c[1]; $rw = [int]$c[2]; $rh = [int]$c[3]
  } else {
    $r = New-Object Gui+RECT
    [Gui]::GetWindowRect($h, [ref]$r) | Out-Null
    $rx = $r.L; $ry = $r.T; $rw = $r.R - $r.L; $rh = $r.B - $r.T
  }
  $bmp = New-Object System.Drawing.Bitmap $rw, $rh
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($rx, $ry, 0, 0, (New-Object System.Drawing.Size($rw, $rh)))
  $bmp.Save($shot)
  $g.Dispose(); $bmp.Dispose()
  # provenance 侧车：证明截图来自真实屏幕画面（工具/窗口/时间/区域），供 report-pack 核验
  $title = (Get-Process -Id $targetPid -ErrorAction SilentlyContinue).MainWindowTitle
  $prov = [ordered]@{
    source = "real-screen-capture"
    tool_pid = $targetPid
    window_title = $title
    captured_at = (Get-Date).ToString("o")
    region = @{ x = $rx; y = $ry; w = $rw; h = $rh }
    mode = $(if ($NoClick) { "screenshot-only" } else { "click($x,$y)+screenshot" })
    image = (Split-Path $shot -Leaf)
  }
  ($prov | ConvertTo-Json -Depth 4) | Set-Content -Path "$shot.json" -Encoding UTF8
  if ($NoClick) { Write-Output "screenshot-only window-clip-shot=$shot provenance=$shot.json" }
  else { Write-Output "clicked($x,$y) window-clip-shot=$shot provenance=$shot.json" }
} else {
  if ($NoClick) { Write-Output "screenshot-only (no -shot, nothing captured)" }
  else { Write-Output "clicked($x,$y)" }
}