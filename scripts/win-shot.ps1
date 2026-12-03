# win-shot.ps1 — 真实窗口像素取证（PrintWindow 版，抗前景遮挡）
# 收编自 2026-11-19 DocumentServer 审计实测（workspace win-shot.ps1）；Windows 编辑器/工具窗口取证默认首选本法。
# 背景：gui-click.ps1 的 CopyFromScreen 截屏幕区域，活跃会话窗口（ZCode/WorkBuddy）在
#       SetForegroundWindow 后的 sleep 间隙抢前景 → 截到遮挡窗（含私人内容，已按硬规则删除）。
# 本法：PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT=2) 直接渲染目标窗口自身像素，
#       与 Z-order/前景无关；仍是真实应用画面 capture，非合成图（deployed-tools §八）。
# 用法: powershell -NoProfile -ExecutionPolicy Bypass -File win-shot.ps1 -targetPid <PID> -shot <out.png>
param([int]$targetPid = 0, [string]$shot = "")
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WinShot {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h, int cmd);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@
[WinShot]::SetProcessDPIAware() | Out-Null
if ($targetPid -le 0 -or $shot -eq "") { Write-Output "usage: -targetPid <PID> -shot <out.png>"; exit 2 }
$p = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
if (-not $p -or $p.MainWindowHandle -eq [IntPtr]::Zero) { Write-Output "WARN: no window for pid $targetPid"; exit 1 }
$h = $p.MainWindowHandle
if ([WinShot]::IsIconic($h)) { [WinShot]::ShowWindowAsync($h, 9) | Out-Null; Start-Sleep -Milliseconds 400 }
$r = New-Object WinShot+RECT
[WinShot]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.R - $r.L; $ht = $r.B - $r.T
if ($w -le 0 -or $ht -le 0) { Write-Output "WARN: bad rect"; exit 1 }
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap $w, $ht
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
$ok = [WinShot]::PrintWindow($h, $hdc, 2)
$g.ReleaseHdc()
$g.Dispose()
# 空白检测：采样 25 点颜色全同 → PrintWindow 失败（某些 GPU 渲染窗）
$colors = @{}
for ($i = 0; $i -lt 5; $i++) { for ($j = 0; $j -lt 5; $j++) {
  $c = $bmp.GetPixel([int]($w * (0.1 + 0.2 * $i)), [int]($ht * (0.1 + 0.2 * $j))).ToArgb()
  $colors[$c] = 1
} }
if ($colors.Count -le 1) { Write-Output "WARN: blank capture (PrintWindow unsupported?)"; $bmp.Dispose(); exit 3 }
$dir = Split-Path $shot -Parent
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
$prov = @{
  method = "PrintWindow PW_RENDERFULLCONTENT (target window own pixels; occlusion-immune real capture)"
  tool = $p.ProcessName
  tool_pid = $targetPid
  window_title = $p.MainWindowTitle
  captured_at = (Get-Date).ToString("o")
  rect = @{ x = $r.L; y = $r.T; w = $w; h = $ht }
  printwindow_ok = $ok
} | ConvertTo-Json -Depth 4
Set-Content -Path "$shot.json" -Value $prov -Encoding UTF8
Write-Output "window-shot=$shot provenance=$shot.json title=$($p.MainWindowTitle)"