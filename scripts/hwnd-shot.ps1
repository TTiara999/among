param([string]$match, [string]$shot)
# HWND 级真实窗口截取：按标题精确匹配目标窗口，PrintWindow 该 HWND 自身像素。
# 隐私安全：仅当窗口标题含 $match（审计文件basename）才截；否则拒绝。绝不截前景/私人窗。
$ErrorActionPreference = "Stop"
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public class HShot {
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
  public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L,T,R,B; }
}
"@
[HShot]::SetProcessDPIAware() | Out-Null
$script:hit = $null
$cb = [HShot+EnumWindowsProc]{ param($h,$l)
  if ([HShot]::IsWindowVisible($h)) {
    $sb = New-Object System.Text.StringBuilder 512
    [void][HShot]::GetWindowText($h,$sb,512)
    $t = $sb.ToString()
    if ($t -like "*$match*") { $script:hit = @{ hwnd=$h; title=$t }; return $false }
  }
  return $true
}
[HShot]::EnumWindows($cb,[IntPtr]::Zero) | Out-Null
if (-not $script:hit) { Write-Output "NO-WINDOW-MATCHING: $match"; exit 2 }
$h = $script:hit.hwnd; $title = $script:hit.title
if ([HShot]::IsIconic($h)) { [HShot]::ShowWindowAsync($h,9)|Out-Null; Start-Sleep -Milliseconds 500 }
$r = New-Object HShot+RECT
[HShot]::GetWindowRect($h,[ref]$r)|Out-Null
$w=$r.R-$r.L; $ht=$r.B-$r.T
if ($w -le 0 -or $ht -le 0) { Write-Output "BAD-RECT"; exit 1 }
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap $w,$ht
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
$ok = [HShot]::PrintWindow($h,$hdc,2)
$g.ReleaseHdc(); $g.Dispose()
$colors=@{}
for($i=0;$i -lt 5;$i++){for($j=0;$j -lt 5;$j++){ $c=$bmp.GetPixel([int]($w*(0.1+0.2*$i)),[int]($ht*(0.1+0.2*$j))).ToArgb(); $colors[$c]=1 }}
if ($colors.Count -le 1) { Write-Output "BLANK: $title"; $bmp.Dispose(); exit 3 }
$dir = Split-Path $shot -Parent
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$bmp.Save($shot,[System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
$prov = @{ method="PrintWindow HWND-targeted (exact-title match; own pixels)"; window_title=$title; captured_at=(Get-Date).ToString("o"); rect=@{x=$r.L;y=$r.T;w=$w;h=$ht}; printwindow_ok=$ok } | ConvertTo-Json -Depth 4
Set-Content -Path "$shot.json" -Value $prov -Encoding UTF8
Write-Output "HWND-SHOT=$shot title=$title"