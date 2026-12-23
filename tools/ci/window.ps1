# Uses the window of the installed program the way a person (or a screen
# reader) does: through UI Automation, with the real WebView2, the real
# service and Windows' own file dialogs. Pictures go to $Shots. It needs the first
# start of the program and leaves it closed.
param([string]$Exe = "$env:ProgramFiles\Green Ping Client\GreenPingClient.exe", [string]$Shots = "shots")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
}
"@
New-Item -ItemType Directory -Force $Shots | Out-Null
$Shots = (Resolve-Path $Shots).Path
$A = [System.Windows.Automation.AutomationElement]
$T = [System.Windows.Automation.ControlType]
$inside = [System.Windows.Automation.TreeScope]::Descendants

function Shot($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
  $bmp.Save("$Shots\$name.png")
  $g.Dispose(); $bmp.Dispose()
}
function Wait-For($what, [scriptblock]$cond, $seconds = 20) {
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end) {
    try { $r = & $cond } catch { $r = $null } # the page is being redrawn
    if ($r) { return $r }
    Start-Sleep -Milliseconds 200
  }
  Shot "failed"
  $names = $root.FindAll($inside, [System.Windows.Automation.Condition]::TrueCondition) |
    ForEach-Object { "$($_.Current.ControlType.ProgrammaticName -replace 'ControlType.', '') '$($_.Current.Name)'" }
  $names | Select-Object -First 150 | Out-Host
  throw "not seen: $what"
}
function All($from, $type) {
  $from.FindAll($inside, (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $type)))
}
function Find($type, $name, $from = $root) {
  Wait-For "$($type.ProgrammaticName) '$name'" { All $from $type | Where-Object { $_.Current.Name -eq $name -and $_.Current.IsEnabled } | Select-Object -First 1 }
}
function See($text) {
  Wait-For "'$text'" { All $root $T::Text | Where-Object { $_.Current.Name -like "*$text*" } | Select-Object -First 1 } | Out-Null
}
function Press($e) {
  $p = $null
  if ($e.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$p)) { $p.Expand() }
  elseif ($e.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$p)) { $p.Toggle() }
  else { $e.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select() }
}
function Type-In($e, $text) { $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($text) }
# Dialog waits for one of Windows' own dialogs of the program.
function Dialog {
  Wait-For "a dialog of Windows" {
    $mine = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $app.Id)
    $class = New-Object System.Windows.Automation.PropertyCondition($A::ClassNameProperty, "#32770")
    $both = New-Object System.Windows.Automation.AndCondition($mine, $class)
    $root.FindFirst($inside, $both) ?? $A::RootElement.FindFirst([System.Windows.Automation.TreeScope]::Children, $both)
  }
}
function ById($from, $id, $type) {
  Wait-For "dialog item $id" {
    $from.FindFirst($inside, (New-Object System.Windows.Automation.AndCondition(
      (New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, $id)),
      (New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty, $type)))))
  }
}

"screen: $([System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea)"
$app = Start-Process $Exe -PassThru
$root = $null
for ($i = 0; $i -lt 150 -and $app.MainWindowHandle -eq 0; $i++) {
  if ($app.HasExited) { throw "the program ended with code $($app.ExitCode)" }
  Start-Sleep -Milliseconds 200
  $app.Refresh()
}
$window = $app.MainWindowHandle
if ($window -eq 0) { Shot "failed"; throw "no window" }
$root = $A::FromHandle($window)

"first start"
Find $T::Button "شروع" | Out-Null
Shot "1-welcome"
$r = New-Object Win+Rect
[Win]::GetWindowRect($window, [ref]$r) | Out-Null
$area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
"window: $($r.L),$($r.T) to $($r.R),$($r.B)"
if ($r.L -lt $area.Left -or $r.T -lt $area.Top -or $r.R -gt $area.Right -or $r.B -gt $area.Bottom) { throw "the window does not fit on the screen" }
Press (Find $T::Button "شروع")
See "وصل نیست"
Shot "2-home"

"add a config by pasting it"
Press (Find $T::Button "کانفیگ‌ها")
Press (Find $T::Button "افزودن کانفیگ")
$box = Wait-For "the text box" { All $root $T::Edit | Where-Object { $_.Current.Name -like "*Interface*" } | Select-Object -First 1 }
Type-In $box @"
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.2/32

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.10:51820
"@
Press (Find $T::Button "افزودن")
See "192.0.2.10"
Shot "3-configs"

"save a backup with Windows' save dialog"
$zip = "$Shots\backup.zip"
Press (Find $T::Button "پشتیبان‌گیری")
$dlg = Dialog
Shot "4-save"
Type-In (ById $dlg "1001" $T::Edit) $zip
Press (ById $dlg "1" $T::Button)
Wait-For "the backup file" { (Test-Path $zip) -and (Get-Item $zip).Length -gt 200 } | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [System.IO.Compression.ZipFile]::OpenRead($zip)
"backup: $($z.Entries.FullName -join ', ')"
if (@($z.Entries | Where-Object Name -like "*.conf").Count -ne 1) { throw "the backup lacks the config" }
$z.Dispose()

"choose a program with Windows' open dialog"
Press (Find $T::Button "برنامه‌ها")
Press (Find $T::TabItem "فقط انتخاب‌شده‌ها")
Press (Find $T::Button "انتخاب برنامه‌ها")
Press (Find $T::TabItem "نصب‌شده")
Wait-For "the list of programs" { @(All $root $T::Text | Where-Object { $_.Current.Name -like "*.exe" }).Count -ge 3 } | Out-Null
Shot "5-programs"
Press (Find $T::Button "انتخاب فایل")
$dlg = Dialog
Type-In (ById $dlg "1148" $T::Edit) "$env:SystemRoot\System32\curl.exe"
Press (ById $dlg "1" $T::Button)
See "curl"
Shot "6-chosen"
Press (Find $T::TabItem "همه برنامه‌ها")

"start with Windows"
$run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Press (Find $T::Button "تنظیمات")
$switch = Find $T::Button "اجرا همراه ویندوز"
Shot "7-settings"
Press $switch
$cmd = Wait-For "the start-up entry" { (Get-ItemProperty $run).GreenPingClient }
"starts with: $cmd"
if ($cmd -notlike "*GreenPingClient.exe*/minimized*") { throw "wrong start-up entry" }
Press (Find $T::Button "اجرا همراه ویندوز")
Wait-For "the start-up entry to go away" { -not (Get-ItemProperty $run).GreenPingClient } | Out-Null

"delete the config"
Press (Find $T::Button "کانفیگ‌ها")
Press (Find $T::Button "گزینه‌ها")
Press (Find $T::MenuItem "حذف")
Press (Find $T::Button "باشه")
Wait-For "the config to go away" { -not (All $root $T::Text | Where-Object { $_.Current.Name -like "*192.0.2.10*" }) } | Out-Null

"close to the tray, and open again"
Press (Find $T::Button "بستن (در کنار ساعت می‌ماند)")
Wait-For "the window to hide" { -not [Win]::IsWindowVisible($window) } | Out-Null
Start-Process $Exe
Wait-For "the window to come back" { [Win]::IsWindowVisible($window) } | Out-Null
[Win]::PostMessage($window, 0x10, 0, 0) | Out-Null # Alt+F4
Wait-For "the window to hide again" { -not [Win]::IsWindowVisible($window) } | Out-Null
Wait-For "the second program to end (the service and one window stay)" { @(Get-Process GreenPingClient).Count -eq 2 } | Out-Null
if ($app.HasExited) { throw "closing the window ended the program" }

"start hidden, as with Windows"
Stop-Process -Id $app.Id
$app.WaitForExit(5000) | Out-Null
$app = Start-Process $Exe -ArgumentList "/minimized" -PassThru
Start-Sleep 6
$app.Refresh()
if ($app.HasExited) { throw "the hidden program ended with code $($app.ExitCode)" }
if ($app.MainWindowHandle -ne 0) { Shot "failed"; throw "/minimized shows a window" }
Start-Process $Exe
Wait-For "the hidden window to open" { $app.Refresh(); $app.MainWindowHandle -ne 0 } | Out-Null
$root = $A::FromHandle($app.MainWindowHandle)
See "وصل نیست"
Shot "8-again"
Stop-Process -Id $app.Id
"done"
