# Uses the window of the installed program the way a person (or a screen
# reader) does: through UI Automation, with the real WebView2, the real
# service and Windows' own file dialogs. Pictures go to $Shots. It needs the first
# start of the program and leaves it closed.
param([string]$Exe = "$env:ProgramFiles\Green Ping Client\GreenPingClient.exe", [string]$Shots = "shots")
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\uia.ps1"

"screen: $([System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea)"
$app = Start-Process $Exe -PassThru
Open-Window $app

"first start"
Find $T::Button "شروع" | Out-Null
Start-Sleep 1
Shot "1-welcome"
$r = New-Object Win+Rect
[Win]::GetWindowRect($window, [ref]$r) | Out-Null
$area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
"window: $($r.L),$($r.T) to $($r.R),$($r.B)"
if ($r.L -lt $area.Left -or $r.T -lt $area.Top -or $r.R -gt $area.Right -or $r.B -gt $area.Bottom) { throw "the window does not fit on the screen" }
Press (Find $T::Button "شروع")
Find $T::Button "اولین کانفیگ را اضافه کنید" | Out-Null
Start-Sleep 1
Shot "2-home"

Step "add a config by pasting it" {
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
}

Step "save a backup with Windows' save dialog" {
  Press (Find $T::Button "پشتیبان‌گیری")
  Choose-File $null "4-save"
  $zip = Wait-For "the backup file" {
    Get-ChildItem ([Environment]::GetFolderPath("MyDocuments")) -Filter "green-ping-backup-*.zip" | Where-Object Length -gt 200
  }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $z = [System.IO.Compression.ZipFile]::OpenRead($zip.FullName)
  "in $($zip.Name): $($z.Entries.FullName -join ', ')"
  if (@($z.Entries | Where-Object Name -like "*.conf").Count -ne 1) { throw "the backup lacks the config" }
  $z.Dispose()
}

Step "choose a program with Windows' open dialog" {
  Press (Find $T::Button "تفکیک ترافیک")
  Press (Find $T::TabItem "فقط انتخاب‌شده‌ها")
  Press (Find $T::Button "انتخاب برنامه‌ها")
  Press (Find $T::TabItem "نصب‌شده")
  Wait-For "the list of programs" { @(All $root $T::Text | Where-Object { $_.Current.Name -like "*.exe" }).Count -ge 3 } | Out-Null
  Shot "5-programs"
  Press (Find $T::Button "انتخاب فایل")
  Choose-File "$env:SystemRoot\System32\curl.exe" "5-open"
  See "curl"
  Shot "6-chosen"
  Press (Find $T::TabItem "همه برنامه‌ها")
}

Step "start with Windows" {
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
}

Step "delete the config" {
  Press (Find $T::Button "کانفیگ‌ها")
  Press (Find $T::Button "گزینه‌ها")
  Press (Find $T::MenuItem "حذف")
  Press (Find $T::Button "باشه")
  Wait-For "the config to go away" { -not (All $root $T::Text | Where-Object { $_.Current.Name -like "*192.0.2.10*" }) } | Out-Null
}

Step "close to the tray, and open again" {
  Press (Find $T::Button "بستن (در کنار ساعت می‌ماند)")
  Wait-For "the window to hide" { -not [Win]::IsWindowVisible($window) } | Out-Null
  Start-Process $Exe
  Wait-For "the window to come back" { [Win]::IsWindowVisible($window) } | Out-Null
  [Win]::PostMessage($window, 0x10, 0, 0) | Out-Null # Alt+F4
  Wait-For "the window to hide again" { -not [Win]::IsWindowVisible($window) } | Out-Null
  Wait-For "the second program to end (the service and one window stay)" { @(Get-Process GreenPingClient).Count -eq 2 } | Out-Null
  if ($app.HasExited) { throw "closing the window ended the program" }
}

Step "start hidden, as with Windows" {
  Stop-Process -Id $app.Id
  $app.WaitForExit(5000) | Out-Null
  $script:app = Start-Process $Exe -ArgumentList "/minimized" -PassThru
  Start-Sleep 6
  $app.Refresh()
  if ($app.HasExited) { throw "the hidden program ended with code $($app.ExitCode)" }
  if ($app.MainWindowHandle -ne 0) { throw "/minimized shows a window" }
  Start-Process $Exe
  Wait-For "the hidden window to open" { $app.Refresh(); $app.MainWindowHandle -ne 0 } | Out-Null
  $script:root = $A::FromHandle($app.MainWindowHandle)
  See "وصل نیست"
  Shot "8-again"
  Stop-Process -Id $app.Id
}

if ($failed) { throw "failed: $($failed -join ', ')" }
