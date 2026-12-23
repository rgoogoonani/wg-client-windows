# Updates the installed program from inside, the way a person does: look for
# a new version, read what is new, press "download and install". A small
# server (tools/devreleases) stands in for GitHub: this computer trusts its
# certificate and finds github.com there while the script runs. $Next is the
# folder with the setup of $Version.
param([string]$Next, [string]$Version, [string]$Server, [string]$Exe = "$env:ProgramFiles\Green Ping Client\GreenPingClient.exe", [string]$Shots = "shots")
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\uia.ps1"

function Installed { (& $Exe /version | Out-String).Trim() }
function Service { (Get-Service GreenPingClient).Status -eq "Running" }

$Next = (Resolve-Path $Next).Path
$Server = (Resolve-Path $Server).Path
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$before = Get-Content $hosts -Raw
$cert = $null
$log = "$Shots\releases.log"
$github = Start-Process $Server -ArgumentList "-listen 127.0.0.1:443 -ca $Shots\ca.crt -dir `"$Next`" -version $Version -rate 4000 -cut" -RedirectStandardError $log -WindowStyle Hidden -PassThru
try {
  Wait-For "the server that stands in for GitHub" { if ($github.HasExited) { Get-Content $log | Out-Host }; Test-Path "$Shots\ca.crt" } | Out-Null
  $cert = Import-Certificate "$Shots\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
  Add-Content $hosts "`r`n127.0.0.1 api.github.com github.com"
  Clear-DnsClientCache

  "installed: $(Installed)"
  $app = Start-Process $Exe -PassThru
  Open-Window $app
  Press (Find $T::Button "تنظیمات")
  Press (Find $T::Button "بررسی آپدیت")
  Find $T::Button "دانلود و نصب" | Out-Null
  Shot "9-update-settings"
  Press (Find $T::Button "خانه")
  Press (Find $T::Button "تازه‌ها")
  Find $T::Button "بستن" | Out-Null
  Shot "9-update-news"
  Press (Find $T::Button "بستن")
  Press (Find $T::Button "دانلود و نصب")
  Find $T::Button "انصراف" | Out-Null
  Shot "9-update-download"
  for ($i = 0; $i -lt 300 -and -not $app.HasExited; $i++) {
    Start-Sleep -Milliseconds 200
    if ($i % 5 -eq 0) { Shot "9-update-setup" }
  }
  if (-not $app.HasExited) { throw "the setup did not close the program" }
  Shot "9-update-setup"
  Wait-For "the new version" { (Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\GreenPingClient").DisplayVersion -eq $Version } 90 | Out-Null
  Wait-For "the setup to end" { -not (Get-Process "Green-Ping-Client-*") } 90 | Out-Null
  "installed: $(Installed)"
  if ((Installed) -notlike "*$Version") { throw "wrong version" }
  Wait-For "the service" { Service } | Out-Null
  $app = Wait-For "the program to open again" { Get-Process GreenPingClient | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1 } 30
  Open-Window $app
  Press (Find $T::Button "تنظیمات")
  Press (Find $T::Button "بررسی آپدیت")
  See "آخرین نسخه را دارید"
  Shot "9-updated"
  Stop-Process -Id $app.Id
} catch {
  Shot "failed-update"
  Get-Process GreenPingClient, "Green-Ping-Client-*" -ErrorAction SilentlyContinue | Format-Table Id, Name, MainWindowTitle, StartTime | Out-Host
  Get-ChildItem "$env:LOCALAPPDATA\Green Ping Client" -Recurse -ErrorAction SilentlyContinue | Out-Host
  throw
} finally {
  Set-Content $hosts $before -NoNewline
  if ($cert) { Remove-Item "Cert:\LocalMachine\Root\$($cert.Thumbprint)" }
  if (-not $github.HasExited) { Stop-Process -Id $github.Id }
  Get-Content $log | Out-Host
}
