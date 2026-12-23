# What window.ps1 and update.ps1 share: finding and pressing things in the
# window of the program through UI Automation. Dot-source it with $Shots, the
# folder for pictures, set.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, string l);
  [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr h, int id);
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int max);
  delegate bool Each(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Each f, IntPtr l);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  // ChooseFile types a name (null: leaves the one there) into one of
  // Windows' file dialogs and presses its Save or Open button. It says
  // whether it found both.
  public static bool ChooseFile(IntPtr dialog, string path) {
    IntPtr edit = IntPtr.Zero, button = GetDlgItem(dialog, 1);
    EnumChildWindows(dialog, (h, l) => {
      var name = new StringBuilder(64);
      GetClassName(h, name, 64);
      int id = GetDlgCtrlID(h);
      if (name.ToString() == "Edit" && (id == 1001 || id == 1148)) edit = h;
      return edit == IntPtr.Zero;
    }, IntPtr.Zero);
    if (edit == IntPtr.Zero || button == IntPtr.Zero) return false;
    if (path != null) {
      SendMessage(edit, 0xB1, IntPtr.Zero, new IntPtr(-1));  // EM_SETSEL: everything
      SendMessage(edit, 0xC2, new IntPtr(1), path);          // EM_REPLACESEL: like typing
      System.Threading.Thread.Sleep(500);
    }
    PostMessage(button, 0xF5, IntPtr.Zero, IntPtr.Zero);  // BM_CLICK
    return true;
  }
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
  try {
    $names = $root.FindAll($inside, [System.Windows.Automation.Condition]::TrueCondition) |
      ForEach-Object { "$($_.Current.ControlType.ProgrammaticName -replace 'ControlType.', '') '$($_.Current.Name)'" }
    $names | Select-Object -First 150 | Out-Host
  } catch { "(no window to describe)" | Out-Host }
  Get-ChildItem ([Environment]::GetFolderPath("MyDocuments")), $Shots | Out-Host
  throw "not seen: $what"
}
# Step runs one part; the others still run when it fails.
$failed = @()
function Step($name, [scriptblock]$do) {
  "== $name"
  try { & $do } catch {
    "FAILED: ${name}: $_"
    $script:failed += $name
    Shot "failed-$($script:failed.Count)"
  }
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
# Choose-File answers one of Windows' own file dialogs of the program.
function Choose-File([AllowNull()][object]$path, $shot) {
  $dlg = Wait-For "a dialog of Windows" {
    $class = New-Object System.Windows.Automation.PropertyCondition($A::ClassNameProperty, "#32770")
    $root.FindFirst($inside, $class)
  }
  Start-Sleep 1
  Shot $shot
  $handle = [IntPtr]$dlg.Current.NativeWindowHandle
  Wait-For "the file name in the dialog" { [Win]::ChooseFile($handle, $(if ($null -eq $path) { [NullString]::Value } else { $path })) } | Out-Null
}

# Open-Window waits for the window of a process and makes it $root.
function Open-Window($process) {
  for ($i = 0; $i -lt 150 -and $process.MainWindowHandle -eq 0; $i++) {
    if ($process.HasExited) { throw "the program ended with code $($process.ExitCode)" }
    Start-Sleep -Milliseconds 200
    $process.Refresh()
  }
  $script:window = $process.MainWindowHandle
  if ($window -eq 0) { Shot "failed"; throw "no window" }
  $script:root = $A::FromHandle($window)
}
