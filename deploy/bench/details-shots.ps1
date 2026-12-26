<#
 Looks at an alert's Details sheet without the real monitor: starts the replay server and one app window on a PRIVATE pipe, opens Details on the
 only alert, saves window screenshots (PrintWindow, so no other window can be in them) and a UI Automation name dump, then stops only those two
 processes. It never touches the installed app, service or database, and changes no Windows setting (the theme is forced with GHOSTFENCE_THEME,
 which the app honours only on a private pipe). The executable scenario points at a small dummy file created under the output folder, so that
 Open folder is shown for a file that really exists; the file and the edited scenario copy are deleted at the end.
 Build first: dotnet build src\GhostFence.App ; dotnet build src\GhostFence.Replay
 usage: powershell -File deploy\bench\details-shots.ps1 [-Out <dir>]
#>
param([string]$Out = (Join-Path $PSScriptRoot '..\..\docs\rnd\details-shots'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class W {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
'@
[void][W]::SetProcessDPIAware()
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$appExe = Join-Path $root 'src\GhostFence.App\bin\Debug\net10.0-windows\GhostFence.App.exe'
$replay = Get-ChildItem (Join-Path $root 'src\GhostFence.Replay\bin\Debug') -Recurse -Filter GhostFence.Replay.dll | Select-Object -First 1
if (-not (Test-Path $appExe) -or -not $replay) { throw 'Build the App and Replay projects first.' }
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$AE = [Windows.Automation.AutomationElement]; $CT = [Windows.Automation.ControlType]
$log = New-Object Collections.Generic.List[string]
function Note($s) { $log.Add($s); Write-Host $s }

function FindContains($scope, $part, $type) {
    foreach ($e in $scope.FindAll([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $type)))) { if ($e.Current.Name -like "*$part*") { return $e } }
}
function Shot($win, $file) {
    $h = [IntPtr]$win.Current.NativeWindowHandle
    $r = New-Object W+RECT; [void][W]::GetWindowRect($h, [ref]$r)
    $bmp = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
    $g = [Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc(); [void][W]::PrintWindow($h, $dc, 2); $g.ReleaseHdc($dc); $g.Dispose()
    $bmp.Save((Join-Path $Out $file), [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    Note "shot $file ($($r.R - $r.L)x$($r.B - $r.T))"
}
function Scroll($win, $percent) {
    $page = $win.FindFirst([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'PageNow')))
    if (-not $page) { Note 'no PageNow scroll viewer found'; return }
    $sp = $page.GetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern)
    if (-not $sp.Current.VerticallyScrollable) { return }   # everything fits: nothing to scroll
    $sp.SetScrollPercent(-1, $percent); Start-Sleep -Milliseconds 400
}
function DumpNames($scope, $file) {
    $lines = foreach ($e in $scope.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $c = $e.Current; $t = $c.ControlType.ProgrammaticName -replace 'ControlType\.', ''
        if ($t -in 'Button', 'Edit', 'Text') {
            $state = ''
            if ($t -eq 'Edit') { try { $state = ' value=' + $e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {} }
            "{0}`t{1}`tfocusable={2}`tenabled={3}{4}" -f $t, $c.Name, $c.IsKeyboardFocusable, $c.IsEnabled, $state
        }
    }
    [IO.File]::WriteAllLines((Join-Path $Out $file), [string[]]$lines, (New-Object Text.UTF8Encoding $false))
    $focusable = @($lines | Where-Object { $_ -match 'focusable=True' })
    Note ("dump $file : $($lines.Count) rows, $($focusable.Count) keyboard-focusable controls, $(@($focusable | Where-Object { ($_ -split "`t")[1].Trim() -eq '' }).Count) with an empty name")
}

function Session($scenarioFile, $theme, $w, $h, $steps) {
    $pipe = 'gf-details-shot-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $rp = Start-Process dotnet -ArgumentList @("`"$($replay.FullName)`"", "`"$scenarioFile`"", '--pipe', $pipe) -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $env:GHOSTFENCE_PIPE = $pipe; $env:GHOSTFENCE_CTL_PIPE = $pipe; $env:GHOSTFENCE_THEME = $theme
    $ap = Start-Process $appExe -PassThru
    $env:GHOSTFENCE_PIPE = $null; $env:GHOSTFENCE_CTL_PIPE = $null; $env:GHOSTFENCE_THEME = $null
    try {
        $win = $null
        for ($i = 0; $i -lt 40 -and -not $win; $i++) {
            Start-Sleep -Milliseconds 500
            $win = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.AndCondition((New-Object Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $ap.Id)), (New-Object Windows.Automation.PropertyCondition($AE::NameProperty, 'GhostFence')))))
        }
        if (-not $win) { throw 'app window not found' }
        $win.GetCurrentPattern([Windows.Automation.TransformPattern]::Pattern).Resize($w, $h); Start-Sleep -Seconds 4
        & $steps $win
    } finally {
        foreach ($p in @($ap, $rp)) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
    }
}

# A dummy file for the executable scenario, so that Open folder is offered for a file that exists.
$sample = Join-Path $Out 'sample\Downloads\PDFViewerSetup.exe'
New-Item -ItemType Directory -Force (Split-Path $sample) | Out-Null
[IO.File]::WriteAllBytes($sample, [byte[]](77, 90, 0, 0))
$scenarios = Join-Path $root 'tests\fixtures\scenarios'
$edited = Join-Path $Out '_details-executable.json'
$fake = 'C:\\Users\\Alex\\Downloads\\PDFViewerSetup.exe'
[IO.File]::WriteAllText($edited, ([IO.File]::ReadAllText((Join-Path $scenarios 'details-executable.json'), [Text.Encoding]::UTF8).Replace($fake, $sample.Replace('\', '\\'))), (New-Object Text.UTF8Encoding $false))
try {
    foreach ($theme in 'dark', 'light') {
        foreach ($case in @(@('executable', $edited), @('persistence', (Join-Path $scenarios 'details-persistence.json')), @('event', (Join-Path $scenarios 'details-event.json')))) {
            Session $case[1] $theme 1024 768 {
                param($win)
                Shot $win "now-$theme-$($case[0])-closed.png"
                $b = FindContains $win 'Details of alert' $CT::Button
                if (-not $b) { Note "FAIL: no Details button ($theme $($case[0]))"; return }
                $b.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); Start-Sleep -Seconds 2
                Scroll $win 0; Shot $win "details-$theme-$($case[0])-top.png"
                Scroll $win 100; Shot $win "details-$theme-$($case[0])-bottom.png"
                Scroll $win 0
                DumpNames $win "names-$theme-$($case[0]).txt"
            }
        }
    }
} finally {
    Remove-Item -Recurse -Force (Join-Path $Out 'sample') -ErrorAction SilentlyContinue
    Remove-Item -Force $edited -ErrorAction SilentlyContinue
}
[IO.File]::WriteAllLines((Join-Path $Out 'run-log.txt'), [string[]]$log, (New-Object Text.UTF8Encoding $false))
