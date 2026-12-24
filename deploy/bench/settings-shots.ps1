<#
 Looks at the Settings page without the real monitor: starts the replay server and one app window on a PRIVATE pipe, drives the page through
 UI Automation, saves window screenshots (PrintWindow, so no other window can be in them) and a name dump, then stops only those two processes.
 It never touches the installed app, service or database, and changes no Windows setting (the theme is forced with GHOSTFENCE_THEME, which the
 app honours only on a private pipe). Build first: dotnet build src\GhostFence.App ; dotnet build src\GhostFence.Replay
 usage: powershell -File deploy\bench\settings-shots.ps1 [-Out <dir>]
#>
param([string]$Out = (Join-Path $PSScriptRoot '..\..\docs\rnd\settings-shots'))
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

function Find($scope, $name, $type = $null, $contains = $false) {
    $c = New-Object Windows.Automation.PropertyCondition($AE::NameProperty, $name)
    if ($type) { $c = New-Object Windows.Automation.AndCondition($c, (New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $type))) }
    $scope.FindFirst([Windows.Automation.TreeScope]::Descendants, $c)
}
function FindContains($scope, $part, $type) {
    foreach ($e in $scope.FindAll([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $type)))) { if ($e.Current.Name -like "*$part*") { return $e } }
}
function Invoke($e) { $e.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); Start-Sleep -Milliseconds 700 }
function Toggle($e) { $e.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle(); Start-Sleep -Milliseconds 700 }
function Dialog($win) {   # an owned window sits under its owner in the UIA tree
    foreach ($w in $win.FindAll([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Window)))) { if ($w.Current.Name -like 'GhostFence settings:*') { return $w } }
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
    $page = $win.FindFirst([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition($AE::AutomationIdProperty, 'PageSettings')))
    if (-not $page) { Note 'no PageSettings scroll viewer found'; return }
    $sp = $page.GetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern)
    $sp.SetScrollPercent(-1, $percent); Start-Sleep -Milliseconds 400
}
function DumpNames($scope, $file) {
    $lines = foreach ($e in $scope.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $c = $e.Current; $t = $c.ControlType.ProgrammaticName -replace 'ControlType\.', ''
        if ($t -in 'Button', 'CheckBox', 'RadioButton', 'Edit', 'Group', 'Text') {
            $state = ''
            try { $state = ' toggle=' + $e.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState } catch {}
            if ($t -eq 'Edit') { try { $state = ' value=' + $e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {} }
            "{0}`t{1}`tfocusable={2}`tenabled={3}`tstatus={4}`thelp={5}{6}" -f $t, $c.Name, $c.IsKeyboardFocusable, $c.IsEnabled, $c.ItemStatus, $c.HelpText, $state
        }
    }
    [IO.File]::WriteAllLines((Join-Path $Out $file), [string[]]$lines, (New-Object Text.UTF8Encoding $false))
    $focusable = @($lines | Where-Object { $_ -match 'focusable=True' })
    Note ("dump $file : $($lines.Count) rows, $($focusable.Count) keyboard-focusable controls, $(@($focusable | Where-Object { ($_ -split "`t")[1].Trim() -eq '' }).Count) with an empty name")
}

# One session: replay server + app, both on a private pipe. $steps gets ($win, $pid_) and does what it likes. Only these two processes are stopped.
function Session($scenario, $theme, $w, $h, $steps) {
    $pipe = 'gf-settings-shot-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $rp = Start-Process dotnet -ArgumentList @("`"$($replay.FullName)`"", "`"$(Join-Path $root "tests\fixtures\scenarios\$scenario.json")`"", '--pipe', $pipe) -PassThru -WindowStyle Hidden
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
        $win.GetCurrentPattern([Windows.Automation.TransformPattern]::Pattern).Resize($w, $h); Start-Sleep -Seconds 2
        $nav = Find $win 'Settings' $CT::RadioButton
        $nav.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select(); Start-Sleep -Seconds 3
        & $steps $win $ap.Id
    } finally {
        foreach ($p in @($ap, $rp)) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
    }
}

# ---- 1. the page, dark and light, at the default size and at 1024x768, three scroll positions each ------------------------------------
foreach ($theme in 'dark', 'light') {
    foreach ($size in @(@(1120, 790, 'default'), @(1024, 768, '1024x768'))) {
        Session 'settings' $theme $size[0] $size[1] {
            param($win, $p)
            foreach ($pos in 0, 50, 100) { Scroll $win $pos; Shot $win ("settings-$theme-$($size[2])-scroll$pos.png") }
            Scroll $win 0
            DumpNames $win "names-$theme-$($size[2]).txt"
        }
    }
}

# ---- 2. flows (dark): lowering asks first; Cancel changes nothing; Confirm does; a switch; pause and Resume; Put back ---------------------------------
Session 'settings' 'dark' 1120 790 {
    param($win, $p)
    Invoke (Find $win 'Quiet' $CT::Button)
    $d = Dialog $win
    if (-not $d) { Note 'FAIL: no confirm window for Quiet' } else {
        Shot $d 'flow-1-confirm-quiet.png'
        Note ('confirm window name: ' + $d.Current.Name)
        Invoke (Find $d 'Cancel' $CT::Button)
        $q = Find $win 'Quiet' $CT::Button
        Note ('after Cancel, Quiet status="' + $q.Current.ItemStatus + '" (expected empty); Balanced status="' + (Find $win 'Balanced' $CT::Button).Current.ItemStatus + '"')
    }
    Invoke (Find $win 'Thorough' $CT::Button)
    Note ('raising to Thorough asks nothing: confirm window present = ' + [bool](Dialog $win) + '; Thorough status="' + (Find $win 'Thorough' $CT::Button).Current.ItemStatus + '"')
    Invoke (Find $win 'Quiet' $CT::Button)
    $d = Dialog $win
    if ($d) { Invoke (Find $d 'Make this change' $CT::Button); Start-Sleep -Seconds 1 }
    Note ('after Confirm, Quiet status="' + (Find $win 'Quiet' $CT::Button).Current.ItemStatus + '"')
    Scroll $win 100; Shot $win 'flow-2-after-quiet-history.png'; Scroll $win 0
    # a switch: turning "Process creation" off asks; turning "Minor events" on does not
    Toggle (Find $win 'Minor events' $CT::CheckBox)
    Note ('Minor events switched on: confirm window present = ' + [bool](Dialog $win))
    Toggle (Find $win 'Process creation' $CT::CheckBox)
    $d = Dialog $win
    if ($d) { Shot $d 'flow-3-confirm-switch-off.png'; Invoke (Find $d 'Make this change' $CT::Button) }
    Scroll $win 40; Shot $win 'flow-4-switches.png'
    # pause
    Invoke (Find $win 'Pause pop-ups for 1 hour' $CT::Button)
    $d = Dialog $win
    if ($d) { Shot $d 'flow-5-confirm-pause.png'; Invoke (Find $d 'Make this change' $CT::Button) }
    Scroll $win 60; Shot $win 'flow-6-paused.png'
    Invoke (Find $win 'Resume pop-ups' $CT::Button)
    Note ('after Resume the pause buttons are back = ' + [bool](Find $win 'Pause pop-ups for 1 hour' $CT::Button))
    # quiet hours and digest on, then a history row put back
    Toggle (Find $win 'Quiet hours' $CT::CheckBox)
    Toggle (Find $win 'Send a daily digest' $CT::CheckBox)
    Scroll $win 70; Shot $win 'flow-7-quiet-hours-digest.png'
    Scroll $win 100
    $back = FindContains $win 'Put back: Alert level' $CT::Button
    if ($back) { Invoke $back; Note ('put back pressed: ' + $back.Current.Name); $d = Dialog $win; if ($d) { Shot $d 'flow-8-confirm-put-back.png'; Invoke (Find $d 'Cancel' $CT::Button) } }
    Scroll $win 100; Shot $win 'flow-9-history.png'
    Scroll $win 0
    DumpNames $win 'names-after-flows.txt'
}

# ---- 3. honest states --------------------------------------------------------------------------------------------------------------------------
Session 'settings-down' 'dark' 1120 790 { param($win, $p) Shot $win 'state-unreachable.png'; DumpNames $win 'names-unreachable.txt' }
Session 'settings-conflict' 'dark' 1120 790 {
    param($win, $p)
    Invoke (Find $win 'Thorough' $CT::Button)
    Shot $win 'state-conflict.png'
    Note ('conflict: Balanced still current = "' + (Find $win 'Balanced' $CT::Button).Current.ItemStatus + '"')
}
[IO.File]::WriteAllLines((Join-Path $Out 'run-log.txt'), [string[]]$log, (New-Object Text.UTF8Encoding $false))