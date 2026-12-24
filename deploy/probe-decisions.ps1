<#
 Decision probe: does the control pipe do what docs/DESIGN.md 9m says, against the PUBLISHED Host in console mode?
 It starts its own throwaway Host (own data folder, own pipe names, never a real Host's), adds one harmless autorun value for the current user
 (a copy of notepad.exe in the throwaway folder), waits for GhostFence to find it, then asks the control pipe to preview, trust and un-trust it.
 Elevated: every step must succeed and the ledger must show who decided. Not elevated: the only correct answer is the refusal "not_elevated",
 and the script reports exactly that (so a dry run proves the plumbing, not the positive path).
 Safety: the autorun value points at a throwaway copy and is removed in a finally block, together with the Host and its data. Nothing else changes.
 Usage: .\deploy\probe-decisions.ps1 [-Dist ..\dist] [-Out <dir>]    Output: <Out>\decisions.md (also printed).
#>
[CmdletBinding()]
param([string]$Dist, [string]$Out)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Dist) { $Dist = Join-Path $here '..\dist' }
$hostExe = Join-Path $Dist 'GhostFence.Host.exe'
if (-not (Test-Path $hostExe)) { throw "Missing $hostExe. Run deploy\publish.ps1 first." }
if (-not $Out) { $Out = Join-Path ([IO.Path]::GetTempPath()) ('gf-probe-results-' + [guid]::NewGuid().ToString('N')) }
New-Item -ItemType Directory -Force $Out | Out-Null
$id = [security.principal.windowsidentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$data = Join-Path ([IO.Path]::GetTempPath()) "gf-probe-$tag"
$readPipe = "gf-probe-r-$tag"; $ctlPipe = "gf-probe-c-$tag"
$valueName = "GhostFenceProbe$tag"
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# Decision probe ($(Get-Date -Format 'u'))")
$lines.Add("elevated=$admin, user=$($id.Name), sid=$($id.User.Value)")
function Check($name, $ok, $detail) { $lines.Add("- $(if ($ok) { 'PASS' } else { 'FAIL' }) $name : $detail") }

function Call([string]$pipe, [string]$method, $params = @{}, [int]$timeoutMs = 20000) {
    $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $pipe, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $c.Connect(3000)
        $w = New-Object System.IO.StreamWriter($c); $w.AutoFlush = $true; $w.NewLine = "`n"
        $r = New-Object System.IO.StreamReader($c)
        $w.WriteLine((@{ v = 1; id = 1; method = $method; params = $params } | ConvertTo-Json -Compress -Depth 8))
        $t = $r.ReadLineAsync()
        if (-not $t.Wait($timeoutMs)) { throw "no answer to $method within $timeoutMs ms" }
        $t.Result | ConvertFrom-Json
    } finally { $c.Dispose() }
}

$p = $null
try {
    New-Item -ItemType Directory -Force $data | Out-Null
    Copy-Item (Join-Path $env:SystemRoot 'System32\notepad.exe') (Join-Path $data 'gf-probe.exe')
    $env:GHOSTFENCE_DIR = $data; $env:GHOSTFENCE_PIPE = $readPipe; $env:GHOSTFENCE_CTL_PIPE = $ctlPipe
    $p = Start-Process $hostExe -PassThru -WindowStyle Hidden
    $t0 = Get-Date; $up = $false
    while (((Get-Date) - $t0).TotalSeconds -lt 240 -and -not $p.HasExited) {
        try { $null = Call $readPipe 'status'; $up = $true; break } catch { Start-Sleep -Milliseconds 500 }
    }
    Check 'throwaway Host started' $up "read pipe answered after $([int]((Get-Date) - $t0).TotalSeconds) s"
    if (-not $up) { throw 'the Host did not come up' }

    # a new autorun after the baseline: this is what GhostFence exists to notice
    Set-ItemProperty -Path $runKey -Name $valueName -Value "`"$(Join-Path $data 'gf-probe.exe')`" --probe"
    $key = $null; $t1 = Get-Date
    while (((Get-Date) - $t1).TotalSeconds -lt 90 -and -not $key) {
        $f = (Call $readPipe 'findings.open' @{ all = $true }).result.items | Where-Object { $_.key -like "*$valueName*" } | Select-Object -First 1
        if ($f) { $key = $f.key } else { Start-Sleep -Seconds 2 }
    }
    Check 'the new autorun was found' ([bool]$key) $(if ($key) { "key $key after $([int]((Get-Date) - $t1).TotalSeconds) s" } else { 'not seen in 90 s' })
    if (-not $key) { throw 'no finding to decide on' }

    $pv = Call $ctlPipe 'ctl.preview' @{ op = 'trust'; targets = @($key) }
    if (-not $admin) {
        Check 'not elevated: preview is refused' (($pv.ok -eq $false) -and $pv.error.reason -eq 'not_elevated') "$($pv.error.code)/$($pv.error.reason): $($pv.error.message)"
        $rec = (Call $readPipe 'record.list').result.items | Where-Object { $_.payload -like 'decision refused:not_elevated*' } | Select-Object -First 1
        Check 'the refusal is in the ledger with the caller sid' ([bool]$rec -and $rec.payload -like "*by=$($id.User.Value)*") "$($rec.payload)"
        $lines.Add('(positive path not exercised: run elevated, e.g. through deploy\verify-elevated.ps1)')
    } else {
        Check 'preview answers with the plan' ($pv.ok -eq $true -and $pv.result.items -eq 1 -and $pv.result.subject[0].where -like '*gf-probe.exe*') "title '$($pv.result.title)', where '$($pv.result.subject[0].where)', signature '$($pv.result.subject[0].signature)'"
        Check 'a preview changed nothing' (@((Call $readPipe 'trust.list').result.items).Count -eq 0) 'trust.list empty'
        $cf = Call $ctlPipe 'ctl.confirm' @{ nonce = $pv.result.nonce; state_hash = $pv.result.state_hash }
        Check 'confirm commits on the Host loop' ($cf.ok -eq $true -and $cf.result.outcome -eq 'done' -and $cf.result.changed -eq 1) "seq $($cf.result.seq), undo $($cf.result.undo.op) $($cf.result.undo.targets -join ',')"
        $again = Call $ctlPipe 'ctl.confirm' @{ nonce = $pv.result.nonce; state_hash = $pv.result.state_hash }
        Check 'the same nonce cannot be used twice' ($again.ok -eq $false -and $again.error.reason -eq 'unknown_nonce') "$($again.error.reason)"
        $left = (Call $readPipe 'findings.open' @{ all = $true }).result.items | Where-Object { $_.key -eq $key }
        Check 'the item left the review queue' (-not $left) 'findings.open no longer lists it'
        $rec = (Call $readPipe 'record.list').result.items | Where-Object { $_.payload -like 'decision d-* trust done*' } | Select-Object -First 1
        Check 'the ledger says who decided' ([bool]$rec -and $rec.payload -like "*by=$($id.User.Value) *" -and $rec.payload -like '*mode=console') "$($rec.payload)"
        $lines.Add("(interactive user as the console Host sees it: '$(([regex]::Match("$($rec.payload)", 'as=(\S+)')).Groups[1].Value)'; unknown is expected in console mode, the service reads it from the session)")
        $uv = Call $ctlPipe 'ctl.preview' @{ op = 'untrust'; targets = @($cf.result.undo.targets) }
        $uc = Call $ctlPipe 'ctl.confirm' @{ nonce = $uv.result.nonce; state_hash = $uv.result.state_hash }
        Check 'the undo works' ($uc.ok -eq $true -and $uc.result.outcome -eq 'done') "undo outcome $($uc.result.outcome)"
        $back = (Call $readPipe 'findings.open' @{ all = $true }).result.items | Where-Object { $_.key -eq $key }
        Check 'the item is back in review after the undo' ([bool]$back) 'findings.open lists it again'
        $v = (Call $readPipe 'ledger.verify').result
        Check 'the ledger chain is intact' ($v.intact -eq $true) "intact=$($v.intact)"
    }
    $pv2 = Call $ctlPipe 'ctl.preview' @{ op = 'trust'; targets = @("autorun:$tag-does-not-exist") }
    Check 'an unknown target is refused cleanly' ($pv2.ok -eq $false) "$($pv2.error.code)/$($pv2.error.reason)"
    Check 'the Host is still running' (-not $p.HasExited) "pid $($p.Id)"
}
catch { $lines.Add("- FAIL probe aborted : $($_.Exception.Message)") }
finally {
    Remove-ItemProperty -Path $runKey -Name $valueName -ErrorAction SilentlyContinue
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
    $env:GHOSTFENCE_DIR = $null; $env:GHOSTFENCE_PIPE = $null; $env:GHOSTFENCE_CTL_PIPE = $null
    Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
    $leftover = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue).PSObject.Properties.Name -contains $valueName
    $lines.Add("cleanup: autorun value removed=$(-not $leftover), throwaway data removed=$(-not (Test-Path $data))")
    $lines | Set-Content (Join-Path $Out 'decisions.md') -Encoding utf8
    $lines
}
