<#
 One elevated batch for everything the agent cannot do itself. The owner's part is one UAC click; the agent reads the
 results file afterwards. Run unelevated: the script publishes (no elevation needed), re-launches itself elevated (one
 prompt), waits, and prints the result.
 Today it covers T12 (does the Host see everything when elevated: process/task coverage, Security log, Tasks folder watcher)
 and T24 (CPU and memory elevated, against the targets), and runs deploy\probe-decisions.ps1: the F4 control pipe's positive path
 (preview, confirm, ledger, undo) against a throwaway Host. The UIPI probe and per-user hives under LocalSystem are added when those exist;
 installing the service is a separate, announced step (T14).
 Usage: .\deploy\verify-elevated.ps1 [-Minutes 10] [-Out <dir>] [-NoElevate] [-SkipPublish]
   -NoElevate    runs the same steps without elevation (a dry run; the results file says elevated=false).
   -SkipPublish  use the existing dist\ (otherwise it is rebuilt first so the numbers describe the current code).
 Output: <Out>\results.md (plus summary.json, samples.csv, status.json, diag.txt from soak.ps1).
 Safety: nothing is installed, changed or deleted except this run's own throwaway data and the Host it starts. The elevated
 part runs this repository's scripts and dist\ binaries, which sit in a user-writable folder: that is the same trust the
 existing install scripts rely on, so run it only from a checkout you have not left writable to other accounts or programs
 you do not trust. The output folder is created fresh by the elevated process (random name, refused if it is a reparse point).
#>
[CmdletBinding()]
param([int]$Minutes = 10, [string]$Out, [switch]$NoElevate, [switch]$SkipPublish)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Out) { $Out = Join-Path ([IO.Path]::GetTempPath()) ('gf-verify-' + [guid]::NewGuid().ToString('N')) }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $admin -and -not $NoElevate) {
    if (-not $SkipPublish) { & (Join-Path $here 'publish.ps1') | Out-Null }
    $args_ = "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`" -Minutes $Minutes -Out `"$Out`" -SkipPublish"
    try { Start-Process powershell.exe -Verb RunAs -ArgumentList $args_ -Wait }
    catch { throw "Elevation was cancelled or refused ($($_.Exception.Message)). Nothing was changed." }
    $r = Join-Path $Out 'results.md'
    if (Test-Path $r) { Get-Content $r } else { throw "No results at $Out. The elevated run did not finish; nothing was changed." }
    return
}

if (-not $SkipPublish -and -not $admin) { & (Join-Path $here 'publish.ps1') | Out-Null }   # dry run path (-NoElevate)
if (Test-Path $Out) {                                                                      # the elevated process writes here: it must be a plain, new directory
    $item = Get-Item $Out -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Out is a link; refusing to write elevated output through it." }
    if (@(Get-ChildItem $Out -Force).Count -gt 0) { throw "$Out is not empty; refusing to write elevated output into an existing folder." }
}
New-Item -ItemType Directory -Force $Out | Out-Null
try {
    & (Join-Path $here 'soak.ps1') -Minutes $Minutes -Out $Out | Out-Null
    $probe = @(& (Join-Path $here 'probe-decisions.ps1') -Out (Join-Path $Out 'decisions') 2>&1 | ForEach-Object { "$_" })   # its own throwaway Host and pipes
    $sum = Get-Content (Join-Path $Out 'summary.json') -Raw | ConvertFrom-Json
    $st = (Get-Content (Join-Path $Out 'status.json') -Raw | ConvertFrom-Json).result
    $md = @("# Elevated verification ($(Get-Date -Format 'u'))", '',
        "elevated=$($sum.elevated), minutes=$($sum.minutes), samples=$($sum.samples)", '',
        "## Cost (T24; targets CPU p95 under 2 %, working set under 150 MB)",
        "cpu median $($sum.cpu_median_pct) %, p95 $($sum.cpu_p95_pct) %, max $($sum.cpu_max_pct) %; working set max $($sum.ws_max_mb) MB; " +
        "growth $($sum.ws_growth_mb_per_hour_2nd_half) MB/h, handles $($sum.handle_growth_per_hour_2nd_half)/h; incidents created $($sum.incidents_created) (includes GhostFence's own unsigned Host exe, new after the cold baseline: T38)",
        "targets met: cpu_p95_under_2=$($sum.targets.cpu_p95_under_2), ws_under_150=$($sum.targets.ws_under_150). $($sum.caveat)", '',
        '## Coverage as the Host saw it (T12; elevated should show hidden near 0 and the task sensor ok)')
    foreach ($c in $st.coverage) { $md += "- $($c.sensor): $($c.state), items $($c.items), hidden $($c.hidden), uninspected $($c.uninspected)" }
    $md += '', '## Watchers and sources (anything not ok)'
    foreach ($h in $st.health | Where-Object { $_.status -ne 'ok' }) { $md += "- $($h.name): $($h.status) - $($h.detail)" }
    if ($Minutes -lt 30) { $md += '', "Short run ($Minutes min): the growth figures are warm-up, not a trend. Use 30 minutes or more before reading them." }
    $md += '', '## F4 decisions: the control pipe, console mode (D15)', ($probe | Where-Object { $_ -notmatch '^# ' })
    $md += '', "Host errors in the last 24 h: $($st.diag.errors)", '', 'Full report: diag.txt, decisions\decisions.md. Not covered here: UIPI probe, per-user hives under LocalSystem, the service-mode path rule and WTSQueryUserToken (all need the installed service, T14).'
    $md | Set-Content (Join-Path $Out 'results.md') -Encoding utf8
    if (-not $admin) { $md }   # the elevated child's window closes; the unelevated parent prints the file itself
}
catch { "FAILED: $($_.Exception.Message)" | Set-Content (Join-Path $Out 'results.md') -Encoding utf8; throw }
