<#
 Soak test: runs the PUBLISHED Host in console mode against a throwaway data dir, samples its own cost, and
 reports against the project targets (CPU < 2% of one core, working set < 150 MB, no growth trend; alerts/day is reported, not judged: no cap was set).
 Needs no elevation, but then it measures the NON-elevated cost only (the process sensor sees fewer processes).
 Usage: .\deploy\soak.ps1 -Minutes 30 [-SampleSeconds 10] [-Dist ..\dist] [-Out <dir>]
 Output: <Out>\samples.csv and <Out>\summary.json; the summary is also printed.
#>
[CmdletBinding()]
param([int]$Minutes = 30, [int]$SampleSeconds = 10, [string]$Dist, [string]$Out)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Dist) { $Dist = Join-Path $here '..\dist' }
$host_ = Join-Path $Dist 'GhostFence.Host.exe'; $cli = Join-Path $Dist 'ghostfence.exe'
foreach ($f in $host_, $cli) { if (-not (Test-Path $f)) { throw "Missing $f. Run deploy\publish.ps1 first." } }
$data = Join-Path ([IO.Path]::GetTempPath()) ('gf-soak-' + [guid]::NewGuid().ToString('N'))
if (-not $Out) { $Out = Join-Path ([IO.Path]::GetTempPath()) ('gf-soak-results-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
New-Item -ItemType Directory -Force $data, $Out | Out-Null
$db = Join-Path $data 'ghostfence.db'
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

& $cli baseline --db $db | Out-Null
$env:GHOSTFENCE_DIR = $data
$pipe = 'ghostfence-soak-' + [guid]::NewGuid().ToString('N').Substring(0, 8)   # never talk to (or collide with) a real Host's pipe
$env:GHOSTFENCE_PIPE = $pipe
$p = Start-Process $host_ -PassThru -WindowStyle Hidden
$rows = New-Object System.Collections.Generic.List[object]
try {
    $end = (Get-Date).AddMinutes($Minutes)
    $prev = $null
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds $SampleSeconds
        $p.Refresh()
        if ($p.HasExited) { throw "Host exited early with code $($p.ExitCode)" }
        $now = Get-Date; $cpu = $p.TotalProcessorTime.TotalSeconds
        if ($prev) {
            $pct = 100 * ($cpu - $prev.cpu) / ($now - $prev.t).TotalSeconds
            $rows.Add([pscustomobject]@{ t = $now.ToString('o'); cpu_pct = [math]::Round($pct, 2)
                ws_mb = [math]::Round($p.WorkingSet64 / 1MB, 1); handles = $p.HandleCount; threads = $p.Threads.Count })
        }
        $prev = @{ t = $now; cpu = $cpu }
    }
    # What the running Host reported about itself (coverage under this privilege level, health, diagnostics), kept with the numbers.
    & $cli ipc status --db $db --pipe $pipe | Set-Content (Join-Path $Out 'status.json') -Encoding utf8
    & $cli diag --db $db --days 1 | Set-Content (Join-Path $Out 'diag.txt') -Encoding utf8
}
finally {
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
    $env:GHOSTFENCE_DIR = $null; $env:GHOSTFENCE_PIPE = $null
}
$rows | Export-Csv (Join-Path $Out 'samples.csv') -NoTypeInformation

function Pct($v, $q) { $s = $v | Sort-Object; $s[[math]::Min($s.Count - 1, [math]::Floor($q * $s.Count))] }
function Slope($y) { # least-squares slope per sample
    $n = $y.Count; $x = 0..($n - 1); $mx = ($x | Measure-Object -Average).Average; $my = ($y | Measure-Object -Average).Average
    $num = 0; $den = 0; for ($i = 0; $i -lt $n; $i++) { $num += ($x[$i] - $mx) * ($y[$i] - $my); $den += [math]::Pow($x[$i] - $mx, 2) }
    if ($den -eq 0) { 0 } else { $num / $den }
}
$cpuV = $rows.cpu_pct; $ws = $rows.ws_mb
$half = [math]::Floor($rows.Count / 2)                       # trend on the second half: ignore warm-up
$wsPerHour = (Slope ($ws | Select-Object -Skip $half)) * (3600 / $SampleSeconds)
$hPerHour = (Slope ($rows.handles | Select-Object -Skip $half)) * (3600 / $SampleSeconds)
$incidents = @(& $cli incidents --all --db $db | Where-Object { $_ -match '^\s+I-' }).Count
$sum = [ordered]@{
    elevated = $elevated; minutes = $Minutes; samples = $rows.Count
    cpu_median_pct = Pct $cpuV 0.5; cpu_p95_pct = Pct $cpuV 0.95; cpu_max_pct = ($cpuV | Measure-Object -Maximum).Maximum
    ws_max_mb = ($ws | Measure-Object -Maximum).Maximum; ws_growth_mb_per_hour_2nd_half = [math]::Round($wsPerHour, 2)
    handle_growth_per_hour_2nd_half = [math]::Round($hPerHour, 1); incidents_created = $incidents
    targets = [ordered]@{ cpu_p95_under_2 = ((Pct $cpuV 0.95) -lt 2); ws_under_150 = ((($ws | Measure-Object -Maximum).Maximum) -lt 150) }
    caveat = if ($elevated) { 'one machine, one run' } else { 'NOT elevated: understates scan cost; one machine, one run' }
}
$sum | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Out 'summary.json') -Encoding utf8
$sum | ConvertTo-Json -Depth 4
Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
"Results kept in $Out"
