<#
.SYNOPSIS
  Read-only idle-cost sampler for the GhostFence Host and App processes. Needs no elevation; changes nothing.
.DESCRIPTION
  Every -IntervalSec it reads, per process name (instances of the same name are summed):
    CPU      = delta of (KernelModeTime + UserModeTime) from Win32_Process / wall time, as percent of ONE logical core
               (so 100 = one full core; the machine's logical-processor count is printed because it is the divisor for "whole machine").
    PrivateWS = WorkingSetPrivate from Win32_PerfFormattedData_PerfProc_Process (MB).
    IO       = delta of Win32_Process Read/WriteTransferCount per second. This counts ALL I/O operations issued
               (file, pipe, device), not only physical disk bytes; it is an upper-bound proxy for disk traffic.
  It prints median / p95 / max (nearest-rank percentiles) over the samples, plus the sample count and any
  intervals in which a process was absent. Each sample costs CIM queries, so the real spacing can exceed -IntervalSec;
  the mean actual interval is printed. The sampler itself uses CPU. "Idle" is whatever the machine was doing: nothing here
  verifies that the host was idle or that the product was in a steady state. It does not measure induced OS logging, the whole-system delta, power or latency.
.PARAMETER Seconds      Total sampling time (default 60).
.PARAMETER IntervalSec  Sample spacing (default 1).
.PARAMETER Names        Process names to watch (default GhostFence.Host, GhostFence.App).
.PARAMETER Json         Also print the summary as JSON.
#>
[CmdletBinding()]
param(
    [int]$Seconds = 60,
    [double]$IntervalSec = 1,
    [string[]]$Names = @('GhostFence.Host', 'GhostFence.App'),
    [switch]$Json
)
$ErrorActionPreference = 'Stop'

function Get-Pct([double[]]$v, [double]$p) {
    if ($v.Count -eq 0) { return $null }
    $s = $v | Sort-Object
    $rank = [math]::Ceiling($p / 100.0 * $s.Count)
    $s[[math]::Max(1, $rank) - 1]
}

function Read-Proc([string]$name) {
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='$name.exe'")
    if ($procs.Count -eq 0) { return $null }
    $cpu100ns = 0.0; $rd = 0.0; $wr = 0.0; $wsp = 0.0
    foreach ($p in $procs) {
        $cpu100ns += [double]$p.KernelModeTime + [double]$p.UserModeTime
        $rd += [double]$p.ReadTransferCount; $wr += [double]$p.WriteTransferCount
        $perf = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "IDProcess=$($p.ProcessId)"
        if ($perf) { $wsp += [double]$perf.WorkingSetPrivate }
    }
    [pscustomobject]@{ Cpu100ns = $cpu100ns; Read = $rd; Write = $wr; PrivWsMB = $wsp / 1MB; Instances = $procs.Count }
}

$logical = [Environment]::ProcessorCount
$start = Get-Date
"bench-idle: $Seconds s, every $IntervalSec s, logical processors = $logical, host = $([Environment]::MachineName), start (local) = $($start.ToString('s'))"

$series = @{}; $absent = @{}
foreach ($n in $Names) { $series[$n] = [System.Collections.Generic.List[object]]::new(); $absent[$n] = 0 }
$prev = @{}; $prevT = @{}
$sw = [Diagnostics.Stopwatch]::StartNew()
$next = 0.0
while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
    foreach ($n in $Names) {
        $t = $sw.Elapsed.TotalSeconds
        $cur = Read-Proc $n
        if ($null -eq $cur) { $absent[$n]++; $prev.Remove($n); continue }
        if ($prev.ContainsKey($n) -and $prev[$n].Instances -eq $cur.Instances) {
            $dt = $t - $prevT[$n]
            if ($dt -gt 0) {
                $series[$n].Add([pscustomobject]@{
                    Dt = $dt
                    Cpu = (($cur.Cpu100ns - $prev[$n].Cpu100ns) / 1e7) / $dt * 100.0   # 100ns -> s; percent of one core
                    PrivWsMB = $cur.PrivWsMB
                    IoRead = ($cur.Read - $prev[$n].Read) / $dt
                    IoWrite = ($cur.Write - $prev[$n].Write) / $dt
                })
            }
        }
        $prev[$n] = $cur; $prevT[$n] = $t
    }
    $next += $IntervalSec
    $sleep = $next - $sw.Elapsed.TotalSeconds
    if ($sleep -gt 0) { Start-Sleep -Milliseconds ([int]($sleep * 1000)) }
}

$summary = foreach ($n in $Names) {
    $s = $series[$n]
    if ($s.Count -eq 0) { [pscustomobject]@{ Process = $n; Samples = 0; Note = "no usable samples (absent in $($absent[$n]) reads)" }; continue }
    $cpu = [double[]]($s | % Cpu); $ws = [double[]]($s | % PrivWsMB)
    $io = [double[]]($s | % { $_.IoRead + $_.IoWrite })
    [pscustomobject]@{
        Process = $n; Samples = $s.Count; AbsentReads = $absent[$n]; MeanActualIntervalSec = [math]::Round((($s | % Dt) | Measure-Object -Average).Average, 2)
        CpuMedianPct = [math]::Round((Get-Pct $cpu 50), 3); CpuP95Pct = [math]::Round((Get-Pct $cpu 95), 3); CpuMaxPct = [math]::Round(($cpu | Measure-Object -Maximum).Maximum, 3)
        PrivWsMedianMB = [math]::Round((Get-Pct $ws 50), 1); PrivWsP95MB = [math]::Round((Get-Pct $ws 95), 1); PrivWsMaxMB = [math]::Round(($ws | Measure-Object -Maximum).Maximum, 1)
        IoMedianBps = [math]::Round((Get-Pct $io 50)); IoP95Bps = [math]::Round((Get-Pct $io 95)); IoMaxBps = [math]::Round(($io | Measure-Object -Maximum).Maximum)
    }
}
"CPU is percent of ONE logical core (this machine has $logical; whole-machine share = value / $logical). IO = Win32_Process transfer counts, all I/O not just disk."
$summary | Format-List
if ($Json) { $summary | ConvertTo-Json -Depth 4 }
