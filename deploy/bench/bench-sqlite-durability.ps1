<#
.SYNOPSIS
  Commit latency of SQLite synchronous=NORMAL vs FULL (WAL mode), on fresh throw-away databases under $env:TEMP.
  Never opens, copies or touches GhostFence's real database. Needs no elevation, no install, no network.
.DESCRIPTION
  Uses the SQLite that ships with Windows (System32\winsqlite3.dll) through P/Invoke, so it measures a SQLite build and
  provider that are NOT the Microsoft.Data.Sqlite / bundled e_sqlite3 the product uses. Treat results as the cost shape of the
  PRAGMA on this disk, not as the product's exact commit latency.
  Per run: a fresh database, journal_mode=WAL, the chosen synchronous mode, a table shaped like `observations`.
    single : -SingleCommits commits of one row each (BEGIN;INSERT;COMMIT as one call), each timed.
    batch  : -BatchRows rows in one transaction (like Pipeline.IngestChunk, chunks of up to 500), timed as one commit.
  NORMAL and FULL runs are interleaved (N,F,N,F,...) so slow drift hits both. -Runs runs per mode (default 10).
  Reported: per-mode distribution (min/median/max) of the per-run median single-commit latency, the pooled single commits
  (p50/p95/p99/max) and batch time. A crash/power-loss durability difference is NOT measured here (that needs a power-cut or
  VM-kill harness).
#>
[CmdletBinding()]
param(
    [int]$Runs = 10,
    [int]$SingleCommits = 200,
    [int]$BatchRows = 500
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WinSqlite {
    [DllImport("winsqlite3.dll", EntryPoint="sqlite3_open", CallingConvention=CallingConvention.Cdecl)]
    public static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string file, out IntPtr db);
    [DllImport("winsqlite3.dll", EntryPoint="sqlite3_close", CallingConvention=CallingConvention.Cdecl)]
    public static extern int Close(IntPtr db);
    [DllImport("winsqlite3.dll", EntryPoint="sqlite3_exec", CallingConvention=CallingConvention.Cdecl)]
    public static extern int Exec(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql, IntPtr cb, IntPtr arg, out IntPtr err);
    [DllImport("winsqlite3.dll", EntryPoint="sqlite3_libversion", CallingConvention=CallingConvention.Cdecl)]
    private static extern IntPtr LibVersion();
    public static string Version() { return Marshal.PtrToStringAnsi(LibVersion()); }
    public static void Run(IntPtr db, string sql) {
        IntPtr err; int rc = Exec(db, sql, IntPtr.Zero, IntPtr.Zero, out err);
        if (rc != 0) throw new Exception("sqlite rc=" + rc + " for: " + (sql.Length > 60 ? sql.Substring(0, 60) : sql));
    }
}
'@

function Get-Pct([double[]]$v, [double]$p) {
    $s = $v | Sort-Object
    $s[[math]::Max(1, [math]::Ceiling($p / 100.0 * $s.Count)) - 1]
}

$root = Join-Path $env:TEMP ("gf-bench-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$msPerTick = 1000.0 / [Diagnostics.Stopwatch]::Frequency
$schema = 'CREATE TABLE observations (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL, entity_key TEXT NOT NULL, exe_path TEXT, command_line TEXT, hash TEXT); CREATE TABLE event_bookmark (channel TEXT PRIMARY KEY, last_record_id INTEGER NOT NULL);'
$row = "INSERT INTO observations(ts,source,category,action,entity_key,exe_path,command_line,hash) VALUES('2026-12-24T00:00:00.0000000Z','bench','Event','launch','k','C:\x\y.exe','y.exe -a','0000000000000000000000000000000000000000000000000000000000000000');"

function Invoke-Run([string]$mode, [int]$i) {
    $file = Join-Path $root "$mode-$i.db"
    $db = [IntPtr]::Zero
    if ([WinSqlite]::Open($file, [ref]$db) -ne 0) { throw 'open failed' }
    try {
        [WinSqlite]::Run($db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=$mode;")
        [WinSqlite]::Run($db, $schema)
        $lat = New-Object 'double[]' $SingleCommits
        for ($k = 0; $k -lt $SingleCommits; $k++) {
            $t = [Diagnostics.Stopwatch]::GetTimestamp()
            [WinSqlite]::Run($db, "BEGIN;${row}INSERT OR REPLACE INTO event_bookmark VALUES('c',$k);COMMIT;")
            $lat[$k] = ([Diagnostics.Stopwatch]::GetTimestamp() - $t) * $msPerTick
        }
        $sql = "BEGIN;" + ($row * $BatchRows) + "INSERT OR REPLACE INTO event_bookmark VALUES('c',-1);COMMIT;"
        $t = [Diagnostics.Stopwatch]::GetTimestamp()
        [WinSqlite]::Run($db, $sql)
        $batch = ([Diagnostics.Stopwatch]::GetTimestamp() - $t) * $msPerTick
        [pscustomobject]@{ Mode = $mode; Run = $i; Lat = $lat; Median = (Get-Pct $lat 50); P95 = (Get-Pct $lat 95); Max = ($lat | Measure-Object -Maximum).Maximum; BatchMs = $batch }
    } finally { [void][WinSqlite]::Close($db) }
}

$drive = (Get-Item $root).PSDrive.Name
"bench-sqlite-durability: winsqlite3 $([WinSqlite]::Version()), WAL, $Runs runs/mode, $SingleCommits single-row commits + 1 batch of $BatchRows rows per run"
"temp dir drive: ${drive}: (fresh throw-away databases under the temp folder; deleted at the end). Host: $([Environment]::MachineName)"

$all = @()
try {
    for ($i = 1; $i -le $Runs; $i++) {
        foreach ($m in 'NORMAL', 'FULL') { $all += Invoke-Run $m $i }
    }
} finally {
    Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
}

"`nPer-run results (ms): single-commit median / p95 / max, and one batch of $BatchRows rows"
$all | Select-Object Mode, Run, @{n='MedianMs';e={[math]::Round($_.Median,3)}}, @{n='P95Ms';e={[math]::Round($_.P95,3)}}, @{n='MaxMs';e={[math]::Round($_.Max,3)}}, @{n='BatchMs';e={[math]::Round($_.BatchMs,2)}} | Format-Table -AutoSize

"Distribution across the $Runs runs of each mode:"
foreach ($m in 'NORMAL', 'FULL') {
    $r = $all | ? Mode -eq $m
    $med = [double[]]($r | % Median); $pool = [double[]]($r | % { $_.Lat }); $b = [double[]]($r | % BatchMs)
    "{0,-6} per-run median commit ms: min {1:N3} / median {2:N3} / max {3:N3}   pooled {4} commits: p50 {5:N3} p95 {6:N3} p99 {7:N3} max {8:N3}   batch ms: median {9:N2} max {10:N2}" -f `
        $m, ($med | Measure-Object -Minimum).Minimum, (Get-Pct $med 50), ($med | Measure-Object -Maximum).Maximum, $pool.Count, (Get-Pct $pool 50), (Get-Pct $pool 95), (Get-Pct $pool 99), ($pool | Measure-Object -Maximum).Maximum, (Get-Pct $b 50), ($b | Measure-Object -Maximum).Maximum
}
