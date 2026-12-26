<#
 Installs or upgrades GhostFence as a Windows service.  Run from an ELEVATED PowerShell.

   .\deploy\publish.ps1            # build ..\dist first (no elevation needed)
   .\deploy\install.ps1 -WhatIf    # show exactly what would change (no elevation needed)
   .\deploy\install.ps1            # install / upgrade, start, and verify through the real pipe

 -Reader lets one non-administrator account read status, so the app can show it without elevation (decisions still need it).
 Runs as LocalSystem: seeing every process, scheduled task and the Security log needs it.
 Idempotent: running it again is an upgrade; collected data (ProgramData\GhostFence) is never touched.
 Recovery: delayed auto-start; restart after 5 s, 30 s, then 60 s; failure counter resets after 24 h.
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$Source, [string]$InstallDir = (Join-Path $env:ProgramFiles 'GhostFence'),
      [ValidatePattern('^S-1-[0-9-]+$')][string]$Reader, [string]$Log,
      [switch]$FreshBaseline)   # sets the collected data aside (ghostfence.db.<time>.bak) and takes a new first snapshot
$ErrorActionPreference = 'Stop'
if ($Log) { Start-Transcript -LiteralPath $Log | Out-Null }
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Source) { $Source = Join-Path $here '..\dist' }
$name = 'GhostFence'
. (Join-Path $here 'PathSafe.ps1')
$files = 'GhostFence.Host.exe', 'ghostfence.exe', 'GhostFence.App.exe', 'e_sqlite3.dll'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) {
    throw 'Installing a service needs an elevated shell. Open PowerShell as Administrator and run this again (use -WhatIf to preview without elevation).'
}
foreach ($f in $files) {
    if (-not (Test-Path (Join-Path $Source $f))) { throw "Missing $f in $Source. Run deploy\publish.ps1 first." }
}

function Invoke-Sc {   # fixed arguments only: nothing from the environment or the database ever reaches a command line
    param([string[]]$Arguments)
    & sc.exe @Arguments | Out-Null
    if ($LASTEXITCODE) { throw "sc.exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

$exe = Join-Path $InstallDir 'GhostFence.Host.exe'
$svc = Get-Service $name -ErrorAction SilentlyContinue
$upgrade = [bool]$svc

if ($svc -and $svc.Status -ne 'Stopped' -and $PSCmdlet.ShouldProcess($name, 'Stop the running service for upgrade')) {
    Stop-Service $name
    $svc.WaitForStatus('Stopped', '00:00:30')
}

Get-Process -Name 'GhostFence.App' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir + '\', [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { if ($PSCmdlet.ShouldProcess('GhostFence window', 'Close for upgrade')) { Stop-Process -Id $_.Id -Force -Confirm:$false; $_.WaitForExit(10000) | Out-Null } }

if ($PSCmdlet.ShouldProcess($InstallDir, 'Copy program files')) {
    Assert-SafePath $InstallDir
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Assert-SafePath $InstallDir   # again after creation: nothing may have turned it into a link
    # Owner and ACL on the still-empty folder BEFORE any file lands in it. SYSTEM and Administrators modify; Users read/execute only.
    & icacls.exe $InstallDir /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE) { throw "icacls /setowner failed with exit code $LASTEXITCODE" }
    & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE) { throw "icacls failed with exit code $LASTEXITCODE" }
    foreach ($f in $files) { Copy-Item (Join-Path $Source $f) $InstallDir -Force }
}
# The service binary runs as SYSTEM, so only SYSTEM and Administrators may modify it (Users: read/execute only).
# Start the app (in the tray, no window) when anyone signs in: a machine-wide Run entry, so every profile gets it. The service itself already starts at boot.
$appExe = Join-Path $InstallDir 'GhostFence.App.exe'
if ($PSCmdlet.ShouldProcess('Task Scheduler', 'Start the GhostFence app at sign-in with administrator rights (no prompt), and an on-demand copy for shortcuts')) {
    # The app only gets decisions through when it runs as administrator. A task set to run with highest privileges opens it that way with no
    # prompt each time. The program is in the admin-only install folder, so the task cannot be pointed at something else by a standard user.
    # For a standard user the same task simply runs with that user's normal rights.
    $registered = $false
    try {
        $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName 'GhostFence App' -Force -Principal $principal -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtLogOn) `
            -Action (New-ScheduledTaskAction -Execute $appExe -Argument '--background' -WorkingDirectory $InstallDir) | Out-Null
        Register-ScheduledTask -TaskName 'GhostFence App (open)' -Force -Principal $principal -Settings $settings `
            -Action (New-ScheduledTaskAction -Execute $appExe -WorkingDirectory $InstallDir) | Out-Null
        # A standard-token process may not start an administrator-registered task by default. Let signed-in users start this one (read and execute only);
        # all it does is open the GhostFence window, with no arguments, from the admin-only install folder.
        $sch = New-Object -ComObject Schedule.Service
        $sch.Connect()
        $sch.GetFolder('\').GetTask('GhostFence App (open)').SetSecurityDescriptor('D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)', 0)
        $registered = $true
    }
    catch { Write-Warning "Could not register the sign-in tasks ($($_.Exception.Message)). The ordinary sign-in entry stays; decisions then need 'Restart as administrator'." }
    $runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    if ($registered) { Remove-ItemProperty -Path $runKey -Name 'GhostFence' -ErrorAction SilentlyContinue }   # one start path only: two would race for the single window
    else { Set-ItemProperty -Path $runKey -Name 'GhostFence' -Value ('"{0}" --background' -f $appExe) }
}

if ($PSCmdlet.ShouldProcess($name, $(if ($upgrade) { 'Reconfigure the service' } else { 'Create the service' }))) {
    if ($upgrade) { Invoke-Sc @('config', $name, 'binPath=', "`"$exe`"") }
    else {
        New-Service -Name $name -BinaryPathName "`"$exe`"" -DisplayName 'GhostFence host monitor' -StartupType Automatic `
            -Description 'Local-first host intelligence: watches persistence and security-control changes and groups them into explainable incidents.' | Out-Null
    }
    Invoke-Sc @('config', $name, 'start=', 'delayed-auto')
    Invoke-Sc @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
    Invoke-Sc @('failureflag', $name, '1')            # recovery also applies when the process exits with an error, not only on a crash
    Invoke-Sc @('sidtype', $name, 'unrestricted')
}

if ($Reader) {
    $data = Join-Path $env:ProgramData 'GhostFence'
    if ($PSCmdlet.ShouldProcess($data, "Lock the data folder and let $Reader read status")) {
        New-Item -ItemType Directory -Force $data | Out-Null
        Assert-SafePath $data
        & icacls.exe $data /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE) { throw "icacls /setowner failed with exit code $LASTEXITCODE" }
        & icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw "icacls failed with exit code $LASTEXITCODE" }
        $cfg = Join-Path $data 'config.json'
        if (Test-Path -LiteralPath $cfg) { Remove-Item -LiteralPath $cfg -Force }   # never write through something planted there
        @{ readers = @($Reader) } | ConvertTo-Json | Set-Content -LiteralPath $cfg -Encoding ascii
    }
}

if ($PSCmdlet.ShouldProcess($name, 'Start the service and verify it answers on the local API')) {
    $db = Join-Path $env:ProgramData 'GhostFence\ghostfence.db'
    if ($FreshBaseline) {
        # Set aside, not deleted: the data directory is already locked to SYSTEM and Administrators, and the old record stays readable.
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        foreach ($f in $db, "$db-wal", "$db-shm") { if (Test-Path -LiteralPath $f) { Move-Item -LiteralPath $f "$f.$stamp.bak" -Force } }
    }
    # Record GhostFence's own files (path + hash) before the service starts, so an update never alerts about itself (docs/DESIGN.md 9o).
    # Only when the data already exists: on a first install the first snapshot already contains them.
    if (Test-Path -LiteralPath $db) {
        & (Join-Path $InstallDir 'ghostfence.exe') self set --dir $InstallDir --db $db
        if ($LASTEXITCODE) { Write-Warning 'Could not record GhostFence''s own files; the next start may alert about GhostFence itself.' }
    }
    # A first snapshot is taken now: with the window open, GhostFence does not later report itself as a new program.
    $window = if (-not (Test-Path -LiteralPath $db)) { Start-Process (Join-Path $InstallDir 'GhostFence.App.exe') -PassThru }
    try {
    Start-Service $name
    (Get-Service $name).WaitForStatus('Running', '00:00:30')
    # "Running" is not "monitoring": ask the monitor itself, over its own pipe (running ghostfence.exe here would make it report itself).
    # The API opens after the first snapshot, and the monitor's own heartbeat row appears a moment after that: wait for both.
    $health = $null
    foreach ($i in 1..240) {
        $pipe = New-Object IO.Pipes.NamedPipeClientStream('.', 'ghostfence', [IO.Pipes.PipeDirection]::InOut)
        try {
            $pipe.Connect(1000)
            $ask = New-Object IO.StreamWriter($pipe); $ask.AutoFlush = $true; $ask.WriteLine('{"v":1,"id":1,"method":"health"}')
            $rows = ((New-Object IO.StreamReader($pipe)).ReadLine() | ConvertFrom-Json).result
            if ($rows | Where-Object name -eq 'host') { $health = $rows; break }
        }
        catch [TimeoutException], [IO.IOException] { }
        finally { $pipe.Dispose() }
        Start-Sleep 1
    }
    }
    finally { if ($window) { Stop-Process -Id $window.Id -Force -Confirm:$false -ErrorAction SilentlyContinue } }   # or the caller waits on it forever
    if (-not $health) { Write-Error 'The service is Running but did not report itself on the local API within 4 minutes. Check the Windows Event Log (Application) for GhostFence.'; exit 1 }
    Write-Host "GhostFence is monitoring. Health:"
    $health | ForEach-Object { '  {0,-12} {1,-60} {2}' -f $_.status, $_.name, $_.detail }
    $bad = @($health | Where-Object { $_.status -notin 'ok' })
    if ($bad.Count) { Write-Warning "$($bad.Count) health item(s) are not ok (for example Sysmon is optional and shows unavailable when it is not installed). Nothing is hidden: ghostfence status shows them all." }
}
