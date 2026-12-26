<#
 Removes the GhostFence service and program files.  Run from an ELEVATED PowerShell.
 Collected data (database, audit ledger, quarantine) is KEPT unless you pass -PurgeData.
   .\deploy\uninstall.ps1 -WhatIf     # preview, no elevation needed
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$InstallDir = (Join-Path $env:ProgramFiles 'GhostFence'),
      [string]$DataDir = (Join-Path $env:ProgramData 'GhostFence'),
      [switch]$PurgeData)
$ErrorActionPreference = 'Stop'
$name = 'GhostFence'
. (Join-Path $PSScriptRoot 'PathSafe.ps1')
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { throw 'Removing a service needs an elevated shell. Open PowerShell as Administrator and run this again.' }

$svc = Get-Service $name -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped' -and $PSCmdlet.ShouldProcess($name, 'Stop the service')) { Stop-Service $name; $svc.WaitForStatus('Stopped', '00:00:30') }
    if ($PSCmdlet.ShouldProcess($name, 'Delete the service')) { & sc.exe delete $name | Out-Null; if ($LASTEXITCODE) { throw "sc.exe delete failed with exit code $LASTEXITCODE" } }
} else { Write-Host "Service $name is not installed." }

if ($PSCmdlet.ShouldProcess('HKLM Run', 'Remove the sign-in entry')) { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'GhostFence' -ErrorAction SilentlyContinue }
if ($PSCmdlet.ShouldProcess('Task Scheduler', 'Remove the GhostFence app tasks')) { foreach ($t in 'GhostFence App', 'GhostFence App (open)') { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue } }
if (Test-Path -LiteralPath $InstallDir) {
    Assert-SafePath $InstallDir
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Remove the files the installer wrote')) {
        # Only what install.ps1 copied; the folder goes only if nothing else is left in it.
        foreach ($f in 'GhostFence.Host.exe', 'ghostfence.exe', 'GhostFence.App.exe', 'e_sqlite3.dll') { Remove-Item -LiteralPath (Join-Path $InstallDir $f) -Force -ErrorAction SilentlyContinue }
        if (-not (Get-ChildItem -LiteralPath $InstallDir -Force)) { Remove-Item -LiteralPath $InstallDir -Force }
        else { Write-Warning "$InstallDir still holds files GhostFence did not install; left in place." }
    }
}
if (Test-Path -LiteralPath $DataDir) {
    if ($PurgeData) {
        Assert-SafePath $DataDir
        $expected = Join-Path $env:ProgramData 'GhostFence'
        $marked = (Test-Path -LiteralPath (Join-Path $DataDir 'ghostfence.db')) -or (Test-Path -LiteralPath (Join-Path $DataDir 'config.json'))
        if ($DataDir.TrimEnd('\') -ine $expected -and -not $marked) { throw "Refusing -PurgeData: $DataDir is not $expected and has no GhostFence marker (ghostfence.db or config.json)." }
        if ($PSCmdlet.ShouldProcess($DataDir, 'DELETE collected data, including the audit ledger')) { Remove-Item -LiteralPath $DataDir -Recurse -Force }
    } else { Write-Host "Kept your data in $DataDir (use -PurgeData to delete the database and audit ledger)." }
}
