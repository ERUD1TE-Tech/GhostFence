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
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) { throw 'Removing a service needs an elevated shell. Open PowerShell as Administrator and run this again.' }

$svc = Get-Service $name -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped' -and $PSCmdlet.ShouldProcess($name, 'Stop the service')) { Stop-Service $name; $svc.WaitForStatus('Stopped', '00:00:30') }
    if ($PSCmdlet.ShouldProcess($name, 'Delete the service')) { & sc.exe delete $name | Out-Null; if ($LASTEXITCODE) { throw "sc.exe delete failed with exit code $LASTEXITCODE" } }
} else { Write-Host "Service $name is not installed." }

if ($PSCmdlet.ShouldProcess('HKLM Run', 'Remove the sign-in entry')) { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'GhostFence' -ErrorAction SilentlyContinue }
if ((Test-Path $InstallDir) -and $PSCmdlet.ShouldProcess($InstallDir, 'Remove program files')) { Remove-Item $InstallDir -Recurse -Force }
if (Test-Path $DataDir) {
    if ($PurgeData) {
        if ($PSCmdlet.ShouldProcess($DataDir, 'DELETE collected data, including the audit ledger')) { Remove-Item $DataDir -Recurse -Force }
    } else { Write-Host "Kept your data in $DataDir (use -PurgeData to delete the database and audit ledger)." }
}
