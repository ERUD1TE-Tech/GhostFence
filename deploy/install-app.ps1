# Installs GhostFence on this computer: builds it, installs the service and the app into Program Files (one Windows permission prompt), and puts a
# GhostFence shortcut on the desktop and in Start. Run again to update. -Remove undoes it. Collected data is kept either way.
# The elevated step runs this checkout's install.ps1 and dist\ binaries: run it only from a checkout other accounts cannot write to.
param([switch]$Remove, [switch]$FreshBaseline)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $env:ProgramFiles 'GhostFence'
$old = Join-Path $env:LOCALAPPDATA 'Programs\GhostFence'   # where the first preview put itself
$links = @(
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'GhostFence.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'GhostFence.lnk'))

function Invoke-Elevated([string]$Script, [string]$Arguments) {
    try { $p = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $PSScriptRoot $Script)`" $Arguments" }
    catch { throw "The Windows permission prompt was not accepted. Nothing was changed. ($($_.Exception.Message))" }
    $p.ExitCode
}

function Stop-Ours([string[]]$Folders) {
    Get-Process -Name 'GhostFence', 'GhostFence.App', 'GhostFence.Host' -ErrorAction SilentlyContinue |
        Where-Object { $path = $_.Path; $path -and ($Folders | Where-Object { $path.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }) } |
        ForEach-Object { Stop-Process -Id $_.Id -Force -Confirm:$false; $_.WaitForExit(10000) | Out-Null }
}

if ($Remove) {
    Stop-Ours $old, $dir
    if ((Invoke-Elevated 'uninstall.ps1' '') -or (Get-Service GhostFence -ErrorAction SilentlyContinue)) { throw 'Uninstall failed; run deploy\uninstall.ps1 from an elevated shell to see why.' }
    foreach ($l in $links) { if (Test-Path -LiteralPath $l) { Remove-Item -LiteralPath $l -Force } }
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
    Write-Output "Removed. Collected data is still in $env:ProgramData\GhostFence."
    return
}

& (Join-Path $PSScriptRoot 'publish.ps1') | Out-Null

Stop-Ours @($old)   # the preview's own monitor holds the pipe names the service needs
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$log = Join-Path ([IO.Path]::GetTempPath()) ('gf-setup-' + [guid]::NewGuid().ToString('N') + '.log')
$code = Invoke-Elevated 'install.ps1' "-Reader $sid -Log `"$log`"$(if ($FreshBaseline) { ' -FreshBaseline' })"
if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log }
if ($code -or (Get-Service GhostFence -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'Install failed. The log above says why.' }

$shell = New-Object -ComObject WScript.Shell
foreach ($l in $links) {
    $s = $shell.CreateShortcut($l)
    # The on-demand task opens the app with administrator rights and no prompt; without it (older install) the shortcut opens the program directly.
    if (Get-ScheduledTask -TaskName 'GhostFence App (open)' -ErrorAction SilentlyContinue) {
        $s.TargetPath = Join-Path $env:SystemRoot 'System32\schtasks.exe'
        $s.Arguments = '/run /tn "GhostFence App (open)"'
        $s.WindowStyle = 7
    }
    else { $s.TargetPath = Join-Path $dir 'GhostFence.App.exe' }
    $s.WorkingDirectory = $dir
    $s.IconLocation = (Join-Path $dir 'GhostFence.App.exe') + ',0'
    $s.Description = 'GhostFence'
    $s.Save()
}
if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
# The alert numbering starts again in the service's new database; a remembered number from the preview would hide notifications.
Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA 'GhostFence\ui-alert-seq.txt') -Force -ErrorAction SilentlyContinue
Start-Process (Join-Path $dir 'GhostFence.App.exe')
Write-Output "Installed to $dir. Shortcuts: $($links -join ', ')"
