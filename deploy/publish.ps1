<#
 Builds the deployable form: single-file, self-contained, UNCOMPRESSED (compressed measured 126 MB peak vs 59 MB),
 with e_sqlite3.dll beside the exe. Output: ..\dist\  (GhostFence.Host.exe, ghostfence.exe, GhostFence.App.exe, e_sqlite3.dll)
 The app is single-file too but uses the installed .NET desktop runtime.
 Needs no elevation.
#>
[CmdletBinding()]
param([string]$Out)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $Out) { $Out = Join-Path $here '..\dist' }
$root = Resolve-Path (Join-Path $here '..')
$common = @('-c', 'Release', '-r', 'win-x64', '--self-contained', '-p:PublishSingleFile=true',
            '-p:EnableCompressionInSingleFile=false', '-p:TieredPGO=false', '-nologo', '-v', 'q')
$stage = Join-Path ([IO.Path]::GetTempPath()) ('gf-pub-' + [guid]::NewGuid().ToString('N'))
try {
    foreach ($p in 'GhostFence.Host', 'GhostFence.Cli') {
        & dotnet publish (Join-Path $root "src\$p") @common -o (Join-Path $stage $p)
        if ($LASTEXITCODE) { throw "publish failed for $p" }
    }
    & dotnet publish (Join-Path $root 'src\GhostFence.App') -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -nologo -v q -o (Join-Path $stage 'GhostFence.App')
    if ($LASTEXITCODE) { throw 'publish failed for GhostFence.App' }
    New-Item -ItemType Directory -Force $Out | Out-Null
    Copy-Item (Join-Path $stage 'GhostFence.App\GhostFence.App.exe') $Out -Force
    Copy-Item (Join-Path $stage 'GhostFence.Host\GhostFence.Host.exe') $Out -Force
    Copy-Item (Join-Path $stage 'GhostFence.Cli\GhostFence.Cli.exe') (Join-Path $Out 'ghostfence.exe') -Force
    $sqlite = Get-ChildItem (Join-Path $stage 'GhostFence.Host') -Filter 'e_sqlite3.dll' -Recurse | Select-Object -First 1
    if (-not $sqlite) { throw 'e_sqlite3.dll was not produced; the single file cannot open the database without it' }
    Copy-Item $sqlite.FullName $Out -Force
    Get-ChildItem $Out | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
}
finally { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue }
