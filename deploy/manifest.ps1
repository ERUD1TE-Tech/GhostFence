<#
.SYNOPSIS
  Integrity manifest for a build/publish folder. NOT a signature: it proves nothing
  about who produced the files, only lets you detect later changes against a manifest
  you trust separately.
.EXAMPLE
  powershell -File deploy/manifest.ps1 -Path .\out
  powershell -File deploy/manifest.ps1 -Path .\out -Verify
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Path,
  [switch]$Verify,
  [string]$ManifestName = 'manifest.json'
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Path).Path.TrimEnd('\')
$manifestPath = Join-Path $root $ManifestName

function Get-Entries {
  Get-ChildItem -LiteralPath $root -Recurse -File |
    Where-Object { $_.FullName -ne $manifestPath } |
    Sort-Object FullName |
    ForEach-Object {
      [ordered]@{
        path   = $_.FullName.Substring($root.Length + 1).Replace('\', '/')
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        size   = $_.Length
      }
    }
}

if ($Verify) {
  $m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  $expected = @{}; foreach ($f in $m.files) { $expected[$f.path] = $f }
  $bad = 0
  foreach ($e in Get-Entries) {
    if (-not $expected.ContainsKey($e.path)) { Write-Output "EXTRA    $($e.path)"; $bad++; continue }
    $x = $expected[$e.path]; $expected.Remove($e.path)
    if ($x.sha256 -ne $e.sha256 -or $x.size -ne $e.size) { Write-Output "MISMATCH $($e.path)"; $bad++ }
  }
  foreach ($k in $expected.Keys) { Write-Output "MISSING  $k"; $bad++ }
  Write-Output "checked against manifest (git $($m.gitCommit)); problems: $bad"
  if ($bad) { exit 1 } else { exit 0 }
}

$commit = (& git rev-parse HEAD 2>$null); if ($LASTEXITCODE -ne 0) { $commit = 'unknown' }
$dirty  = [bool](& git status --porcelain 2>$null)
$files  = @(Get-Entries)
[ordered]@{
  schema     = 1
  generated  = (Get-Date).ToUniversalTime().ToString('o')
  gitCommit  = $commit
  gitDirty   = $dirty
  tools      = [ordered]@{
    dotnetSdk  = (& dotnet --version)
    powershell = $PSVersionTable.PSVersion.ToString()
    os         = [Runtime.InteropServices.RuntimeInformation]::OSDescription
  }
  note       = 'Integrity listing only. Not signed. Not an SBOM attestation.'
  fileCount  = $files.Count
  files      = $files
} | ConvertTo-Json -Depth 5 | ForEach-Object { [IO.File]::WriteAllText($manifestPath, $_, (New-Object Text.UTF8Encoding $false)) }
Write-Output "wrote $manifestPath ($($files.Count) files)"