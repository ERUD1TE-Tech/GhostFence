# Self-check for deploy\PathSafe.ps1. No elevation; works only inside a temp folder.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\PathSafe.ps1')
$root = Join-Path $env:TEMP ("gf-pathsafe-" + [guid]::NewGuid().ToString('N'))
$fail = 0
function Expect($label, $reason, [bool]$wantRefusal) {
    $ok = ([bool]$reason) -eq $wantRefusal
    if (-not $ok) { $script:fail++ }
    '{0,-4} {1}  -> {2}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $label, $(if ($reason) { $reason } else { 'allowed' })
}
try {
    $real = Join-Path $root 'real'; $good = Join-Path $root 'GhostFence'; $link = Join-Path $root 'link'
    New-Item -ItemType Directory -Force $real, $good | Out-Null
    New-Item -ItemType Junction -Path $link -Target $real | Out-Null
    Expect 'normal folder' (Get-UnsafePathReason $good) $false
    Expect 'not-yet-existing folder' (Get-UnsafePathReason (Join-Path $root 'new')) $false
    Expect 'junction itself' (Get-UnsafePathReason $link) $true
    Expect 'child of junction (ancestor link)' (Get-UnsafePathReason (Join-Path $link 'x')) $true
    Expect 'non-canonical (..)' (Get-UnsafePathReason "$good\..\GhostFence") $true
    Expect 'relative path' (Get-UnsafePathReason 'foo\bar') $true
    Expect 'drive root' (Get-UnsafePathReason "$env:SystemDrive\") $true
    Expect 'Windows dir' (Get-UnsafePathReason $env:SystemRoot) $true
    Expect 'Program Files' (Get-UnsafePathReason $env:ProgramFiles) $true
    Expect 'user profile' (Get-UnsafePathReason $env:USERPROFILE) $true
    Expect 'C:\Users' (Get-UnsafePathReason (Split-Path $env:USERPROFILE)) $true
    Expect 'ProgramData itself' (Get-UnsafePathReason $env:ProgramData) $true
    Expect 'ProgramData\GhostFence' (Get-UnsafePathReason (Join-Path $env:ProgramData 'GhostFence')) $false
} finally {
    if (Test-Path -LiteralPath $link) { (Get-Item -LiteralPath $link -Force).Delete() }   # remove the junction only, never its target
    if ($root.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $root)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
if ($fail) { "FAILED: $fail" ; exit 1 } else { 'All path-safety checks passed.' }
