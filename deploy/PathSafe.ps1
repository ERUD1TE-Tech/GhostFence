# Shared path-safety check, dot-sourced by install.ps1 and uninstall.ps1 (GF-016).
# Get-UnsafePathReason returns $null when the path is fine to create/own/delete, else a short reason.
function Get-UnsafePathReason {
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.Path]::IsPathRooted($Path)) { return 'path is not absolute' }
    $trim = $Path.TrimEnd('\', '/')
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if ($trim -ne $full) { return "path is not canonical (resolves to $full)" }
    if ($full -match '^[A-Za-z]:$' -or $full -match '^\\\\') { return 'path is a drive or share root' }
    if (-not [IO.Path]::GetDirectoryName($full)) { return 'path is a drive root' }
    $protected = @($env:SystemRoot, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData,
                   $env:USERPROFILE, $env:PUBLIC, $env:SystemDrive, $env:LOCALAPPDATA, $env:APPDATA)
    if ($env:USERPROFILE) { $protected += [IO.Path]::GetDirectoryName($env:USERPROFILE.TrimEnd('\')) }   # e.g. C:\Users
    foreach ($p in $protected) {
        if ($p -and $full -ieq $p.TrimEnd('\', '/')) { return "path is a protected system or profile folder ($p)" }
    }
    # A reparse point on the path or any existing ancestor could redirect a delete or ACL change elsewhere.
    for ($cur = $full; $cur; $cur = [IO.Path]::GetDirectoryName($cur)) {
        if (Test-Path -LiteralPath $cur) {
            if ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return "$cur is a link (reparse point)" }
        }
    }
    $null
}
function Assert-SafePath {
    param([Parameter(Mandatory)][string]$Path)
    $r = Get-UnsafePathReason -Path $Path
    if ($r) { throw "Refusing to use '$Path': $r." }
}
