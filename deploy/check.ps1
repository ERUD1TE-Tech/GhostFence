<#
 Full pre-merge check: builds EVERY project (the tests do not reference the Host or CLI, so a test run alone can
 miss a compile break there) and then runs the test suite. Projects are built one at a time on purpose.
#>
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$root = Resolve-Path (Join-Path $here '..')
foreach ($p in 'GhostFence.Safety', 'GhostFence.Engine', 'GhostFence.Host', 'GhostFence.Cli', 'GhostFence.Client', 'GhostFence.Replay') {
    & dotnet build (Join-Path $root "src\$p") -nologo -v q -warnaserror
    if ($LASTEXITCODE) { throw "build failed: $p" }
}
& dotnet test (Join-Path $root 'tests\GhostFence.Tests') -nologo
if ($LASTEXITCODE) { throw 'tests failed' }
