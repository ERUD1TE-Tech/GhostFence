<#
 WCAG 2.x contrast ratios for the GhostFence app theme. Reads the colour table straight from
 src/GhostFence.App/App.xaml.cs (the Set("Key", "#light", "#dark") lines), so it never drifts from the app.
 Translucent colours (Surface, Raised, Edge, AccentSoft) are composited over the opaque Bg colour first; in the dark theme the real
 background is a picture, so those rows are an approximation (the picture is darker than #0B0E12 in the places text sits, see A11Y_REPORT.md).
 Text needs 4.5:1 (AA); large text and meaningful non-text parts need 3:1.
 usage: pwsh/powershell deploy\bench\contrast.ps1 [-Markdown]
#>
param([switch]$Markdown)
$src = Join-Path $PSScriptRoot '..\..\src\GhostFence.App\App.xaml.cs'
$text = [IO.File]::ReadAllText((Resolve-Path $src).Path)
$theme = @{ Light = @{}; Dark = @{} }
foreach ($m in [regex]::Matches($text, 'Set\("(\w+)",\s*"(#[0-9A-Fa-f]{6,8})",\s*"(#[0-9A-Fa-f]{6,8})"\)')) {
    $theme.Light[$m.Groups[1].Value] = $m.Groups[2].Value; $theme.Dark[$m.Groups[1].Value] = $m.Groups[3].Value
}
# The dark theme replaces Surface with a gradient wash (#13FFFFFF at the top, #08FFFFFF at the bottom); use the stronger end (worst case for light text is the lighter one).
$theme.Dark['Surface'] = '#13FFFFFF'

function Rgba([string]$hex) {
    $h = $hex.TrimStart('#')
    if ($h.Length -eq 6) { $h = 'FF' + $h }
    @{ A = [Convert]::ToInt32($h.Substring(0, 2), 16) / 255.0; R = [Convert]::ToInt32($h.Substring(2, 2), 16); G = [Convert]::ToInt32($h.Substring(4, 2), 16); B = [Convert]::ToInt32($h.Substring(6, 2), 16) }
}
function Over($top, $under) {   # composite $top over an opaque $under
    @{ A = 1.0; R = $top.A * $top.R + (1 - $top.A) * $under.R; G = $top.A * $top.G + (1 - $top.A) * $under.G; B = $top.A * $top.B + (1 - $top.A) * $under.B }
}
function Lum($c) {
    $f = { param($v) $s = $v / 255.0; if ($s -le 0.03928) { $s / 12.92 } else { [math]::Pow(($s + 0.055) / 1.055, 2.4) } }
    0.2126 * (& $f $c.R) + 0.7152 * (& $f $c.G) + 0.0722 * (& $f $c.B)
}
function Ratio($a, $b) { $l1 = Lum $a; $l2 = Lum $b; if ($l1 -lt $l2) { $l1, $l2 = $l2, $l1 }; ($l1 + 0.05) / ($l2 + 0.05) }

# (foreground, background, what it is, minimum). Background names may be "Raised/Surface" = Raised over Surface over Bg.
$pairs = @(
    @('Text',   'Bg',      'Body text on the window',                         4.5),
    @('Text',   'Surface', 'Body text on a card',                             4.5),
    @('Text',   'Raised',  'Button label on a card',                          4.5),
    @('Text2',  'Bg',      'Quiet text on the window',                        4.5),
    @('Text2',  'Surface', 'Quiet text on a card (Evidence, paths, ages)',    4.5),
    @('Text2',  'Rail',    'Quiet text in the title bar and left rail',       4.5),
    @('Text',   'Rail',    'Monitor card text in the left rail',              4.5),
    @('Accent', 'Bg',      'Accent text on the window',                       4.5),
    @('Accent', 'Surface', 'Accent text on a card (kind line, counts)',  4.5),
    @('Accent', 'Rail',    'Accent text on the rail ("FENCE")',               4.5),
    @('Accent', 'AccentSoft', 'Chosen button / current page label',           4.5),
    @('Alert',  'Surface', 'HIGH chip word on a card',                        4.5),
    @('Alert',  'Bg',      'Alert text on the window',                        4.5),
    @('Rail',   'Alert',   'CRITICAL chip word on its red fill',              4.5),
    @('Pos',    'Rail',    'Monitoring dot (non-text)',                       3.0),
    @('Alert',  'Rail',    'Not-watching dot (non-text)',                     3.0),
    @('Accent', 'Bg',      'Keyboard-focus ring against the window (non-text)', 3.0),
    @('Alert',  'Bg',      'Critical/High card edge against the window (non-text)', 3.0),
    @('Text',   'AccentSoft', 'Settings: text on the chosen level card',      4.5),
    @('Text2',  'AccentSoft', 'Settings: quiet line on the chosen level card', 4.5),
    @('Text2',  'Surface', 'Settings: off-switch outline and knob (non-text)', 3.0),
    @('Accent', 'Surface', 'Settings: on-switch outline and knob (non-text)',  3.0)
)
function Pick($set, [string]$name) {
    $bg = Rgba $set['Bg']
    if ($name -eq 'Accent' -or $name -eq 'Alert' -or $name -eq 'Text' -or $name -eq 'Text2' -or $name -eq 'Pos' -or $name -eq 'Rail' -or $name -eq 'Bg') { return Over (Rgba $set[$name]) $bg }
    $surface = Over (Rgba $set['Surface']) $bg
    if ($name -eq 'Surface') { return $surface }
    if ($name -eq 'Raised') { return Over (Rgba $set['Raised']) $surface }
    if ($name -eq 'AccentSoft') { return Over (Rgba $set['AccentSoft']) $surface }
}
$rows = foreach ($mode in 'Dark', 'Light') {
    foreach ($p in $pairs) {
        $set = $theme[$mode]
        $fg = Pick $set $p[0]; $bgc = Pick $set $p[1]
        # a text colour with its own alpha is composited over the background it sits on
        if ($p[0] -in 'Text', 'Text2', 'Accent', 'Alert', 'Pos') { $fg = Over (Rgba $set[$p[0]]) $bgc }
        $r = Ratio $fg $bgc
        [pscustomobject]@{ Theme = $mode; Pair = "$($p[0]) on $($p[1])"; Use = $p[2]; Ratio = [math]::Round($r, 2); Needs = $p[3]; Result = $(if ($r -ge $p[3]) { 'pass' } else { 'FAIL' }) }
    }
}
if ($Markdown) {
    '| Theme | Pair | Use | Ratio | Needs | Result |'; '|---|---|---|---|---|---|'
    $rows | ForEach-Object { "| $($_.Theme) | $($_.Pair) | $($_.Use) | $($_.Ratio) | $($_.Needs) | $($_.Result) |" }
} else { $rows | Format-Table -AutoSize | Out-String -Width 200 }
if ($rows | Where-Object Result -eq 'FAIL') { exit 1 }
