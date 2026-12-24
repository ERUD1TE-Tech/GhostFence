# Builds the app's artwork from the project icon (docs\brand\ghostfence-icon.png: the hooded shield with the padlock, transparent outside):
#   src\GhostFence.App\emblem.png      the icon centred on a square transparent canvas (window, rail)
#   src\GhostFence.App\ghostfence.ico  16 to 256 px for the exe, the shortcuts and the tray
# Run again after changing the icon.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent $PSScriptRoot
$app = Join-Path $root 'src\GhostFence.App'
$icon = [Drawing.Image]::FromFile((Join-Path $root 'docs\brand\ghostfence-icon.png'))

# The icon scaled to fit a square canvas of $Size with $Pad pixels around it, keeping its proportions, on a transparent background.
function New-Square([int]$Size, [int]$Pad) {
    $bmp = New-Object Drawing.Bitmap $Size, $Size, ([Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = 'HighQualityBicubic'; $g.PixelOffsetMode = 'HighQuality'; $g.SmoothingMode = 'AntiAlias'
    $room = $Size - 2 * $Pad
    $scale = [Math]::Min($room / $icon.Width, $room / $icon.Height)
    $w = $icon.Width * $scale; $h = $icon.Height * $scale
    $g.DrawImage($icon, [single](($Size - $w) / 2), [single](($Size - $h) / 2), [single]$w, [single]$h)
    $g.Dispose()
    $bmp
}

$emblem = New-Square 720 40
$emblem.Save((Join-Path $app 'emblem.png'), [Drawing.Imaging.ImageFormat]::Png)
$emblem.Dispose()

# ICO entries: classic 32-bit bitmaps up to 64 px (System.Drawing reads those for the tray), PNG for the large ones.
$images = foreach ($size in 16, 20, 24, 32, 48, 64, 128, 256) {
    $square = New-Square $size $(if ($size -lt 32) { 0 } else { [int]($size / 16) })
    $ms = New-Object IO.MemoryStream
    if ($size -le 64) {
        $w = New-Object IO.BinaryWriter $ms
        $w.Write([int]40); $w.Write([int]$size); $w.Write([int](2 * $size)); $w.Write([int16]1); $w.Write([int16]32)
        foreach ($i in 1..6) { $w.Write([int]0) }
        for ($y = $size - 1; $y -ge 0; $y--) { for ($x = 0; $x -lt $size; $x++) { $w.Write([int]$square.GetPixel($x, $y).ToArgb()) } }
        $w.Write((New-Object byte[] ([int][Math]::Ceiling($size / 32.0) * 4 * $size)))   # AND mask: unused with alpha
        $w.Flush()
    }
    else { $square.Save($ms, [Drawing.Imaging.ImageFormat]::Png) }
    $square.Dispose()
    [pscustomobject]@{ Size = $size; Bytes = $ms.ToArray() }
}
$out = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $out
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($i in $images) {
    $side = [byte]($(if ($i.Size -ge 256) { 0 } else { $i.Size }))
    $w.Write($side); $w.Write($side); $w.Write([byte]0); $w.Write([byte]0); $w.Write([int16]1); $w.Write([int16]32)
    $w.Write([int]$i.Bytes.Length); $w.Write([int]$offset)
    $offset += $i.Bytes.Length
}
foreach ($i in $images) { $w.Write([byte[]]$i.Bytes) }
$w.Flush()
[IO.File]::WriteAllBytes((Join-Path $app 'ghostfence.ico'), $out.ToArray())
$icon.Dispose()
Get-ChildItem (Join-Path $app 'emblem.png'), (Join-Path $app 'ghostfence.ico') | ForEach-Object { '{0}  {1:N0} KB' -f $_.Name, ($_.Length / 1KB) }
