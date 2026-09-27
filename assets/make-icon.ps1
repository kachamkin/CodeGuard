# Генерирует assets\CodeGuard.ico (замок) в нескольких размерах для заголовка окна компоненты.
# Однократный шаг: результат коммитится и встраивается в DLL как ресурс. Запуск: powershell -File make-icon.ps1
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

function New-LockBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = $size / 32.0

    $body = [System.Drawing.Color]::FromArgb(255, 37, 99, 235)     # синий
    $shackle = [System.Drawing.Color]::FromArgb(255, 148, 163, 184) # серый

    # Дужка замка (верхняя полуокружность)
    $pen = New-Object System.Drawing.Pen $shackle, ([single](3.6 * $s))
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawArc($pen, [single](9 * $s), [single](5 * $s), [single](14 * $s), [single](16 * $s), 180, 180)

    # Корпус (скруглённый прямоугольник)
    $x = 6.5 * $s; $y = 14.5 * $s; $w = 19 * $s; $h = 13.5 * $s; $r = 3 * $s
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $path.AddArc([single]$x, [single]$y, [single]$d, [single]$d, 180, 90)
    $path.AddArc([single]($x + $w - $d), [single]$y, [single]$d, [single]$d, 270, 90)
    $path.AddArc([single]($x + $w - $d), [single]($y + $h - $d), [single]$d, [single]$d, 0, 90)
    $path.AddArc([single]$x, [single]($y + $h - $d), [single]$d, [single]$d, 90, 90)
    $path.CloseFigure()
    $brush = New-Object System.Drawing.SolidBrush $body
    $g.FillPath($brush, $path)

    # Замочная скважина
    $hole = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
    $g.FillEllipse($hole, [single](13.7 * $s), [single](18 * $s), [single](4.6 * $s), [single](4.6 * $s))
    $g.FillRectangle($hole, [single](15.3 * $s), [single](21 * $s), [single](1.4 * $s), [single](4 * $s))

    $g.Dispose()
    return $bmp
}

# ICONIMAGE (BITMAPINFOHEADER + BGRA снизу-вверх + пустая AND-маска) для одного размера
function Get-IconImageBytes([System.Drawing.Bitmap]$bmp) {
    $w = $bmp.Width; $h = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
    $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $pixels = New-Object byte[] ($data.Stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $pixels, 0, $pixels.Length)
    $bmp.UnlockBits($data)

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    # BITMAPINFOHEADER
    $bw.Write([int]40); $bw.Write([int]$w); $bw.Write([int]($h * 2))
    $bw.Write([int16]1); $bw.Write([int16]32); $bw.Write([int]0)
    $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0)
    # Цвет: строки снизу вверх
    for ($row = $h - 1; $row -ge 0; $row--) {
        $bw.Write($pixels, $row * $data.Stride, $w * 4)
    }
    # AND-маска: нули (прозрачность через альфу), строки выровнены по 4 байта
    $maskRow = [math]::Floor(($w + 31) / 32) * 4
    $bw.Write((New-Object byte[] ($maskRow * $h)), 0, $maskRow * $h)
    $bw.Flush()
    return , $ms.ToArray()   # запятая — чтобы вернулся byte[], а не развёрнутый Object[]
}

$sizes = @(16, 24, 32, 48)
$images = foreach ($size in $sizes) {
    $bmp = New-LockBitmap $size
    $bytes = Get-IconImageBytes $bmp
    $bmp.Dispose()
    [pscustomobject]@{ Size = $size; Bytes = $bytes }
}

$out = Join-Path $PSScriptRoot "CodeGuard.ico"
$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
# ICONDIR
$bw.Write([int16]0); $bw.Write([int16]1); $bw.Write([int16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($img in $images) {
    $b = if ($img.Size -ge 256) { 0 } else { $img.Size }
    $bw.Write([byte]$b); $bw.Write([byte]$b); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([int16]1); $bw.Write([int16]32)
    $bw.Write([int]$img.Bytes.Length); $bw.Write([int]$offset)
    $offset += $img.Bytes.Length
}
foreach ($img in $images) { $bw.Write([byte[]]$img.Bytes) }
$bw.Flush(); $fs.Close()
Write-Host "Written $out ($((Get-Item $out).Length) bytes, sizes: $($sizes -join ', '))"
