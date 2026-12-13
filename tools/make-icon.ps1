# Генерирует src\app.ico (щит) в размерах 16–256 px. Запускать при изменении дизайна иконки.
Add-Type -AssemblyName System.Drawing
$root = Split-Path $PSScriptRoot -Parent
$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$pngs = @()
foreach ($n in $sizes) {
    $bmp = New-Object Drawing.Bitmap $n, $n
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $g.ScaleTransform($n / 256.0, $n / 256.0)
    # фон — скруглённый квадрат
    $r = 56; $bg = New-Object Drawing.Drawing2D.GraphicsPath
    $bg.AddArc(8, 8, 2*$r, 2*$r, 180, 90); $bg.AddArc(248-2*$r, 8, 2*$r, 2*$r, 270, 90)
    $bg.AddArc(248-2*$r, 248-2*$r, 2*$r, 2*$r, 0, 90); $bg.AddArc(8, 248-2*$r, 2*$r, 2*$r, 90, 90); $bg.CloseFigure()
    $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(37, 99, 235))), $bg)
    # щит
    $s = New-Object Drawing.Drawing2D.GraphicsPath
    $s.AddLine(128, 44, 196, 70); $s.AddLine(196, 70, 196, 126)
    $s.AddBezier(196, 126, 196, 170, 166, 198, 128, 214)
    $s.AddBezier(128, 214, 90, 198, 60, 170, 60, 126)
    $s.AddLine(60, 126, 60, 70); $s.CloseFigure()
    $g.FillPath([Drawing.Brushes]::White, $s)
    # галочка
    $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(37, 99, 235)), 18
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $g.DrawLines($pen, [Drawing.PointF[]]@((New-Object Drawing.PointF 98, 128), (New-Object Drawing.PointF 120, 150), (New-Object Drawing.PointF 160, 106)))
    $g.Dispose()
    $ms = New-Object IO.MemoryStream
    if ($n -ge 256) { $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png) }
    else {
        # классический кадр ICO: BITMAPINFOHEADER + 32-бит BGRA снизу вверх + пустая маска AND
        $bw = New-Object IO.BinaryWriter $ms
        $bw.Write([uint32]40); $bw.Write([int32]$n); $bw.Write([int32]($n * 2)); $bw.Write([uint16]1); $bw.Write([uint16]32)
        $bw.Write([uint32]0); $bw.Write([uint32]0); $bw.Write([int32]0); $bw.Write([int32]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
        for ($y = $n - 1; $y -ge 0; $y--) { for ($x = 0; $x -lt $n; $x++) { $c = $bmp.GetPixel($x, $y); $bw.Write([byte]$c.B); $bw.Write([byte]$c.G); $bw.Write([byte]$c.R); $bw.Write([byte]$c.A) } }
        $maskRow = [int]([math]::Ceiling($n / 32.0) * 4)
        $bw.Write((New-Object byte[] ($maskRow * $n)))
        $bw.Flush()
    }
    $bmp.Dispose()
    $pngs += , @($n, $ms.ToArray())
}
# формат ICO с PNG-кадрами
$out = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $out
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$pngs.Count)
$offset = 6 + 16 * $pngs.Count
foreach ($p in $pngs) {
    $n = $p[0]; $data = $p[1]; $b = if ($n -ge 256) { 0 } else { $n }
    $w.Write([byte]$b); $w.Write([byte]$b); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$data.Length); $w.Write([uint32]$offset)
    $offset += $data.Length
}
foreach ($p in $pngs) { $w.Write($p[1]) }
[IO.File]::WriteAllBytes("$root\src\app.ico", $out.ToArray())
Write-Host "OK: $root\src\app.ico"
