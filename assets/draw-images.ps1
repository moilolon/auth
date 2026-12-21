# Draws the README cover (assets/cover.png, 1600x1000), the icon (assets/icon.png, 256x256, which
# Orca shows as the project's icon) and the GitHub social preview (assets/social-preview.png,
# 1280x640, uploaded by hand in Settings), all dark and from shapes.
# Run from the repository root: powershell -NoProfile -File assets/draw-images.ps1
Add-Type -AssemblyName System.Drawing

$assets = Split-Path -Parent $MyInvocation.MyCommand.Path

function Get-Color([string]$hex, [int]$alpha = 255) {
  $c = [System.Drawing.ColorTranslator]::FromHtml($hex)
  return [System.Drawing.Color]::FromArgb($alpha, $c.R, $c.G, $c.B)
}

$ground = Get-Color '#1E222A'
$frame = Get-Color '#181B22'
$sheet = Get-Color '#2C313C'
$line = Get-Color '#565E6E'

function New-RoundedPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d = $r * 2
  $path.AddArc($x, $y, $d, $d, 180, 90)
  $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $path.CloseFigure()
  return $path
}

function Fill-Rounded($g, $color, [float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
  $brush = New-Object System.Drawing.SolidBrush $color
  $path = New-RoundedPath $x $y $w $h $r
  $g.FillPath($brush, $path)
  $brush.Dispose(); $path.Dispose()
}

function Fill-Gradient($g, $from, $to, [float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
  $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush((New-Object System.Drawing.PointF $x, $y), (New-Object System.Drawing.PointF ($x + $w), ($y + $h)), $from, $to)
  $path = New-RoundedPath $x $y $w $h $r
  $g.FillPath($brush, $path)
  $brush.Dispose(); $path.Dispose()
}

function Write-Text($g, [string]$text, [string]$font, [float]$size, $color, [float]$x, [float]$y) {
  $f = New-Object System.Drawing.Font($font, $size)
  $b = New-Object System.Drawing.SolidBrush $color
  $g.DrawString($text, $f, $b, $x, $y)
  $f.Dispose(); $b.Dispose()
}

function Draw-Lines($g, [float]$x, [float]$y, [float]$w, [float[]]$fractions, [float]$gap) {
  foreach ($fraction in $fractions) {
    Fill-Rounded $g $line $x $y ($w * $fraction) 8 4
    $y += $gap
  }
}

function New-Canvas([int]$w, [int]$h) {
  $bitmap = New-Object System.Drawing.Bitmap $w, $h
  $g = [System.Drawing.Graphics]::FromImage($bitmap)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  return @($bitmap, $g)
}

# The icon: the accent's gradient square with the repo's symbol, drawn where the cover puts it
# (120,250, 120 px). $glyph draws the symbol in those coordinates.
function Draw-Icon($g, $cover, [scriptblock]$glyph) {
  Fill-Gradient $g (Get-Color $cover.Accent) (Get-Color $cover.AccentDark) 120 250 120 120 26
  & $glyph $g
}

# The cover, 1600 px wide plus $extra on each side: the ground and the glow fill it all, the
# content stays in the middle 1600x1000.
function Draw-Cover($g, $cover, [int]$extra) {
  $width = 1600 + 2 * $extra
  $g.Clear($ground)
  $glow = New-Object System.Drawing.Drawing2D.LinearGradientBrush((New-Object System.Drawing.Point 0, 0), (New-Object System.Drawing.Point $width, 1000), (Get-Color $cover.Accent 70), (Get-Color $cover.Accent 0))
  $g.FillRectangle($glow, 0, 0, $width, 1000)
  $glow.Dispose()
  $g.TranslateTransform($extra, 0)
  Draw-Icon $g $cover $cover.Glyph
  Write-Text $g $cover.Title 'Segoe UI Semibold' 60 (Get-Color '#ECEFF4') 112 400
  for ($i = 0; $i -lt $cover.Text.Count; $i++) {
    Write-Text $g $cover.Text[$i] 'Segoe UI' 28 (Get-Color '#A0A8B6') 120 (520 + $i * 46)
  }
  Fill-Rounded $g $frame 900 90 580 820 28
  for ($i = 0; $i -lt 3; $i++) { Fill-Rounded $g $line (936 + $i * 40) 122 22 22 11 }
  & $cover.Picture $g
  $g.ResetTransform()
}

# A capture of the interface inside the window's hollow (930,176, 520x700, as the cover leaves it):
# fitted to the hollow's width, what overflows at the bottom cut off, the corners rounded. $file is
# relative to screenshots/ next to this script. A shorter capture leaves the sheet's colour below.
function Draw-Screenshot($g, [string]$file = 'cover.png', [float]$x = 930, [float]$y = 176, [float]$w = 520, [float]$h = 700, [float]$r = 14) {
  $path = Join-Path (Join-Path $assets 'screenshots') $file
  if (-not (Test-Path $path)) { throw "Missing capture: $path" }
  $bytes = [System.IO.File]::ReadAllBytes($path)
  $stream = New-Object System.IO.MemoryStream (, $bytes)
  $image = [System.Drawing.Image]::FromStream($stream)
  $scale = $w / $image.Width
  $shown = [Math]::Min($h, $image.Height * $scale)
  $attributes = New-Object System.Drawing.Imaging.ImageAttributes
  $attributes.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
  $clip = New-RoundedPath $x $y $w $h $r
  $state = $g.Save()
  $g.SetClip($clip)
  Fill-Rounded $g $sheet $x $y $w $h $r
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $destination = New-Object System.Drawing.RectangleF $x, $y, $w, $shown
  $g.DrawImage($image, [System.Drawing.Rectangle]::Round($destination), 0, 0, $image.Width, [int][Math]::Round($shown / $scale), [System.Drawing.GraphicsUnit]::Pixel, $attributes)
  $g.Restore($state)
  $attributes.Dispose(); $clip.Dispose(); $image.Dispose(); $stream.Dispose()
}

# The gallery of a plugin: one image per view, composed as the cover. On the left the view's title
# and text, on the right the window with the panel's capture (screenshots/panel/<Name>.png), 1600x1000,
# in screenshots/<Name>.png. $views: one @{ Name; Title; Text = @('...') } per view, where Name is the
# file name without extension (the manifest's screenshots[].path names the same file).
function Save-Gallery($cover, $views) {
  $folder = Join-Path $assets 'screenshots'
  foreach ($view in $views) {
    $script:galleryPanel = "panel/$($view.Name).png"
    $page = @{ Accent = $cover.Accent; AccentDark = $cover.AccentDark; Glyph = $cover.Glyph; Title = $view.Title; Text = $view.Text }
    $page.Picture = { param($g) Draw-Screenshot $g $script:galleryPanel }
    $canvas = New-Canvas 1600 1000
    Draw-Cover $canvas[1] $page 0
    $canvas[1].Dispose()
    $canvas[0].Save((Join-Path $folder "$($view.Name).png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $canvas[0].Dispose()
    Write-Output "screenshots/$($view.Name).png written"
  }
}

function Save-Images($cover) {
  $canvas = New-Canvas 1600 1000
  Draw-Cover $canvas[1] $cover 0
  $canvas[1].Dispose()
  $canvas[0].Save((Join-Path $assets 'cover.png'), [System.Drawing.Imaging.ImageFormat]::Png)
  $canvas[0].Dispose()

  # GitHub's preview is 2:1: the cover widened to 2000x1000, then scaled to 1280x640.
  $wide = New-Canvas 2000 1000
  Draw-Cover $wide[1] $cover 200
  $wide[1].Dispose()
  $social = New-Canvas 1280 640
  $social[1].DrawImage($wide[0], 0, 0, 1280, 640)
  $social[1].Dispose(); $wide[0].Dispose()
  $social[0].Save((Join-Path $assets 'social-preview.png'), [System.Drawing.Imaging.ImageFormat]::Png)
  $social[0].Dispose()

  # The icon, the cover's 120 px square drawn at 240 px on a transparent 256x256.
  $icon = New-Canvas 256 256
  $icon[1].Clear([System.Drawing.Color]::Transparent)
  $icon[1].Transform = New-Object System.Drawing.Drawing2D.Matrix(2, 0, 0, 2, -232, -492)
  Draw-Icon $icon[1] $cover $cover.Glyph
  $icon[1].Dispose()
  $icon[0].Save((Join-Path $assets 'icon.png'), [System.Drawing.Imaging.ImageFormat]::Png)
  $icon[0].Dispose()

  Write-Output 'cover.png, icon.png and social-preview.png written'
}

$cover = @{
  Accent = '#A371F7'
  AccentDark = '#4C2889'
  Title = 'Auth'
  Text = @('One sign-in for every site under', 'moilolon.com: the session, its cookie', 'and who may see what.')
}

$cover.Glyph = {
  param($g)
  # The symbol: a padlock, like the logo of the moilolon-auth app.
  $white = Get-Color '#ECEFF4'
  $pen = New-Object System.Drawing.Pen($white, 9)
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $path.AddLine(163, 308, 163, 296)
  $path.AddArc(163, 278, 34, 38, 180, 180)
  $path.AddLine(197, 296, 197, 308)
  $g.DrawPath($pen, $path)
  $pen.Dispose(); $path.Dispose()
  Fill-Rounded $g $white 152 304 56 42 9
  $hole = New-Object System.Drawing.SolidBrush (Get-Color '#4C2889')
  $g.FillEllipse($hole, 174, 315, 12, 12)
  $g.FillRectangle($hole, 177, 322, 6, 14)
  $hole.Dispose()
}

$cover.Picture = {
  param($g)
  # One session at the top, and under it the sites it opens: a row per site, with its colour,
  # its address and whether the visitor is let in.
  $accent = Get-Color '#A371F7'
  $ok = Get-Color '#78C88C'
  Fill-Rounded $g $sheet 930 176 520 150 14
  Fill-Rounded $g $accent 958 211 80 80 40
  Draw-Lines $g 1066 222 300 @(0.7, 1, 0.45) 22
  $sites = @('#37D6C4', '#8B7BFF', '#1F6FEB', '#A371F7')
  for ($i = 0; $i -lt $sites.Count; $i++) {
    $y = 366 + $i * 112
    Fill-Rounded $g $sheet 930 $y 520 92 14
    Fill-Rounded $g (Get-Color $sites[$i]) 956 ($y + 28) 36 36 10
    Draw-Lines $g 1012 ($y + 32) 250 @(1, 0.55) 20
    $mark = if ($i -lt 3) { $ok } else { Get-Color '#5A6270' }
    Fill-Rounded $g $mark 1384 ($y + 32) 28 28 14
  }
}

Save-Images $cover
