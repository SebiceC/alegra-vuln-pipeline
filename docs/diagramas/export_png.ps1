# Exporta los SVG de esta carpeta a PNG (2x) con Microsoft Edge en modo headless.
# Uso: powershell -File docs/diagramas/export_png.ps1
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
$dir = $PSScriptRoot
foreach ($svg in Get-ChildItem $dir -Filter *.svg) {
    [xml]$xml = Get-Content $svg.FullName -Raw -Encoding utf8
    $w = [int]$xml.svg.width
    $h = [int]$xml.svg.height
    $png = [IO.Path]::ChangeExtension($svg.FullName, ".png")
    $uri = ([Uri]$svg.FullName).AbsoluteUri
    $args = @("--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2",
              "--window-size=$w,$h", "--screenshot=`"$png`"", $uri)
    # Edge escribe avisos internos en stderr; no son errores de la exportación.
    Start-Process -FilePath $edge -ArgumentList $args -Wait -NoNewWindow -RedirectStandardError "$env:TEMP\edge_export.log"
    if (Test-Path $png) { Write-Output "ok $($svg.Name) -> $([IO.Path]::GetFileName($png)) ($w x $h)" }
    else { Write-Output "ERROR no se generó $png"; exit 1 }
}
