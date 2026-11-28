<#
.SYNOPSIS
  Empaqueta vulnpipe para AWS Lambda (Python 3.13, arm64) en build\lambda.

.DESCRIPTION
  Las dependencias se descargan como binarios de Linux (manylinux aarch64), nunca de Windows:
  pydantic_core es nativo y una rueda de Windows falla en Lambda. boto3 no se empaqueta
  (viene en el runtime). Se copian solo el paquete, la política y los datos de referencia.

.PARAMETER WithAi
  Incluye el SDK de Anthropic (solo cuando LlmProvider=bedrock).
#>
param([switch]$WithAi)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root "build\lambda"
$pip = Join-Path $root ".venv\Scripts\pip.exe"
if (-not (Test-Path $pip)) { $pip = "pip" }

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null

$common = @("--platform", "manylinux2014_aarch64", "--python-version", "3.13", "--implementation", "cp",
            "--only-binary=:all:", "--target", $out, "--quiet")
& $pip install -r (Join-Path $root "requirements.txt") @common
if ($LASTEXITCODE -ne 0) { throw "pip falló al instalar requirements.txt" }
if ($WithAi) {
    & $pip install "anthropic>=0.40" @common
    if ($LASTEXITCODE -ne 0) { throw "pip falló al instalar anthropic" }
}

foreach ($dir in @("vulnpipe", "config", "data")) {
    Copy-Item -Recurse (Join-Path $root $dir) (Join-Path $out $dir)
}
Get-ChildItem $out -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force

$size = (Get-ChildItem $out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("build\lambda listo: {0:N1} MB (límite de Lambda descomprimido: 250 MB)" -f $size)
