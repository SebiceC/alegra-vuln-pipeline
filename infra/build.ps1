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
# Una sola instalación para que pip resuelva juntas todas las versiones (sin pisar dependencias).
$packages = @("-r", (Join-Path $root "requirements.txt"))
if ($WithAi) { $packages += "anthropic>=2.14,<3" }  # proveedores anthropic y bedrock (cliente Mantle)
& $pip install @packages @common
if ($LASTEXITCODE -ne 0) { throw "pip falló al instalar las dependencias" }

foreach ($dir in @("vulnpipe", "config", "data")) {
    Copy-Item -Recurse (Join-Path $root $dir) (Join-Path $out $dir)
}
# Prompts versionados del agente (vulnpipe/agent/prompts.py los lee desde annexes/prompts/v1).
New-Item -ItemType Directory -Force (Join-Path $out "annexes") | Out-Null
Copy-Item -Recurse (Join-Path $root "annexes/prompts") (Join-Path $out "annexes/prompts")
Get-ChildItem $out -Recurse -Directory -Filter "__pycache__" | Remove-Item -Recurse -Force

# Verificación: todo archivo que el código lee por ruta relativa debe estar en el paquete.
# (Una corrida en la nube falló porque faltaban los prompts: el Catch del agente la absorbió.)
$required = @(
    "vulnpipe/handlers/aws.py",
    "config/policy.yaml",
    "config/guard_patterns.yaml",
    "data/inventory.json",
    "data/mock_threat_intel.json",
    "data/mock_threat_intel_update.json",
    "data/ai/offline_responses.json",
    "data/registry/versions.json",
    "annexes/prompts/v1/system.md",
    "annexes/prompts/v1/tasks.md",
    "pydantic_core"
)
$missing = $required | Where-Object { -not (Test-Path (Join-Path $out $_)) }
if ($missing) { throw ("faltan en el paquete: " + ($missing -join ", ")) }

$size = (Get-ChildItem $out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("build\lambda listo: {0:N1} MB (límite de Lambda descomprimido: 250 MB)" -f $size)
