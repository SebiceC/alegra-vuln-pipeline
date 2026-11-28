# alegra-vuln-pipeline

Pipeline de tratamiento de vulnerabilidades (código y sistema operativo Linux), desde la detección hasta la resolución o una decisión documentada.

> 🚧 En construcción. Entregables previstos:
>
> 1. Diagrama del pipeline — `docs/01-diagrama.md`
> 2. Documento de diseño (2 páginas) — `docs/02-diseno.pdf`
> 3. Resultado sobre las vulnerabilidades de ejemplo — `docs/03-resultados.md`
> 4. Artefacto funcional — `vulnpipe/` (local) e `infra/` (AWS SAM)
> 5. Anexos de construcción — `annexes/`

## Principio de diseño

**El LLM sugiere, el código decide.** La priorización (CISA KEV, FIRST EPSS, CVSS v4.0 BTE y CISA SSVC) y el estado final de cada hallazgo (OpenVEX) los calcula código determinista. La IA analiza, contrasta fuentes y redacta remediaciones, pero no puede bajar el riesgo, hacer merge, desplegar ni cerrar hallazgos.

## Estructura

```
docs/        diagrama, documento de diseño, resultados y supuestos
vulnpipe/    paquete Python: CLI local y handlers Lambda
data/        datos de ejemplo e inventario ficticios
infra/       plantillas AWS SAM / CloudFormation
tests/       pruebas automatizadas
annexes/     prompts, conversaciones con IA y notas de construcción
```
