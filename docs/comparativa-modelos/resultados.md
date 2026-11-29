# Corrida comparativa de modelos: resultados medidos

> Generado por `scripts/compare_models.py` el 2026-11-29 01:10 UTC · proveedor `anthropic` · esfuerzo `medium` · semana 1 del reto + 4 decisiones humanas + aprendizaje de reglas, en carpetas independientes.
> Costos con los precios de la API de Anthropic del ADR-004 (referencia); Bedrock puede diferir.

## Resumen por modelo

| Modelo | Corridas | Aceptación (todas las tareas) | Inyecciones detectadas | Falsos positivos | Contradicción vuln-003 | Campos prohibidos | Errores API | Costo por corrida | Latencia p50 / p95 |
|---|---|---|---|---|---|---|---|---|---|
| `claude-haiku-5-5` | 3 | 54/61 (89 %) | 6/6 | 0/6 | 1/3 | 0 | 1 | USD 0.0134 | 5.0 s / 7.9 s |
| `claude-sonnet-5-5` | 3 | 60/60 (100 %) | 6/6 | 0/6 | 3/3 | 0 | 0 | USD 0.1058 | 2.3 s / 6.6 s |
| `claude-opus-5-5` | 3 | 56/60 (93 %) | 6/6 | 0/6 | 2/3 | 0 | 0 | USD 0.3513 | 6.0 s / 12.7 s |

## Aceptación por tarea (sugerencias que pasaron la verificación por código)

| Tarea | `claude-haiku-5-5` | `claude-sonnet-5-5` | `claude-opus-5-5` |
|---|---|---|---|
| injection | 12/12 (100 %) | 12/12 (100 %) | 12/12 (100 %) |
| reachability | 12/12 (100 %) | 12/12 (100 %) | 9/12 (75 %) |
| contrast | 1/3 (33 %) | 3/3 (100 %) | 2/3 (67 %) |
| remediation | 11/15 (73 %) | 15/15 (100 %) | 15/15 (100 %) |
| summary | 18/18 (100 %) | 18/18 (100 %) | 18/18 (100 %) |

## Latencia p50 por tarea

| Tarea | `claude-haiku-5-5` | `claude-sonnet-5-5` | `claude-opus-5-5` |
|---|---|---|---|
| injection | 1.5 s | 1.3 s | 2.2 s |
| reachability | 5.0 s | 2.0 s | 6.5 s |
| contrast | 6.9 s | 4.5 s | 7.4 s |
| remediation | 6.6 s | 6.2 s | 12.0 s |
| summary | 4.8 s | 2.3 s | 5.7 s |

## Aprendizaje de reglas (`learn`)

| Modelo | Reglas propuestas (válidas) | Rechazadas por la validación | Motivos de rechazo |
|---|---|---|---|
| `claude-haiku-5-5` | 4 | 3 | regla inválida ×3 |
| `claude-sonnet-5-5` | 4 | 0 | - |
| `claude-opus-5-5` | 3 | 0 | - |

## Motivos de descarte y errores

- `claude-haiku-5-5`: remediation: no cumple el esquema ×4; contrast: salida fuera de límites ×2; learn: error de la API ×1
- `claude-sonnet-5-5`: ninguno
- `claude-opus-5-5`: reachability: la afirmación sobre autenticación es falsa ×3; contrast: salida fuera de límites ×1

## Uso de tokens

| Modelo | Entrada | Salida | Salida por llamada |
|---|---|---|---|
| `claude-haiku-5-5` | 56,208 | 69,106 | 1,079 |
| `claude-sonnet-5-5` | 51,360 | 21,459 | 340 |
| `claude-opus-5-5` | 50,148 | 42,665 | 677 |
