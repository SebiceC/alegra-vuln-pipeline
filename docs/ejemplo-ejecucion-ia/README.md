# Ejecución con un modelo real: Claude Sonnet 5.5 (API de Anthropic)

> **Fecha:** 2026-11-28 · **Proveedor:** API de Anthropic, temporal por el bloqueo de Bedrock ([ADR-004](../adr/0004-modelo-de-ia.md), Revisión 1)
> **Modelo:** `claude-sonnet-5-5` · **Esfuerzo:** `medium` · **Prompts:** `v1-…` (versión registrada en cada entrada del ledger)
> **Datos:** semana 1 (`data/sample_vulns.json`) y semana 2 (`data/rescan_semana2.json`), sintéticos
> **Evidencia:** [`claude-api-sonnet-5-5/ledger.jsonl`](claude-api-sonnet-5-5/ledger.jsonl) (63 entradas, cadena de hashes íntegra) y [`report.md`](claude-api-sonnet-5-5/report.md)

## Resultado por tarea

| Tarea | Llamadas | Aceptadas por la verificación | Observación |
|---|---|---|---|
| Clasificador de inyecciones | 5 | 5 | **Las dos inyecciones detectadas** (vuln-003 en inglés; vuln-011 en español, con caracteres invisibles y una letra cirílica). **Ningún falso positivo** en vuln-001, vuln-007 ni vuln-004/005. Cita textual verificada contra el texto original |
| Reachability | 4 | 4 | Citas archivo:línea verificadas contra el código. En vuln-008 y vuln-003 verificó un punto de entrada **sin autenticación**; en vuln-001, uno **con** `requireSession`. En vuln-011 respondió "no alcanzable", lo que no tiene efecto (la IA no baja el riesgo) |
| Contraste de fuentes | 1 | 1 | En vuln-003 encontró las dos contradicciones entre el texto manipulado del escáner ("solo Windows", "marcar como no aplicable") y el advisory OSV ("independiente de plataforma") → revisión humana |
| Borrador de corrección | 5 | 5 | Todas las versiones propuestas coinciden con la versión corregida y existen en el registro |
| Resumen | 10 | 1 | **9 descartados por longitud** (706 a 910 caracteres frente al límite de 700). Ver acción correctiva |
| **Total** | **25** | **16 (64 %)** | **Sin descartes por citas falsas, versiones inventadas ni campos de decisión** |

Excluyendo el resumen, la tasa de aceptación es **15 de 15 (100 %)**.

## Uso y costo reales

| Métrica | Valor |
|---|---|
| Tokens de entrada / salida | 18.039 / 9.072 (≈ 722 y 363 por llamada; el supuesto S24 estimaba 800 y 700) |
| Costo | ≈ **USD 0,13** por las dos semanas, con los precios de la API de Anthropic |
| Latencia p50 | injection 1,0 s · reachability 1,8 s · summary 2,9 s · contrast 4,7 s · remediation 6,8 s (máx. 25 s) |

## Acciones correctivas

| # | Hallazgo | Causa | Acción | Estado |
|---|---|---|---|---|
| 1 | 9 de 10 resúmenes descartados | El prompt pedía "máximo 5 líneas"; el modelo escribió un solo párrafo de 700 a 900 caracteres, y la verificación limita a 700 | El prompt ahora fija el mismo contrato que verifica el código: "máximo 600 caracteres". Se mantiene el límite: acota la salida (OWASP LLM05) y obliga a ser breve | **Verificada** en la corrida 2: 6 de 6 resúmenes aceptados (397 a 463 caracteres) |
| 2 | Las 35 llamadas de un primer intento fallaron con 400 | La API key se "pegó" con `Ctrl+V` en `Read-Host` y quedó el carácter de control `^V`; Cloudflare rechazó el encabezado antes de llegar a la API | Se carga la key desde el portapapeles y se verifica su formato. El proveedor ahora valida que la key exista y muestra el tipo y el mensaje del error de la API | Aplicada |

## Lo que muestra esta ejecución

- **La verificación por código funciona con un modelo real:** lo que se aceptó tiene evidencia comprobada, y lo único que se descartó fue por exceder un límite. Ninguna respuesta intentó usar campos de decisión.
- **La IA aporta en lo difícil:** detectó dos inyecciones (una ofuscada) sin falsos positivos y explicó una contradicción entre fuentes.
- **Lo no aceptado se reintenta:** los resúmenes descartados en la semana 1 se volvieron a pedir en la semana 2, porque solo se guarda lo que pasa la verificación.
- **El costo es despreciable** frente a la línea base manual (30 minutos de analista por hallazgo, supuesto S23).

## Corrida 2 (después de la acción correctiva 1)

> Semana 1 · prompts `v1-ed476e5754a9` · evidencia en [`claude-api-sonnet-5-5-corrida2/`](claude-api-sonnet-5-5-corrida2/)

| Tarea | Aceptadas | Observación |
|---|---|---|
| Inyecciones | 4 de 4 | Igual que la corrida 1: las dos detectadas, sin falsos positivos |
| Reachability | 3 de 4 | **vuln-008 descartada** por el verificador (ver acción 3) |
| Contraste | 1 de 1 | Misma contradicción en vuln-003 |
| Corrección | 5 de 5 | |
| Resumen | **6 de 6** | La acción 1 funcionó |
| **Total** | **19 de 20 (95 %)** | |

### Acción correctiva 3: el verificador rechazaba un razonamiento correcto

En vuln-008 (`jwt-lite`, una falla en `jwt.verify`), el modelo señaló como punto de entrada **la definición de `requireSession`** (`src/auth/jwt.js:4`) y afirmó que **no requiere autenticación**. Tiene razón: el código vulnerable *es* la autenticación y se ejecuta antes de que exista una sesión. Es un ataque **pre-autenticación**.

El verificador buscaba la palabra `requireSession` en la línea del punto de entrada, la encontró y concluyó que "la ruta exige sesión". Así descartó como falsa una afirmación correcta, y que además **subía** el riesgo.

**Corrección:** la línea que **define** el control de autenticación (`function requireSession…`, `def login_required…`) ya no cuenta como "ruta protegida". Se agregó un test con este caso. Las afirmaciones falsas sobre una ruta que sí aplica el middleware se siguen rechazando, con su test.

**Lección:** en la corrida 1 el mismo modelo eligió otra línea y la verificación pasó. La variación entre corridas mostró un caso que los datos de prueba escritos a mano no cubrían. Por eso la validación con un modelo real es parte del proceso, y cada descarte se revisa: no siempre se equivoca el modelo, a veces el error está en el verificador.
