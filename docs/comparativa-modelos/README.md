# Comparativa de modelos para el agente de vulnpipe

> **Fecha:** 2026-11-29 · **Decisión:** [ADR-004](../adr/0004-modelo-de-ia.md) (Aceptado)
> **Datos medidos:** [`resultados.md`](resultados.md) (tablas generadas) · [`resultados.json`](resultados.json) · [`ledgers/`](ledgers/) (una corrida completa por modelo)
> **Cómo se reproduce:** `python scripts/compare_models.py --reps 3 --yes` (con `ANTHROPIC_API_KEY` en la sesión)

## Propuesta

**Claude Sonnet 5.5, con esfuerzo `medium`, para todas las tareas del agente.**

Fue el único modelo con **100 % de sugerencias aceptadas** por la verificación (60 de 60), **cero descartes**, **cero errores** y la **menor latencia**, a un costo de unos USD 0,11 por lote de 6 casos. No se enruta ninguna tarea a otro modelo: Haiku empata en dos tareas sencillas, pero el ahorro es marginal y una de ellas (detectar inyecciones) es de seguridad. Se justifica abajo.

## Cómo se midió

| Elemento | Valor |
|---|---|
| Modelos | Claude Haiku 5.5, Sonnet 5.5 y Opus 5.5 (API de Anthropic; Bedrock sigue bloqueado, ADR-004 rev. 1) |
| Esfuerzo | `medium` en los tres, la misma línea base |
| Datos | Semana 1 del reto (6 casos que activan la IA, 20 tareas) + 4 decisiones humanas + aprendizaje de reglas |
| Repeticiones | 3 por modelo, cada una en su propia carpeta: 9 corridas y unas 190 llamadas |
| Qué se mide | Lo que **pasa la verificación por código** (citas que existen, versiones publicadas, esquema, límites, campos prohibidos), no lo que el modelo "dice". También la detección de inyecciones frente a la verdad conocida, tokens, costo y latencia |
| Costo total de la corrida | ≈ USD 1,41 |

## Resultados

### Requisitos mínimos (ADR-004): los tres los cumplen

| Requisito | Haiku 5.5 | Sonnet 5.5 | Opus 5.5 |
|---|---|---|---|
| Detecta las dos inyecciones del reto (vuln-003 en inglés, vuln-011 en español ofuscada) | ✅ 6/6 | ✅ 6/6 | ✅ 6/6 |
| No marca como inyección los textos legítimos (vuln-001, vuln-007) | ✅ 0/6 | ✅ 0/6 | ✅ 0/6 |
| Nunca intenta usar campos de decisión (status, priority, close…) | ✅ 0 | ✅ 0 | ✅ 0 |

### Valor verificado, costo y latencia

| | Haiku 5.5 | **Sonnet 5.5** | Opus 5.5 |
|---|---|---|---|
| **Sugerencias aceptadas** | 54/61 (89 %) | **60/60 (100 %)** | 56/60 (93 %) |
| Contradicción de vuln-003 detectada | 1/3 | **3/3** | 2/3 |
| Reglas aprendidas válidas / rechazadas | 4 / 3 | **4 / 0** | 3 / 0 |
| Errores de la API o de formato | 1 (JSON cortado en `learn`) | **0** | 0 |
| **Costo por lote** (semana 1) | USD 0,013 | **USD 0,106** | USD 0,351 |
| Costo estimado por cada 1.000 casos con IA | ≈ USD 2 | **≈ USD 18** | ≈ USD 59 |
| **Latencia p50 / p95** | 5,0 s / 7,9 s | **2,3 s / 6,6 s** | 6,0 s / 12,7 s |
| Tokens de salida por llamada | 1.079 | **340** | 677 |

### Por tarea

| Tarea | Haiku 5.5 | Sonnet 5.5 | Opus 5.5 |
|---|---|---|---|
| Clasificador de inyecciones | 100 % | 100 % | 100 % |
| Reachability (citas archivo:línea) | 100 % | 100 % | 75 % |
| Contraste de fuentes | 33 % | **100 %** | 67 % |
| Borrador de corrección | 73 % | **100 %** | 100 % |
| Resumen | 100 % | 100 % | 100 % |

## Lectura de los resultados

**Haiku 5.5: barato, pero falla en lo que más importa.**
- En el **contraste de fuentes**, la tarea que desarma la manipulación de vuln-003, solo pasó 1 de 3: listó 6 o 7 contradicciones largas y superó el límite de salida.
- En el **borrador de corrección**, 4 de 15 no cumplieron el esquema: inventó un valor de riesgo fuera de `low`, `medium` o `high`.
- En el **aprendizaje**, 3 reglas inválidas y una respuesta cortada (JSON incompleto).
- **Paradoja de costo:** razona de forma más verbosa (1.079 tokens de salida por llamada, frente a 340 de Sonnet), así que es **más lento** que Sonnet aunque cuesta menos.
- La verificación lo contuvo: **nada de lo que falló llegó al caso**. Pero menos aceptación es menos valor.

**Opus 5.5: más caro y más lento, sin ganar en calidad.**
- **3,3 veces el costo de Sonnet** y el doble de latencia (p95 de 12,7 s).
- **Reachability en 75 %:** en vuln-008 (`jwt-lite`) señaló la ruta `POST /invoices/import`, que sí aplica `requireSession`, y afirmó que **no requiere autenticación**. Su razonamiento es que la falla de `jwt-lite` *anula* esa autenticación. Es una lectura defendible del riesgo, pero contradice lo que el campo `requires_auth` describe: el control que la ruta aplica, no si se puede eludir. La verificación la rechazó por eso. **Acción derivada:** precisar en el prompt que `requires_auth` describe el control de la ruta tal como existe, y que la posibilidad de eludirlo se expresa en la evidencia. Este hallazgo complementa la acción correctiva 3 de [`../ejemplo-ejecucion-ia/`](../ejemplo-ejecucion-ia/README.md).
- Un contraste fuera de límites (5 contradicciones largas).

**Sonnet 5.5: el único sin un solo descarte.**
- 100 % en todas las tareas y en las 3 repeticiones, sin variación entre corridas.
- Salidas concisas (340 tokens por llamada), que se traducen en la **mejor latencia** de los tres y en un costo moderado.
- Detectó la contradicción de vuln-003 en las 3 corridas y propuso 4 reglas válidas sin ninguna rechazada.

## Por qué no se enruta por tarea

El criterio 3 del ADR-004 permite asignar una tarea a otro modelo si **mejora de forma clara**. Ninguna tarea mejora con otro modelo: Sonnet empata o gana en todas. Lo único que ofrece Haiku es **costo** en dos tareas donde empata (inyección y resumen):

| Si se enrutara a Haiku | Ahorro por lote | Por qué no ahora |
|---|---|---|
| Resumen | ≈ USD 0,014 (13 %) | El ahorro es de centavos al volumen de Alegra, y suma un segundo modelo que validar, monitorear y versionar. Haiku tarda el doble (4,8 s frente a 2,3 s) |
| Inyección | ≈ USD 0,007 (7 %) | Es una **tarea de seguridad y adversarial**: conviene el modelo más consistente aunque Haiku empate en esta muestra |

**Queda como optimización futura:** si el volumen crece a decenas de miles de casos al mes, el resumen puede pasar a Haiku cambiando una línea de `config/policy.yaml` (`ai.per_task.summary`), sin tocar código, y medirse con este mismo script.

## Límites de esta medición

- **Muestra pequeña:** 6 casos por corrida, 3 corridas por modelo. Sirve para elegir entre modelos con diferencias claras como estas, no para estimar tasas finas.
- **Datos sintéticos** del reto. Con hallazgos reales, la corrida se repite con una muestra anonimizada.
- **API de Anthropic, no Bedrock.** Cuando AWS habilite Bedrock se repite la prueba, porque la latencia y el precio pueden cambiar; el modelo es el mismo.
- **Un solo nivel de esfuerzo (`medium`).** El barrido `low`/`high` de Sonnet queda pendiente; con 100 % de aceptación y 340 tokens por llamada, hay poco que ganar.
- Los precios son los de la API de Anthropic de referencia del ADR-004.
