# ADR-001: Nivel de autonomía = decisión SSVC + condiciones que exigen a una persona

- **Estado:** Aprobado
- **Fecha:** 2026-11-28
- **Revisión 1 (2026-11-28):** se agrega la sexta condición L3 (triage forense) y vuln-008 a la tabla de resultados, tras aprobar [ADR-003](0003-agente-de-triage-forense.md).
- **Revisión 2 (2026-11-29):** (1) el resultado se muestra como **riesgo contextual** Critical, High, Medium o Low (Act, Attend, Track\*, Track), la escala que usan los equipos; el cálculo sigue siendo SSVC y la severidad CVSS se muestra aparte, como contexto (`vulnpipe/risk.py`). (2) En L1, si el caso es de código, tiene una versión corregida verificada en el registro y no pide a una persona, **el pipeline abre el PR de corrección**: el cambio lo escribe el código, la IA solo aporta texto, y nunca se fusiona solo (`vulnpipe/remediate.py`).
- **Revisión 3 (2026-11-29):** en L1, si el PR de corrección es un **parche semver** (1.2.0 → 1.2.1), se activa el **auto-merge de GitHub**: se fusiona solo cuando el CI obligatorio pasa (cambio estándar preaprobado, ISO/IEC 27002 8.32). El triage mide el riesgo de la vulnerabilidad; el riesgo del cambio lo acotan el tipo de actualización (solo parches) y los tests. Saltos menores o mayores, o un CI en rojo, quedan para el equipo. Requiere la rama `main` protegida (`AutoMergeEnabled=true`). Cada PR fusionado queda como **runbook** (`vulnpipe/runbooks.py`, `runbooks.md`) y el issue de un caso futuro del mismo paquete lo muestra.
- **Responde a:** pregunta 3 del reto ("¿Qué se resuelve sin intervención humana y qué no? ¿Cómo decides ese límite?")

## Contexto

El pipeline debe reaccionar rápido con la menor intervención manual posible, pero algunas acciones no deben ejecutarse sin una persona. Hay dos preguntas distintas que se suelen mezclar:

1. **¿Qué tan urgente es?** La responde CISA SSVC con cuatro decisiones: Track, Track\*, Attend y Act. La guía de CISA ya implica intervención humana en Attend ("atención de nivel supervisor") y en Act ("supervisión y liderazgo").
2. **¿Qué puede hacer el sistema solo?** SSVC no basta para responderla. Hay acciones cuyo riesgo no depende de la urgencia de la vulnerabilidad, sino de lo **reversible** que es la acción y de lo **confiable** que es el dato:
   - Retirar una imagen o reiniciar una flota puede romper producción, aunque la vulnerabilidad sea Track.
   - Un hallazgo con un intento de manipulación (vuln-003) exige revisión de seguridad, aunque la decisión sea Attend.
   - Declarar `not_affected` sin verificación suprime riesgo real.

## Decisión

Se usan dos ejes separados:

- `SsvcDecision` (urgencia), calculada con la Tabla 9 oficial de CISA.
- `AutonomyLevel` (qué puede hacer el sistema), calculado así:

**Paso 1: nivel por defecto según SSVC**

| SSVC | Nivel | Qué hace el sistema solo |
|---|---|---|
| Track | L1 | Prepara la corrección (abre el PR o el ticket) y avisa. Nunca hace merge |
| Track\* | L1 | Igual que Track, con monitoreo más cercano |
| Attend | L2 | Prepara todo; una persona aprueba el merge, el rebuild o la mitigación |
| Act | L2 | Igual que Attend, con escalamiento más rápido (política) |

**Paso 2: condiciones que fuerzan L3 (solo una persona decide), sin importar el SSVC**

| Condición | Motivo | Respaldo |
|---|---|---|
| `manipulation_suspected` | Hubo un intento de manipular el pipeline con datos externos | OWASP LLM01; NIST AI 600-1 |
| Propuesta de `not_affected` sin verificación determinista | Suprimir una vulnerabilidad sin evidencia es la falla más grave del pipeline | OpenVEX; ISO/IEC 27002 8.8 |
| Aceptación de riesgo | Es una decisión de negocio, con dueño y fecha de revisión | ISO/IEC 27002 8.8; NIST 800-53 SI-2 |
| Retiro de un activo | Puede romper algo cuyo uso no está en el inventario | NIST 800-53 CM-8 |
| Reinicio de flota (carril os-host) | Impacto operativo directo | NIST 800-53 SI-2 |
| Triage forense requerido (`forensic_triage_required`) | El agente recolecta evidencia y la analiza, pero la conclusión "no hubo compromiso" baja el riesgo y solo la firma una persona ([ADR-003](0003-agente-de-triage-forense.md)) | CISA BOD 26-04 (filas 1, 3 y 9); NIST SP 800-61r3; OWASP LLM01 y LLM09 |

**Nivel final = el más alto entre el paso 1 y el paso 2.** El nivel solo puede subir; ninguna regla, dato externo ni respuesta de la IA lo baja.

**L0** no se asigna a ningún hallazgo: es el trabajo que el sistema hace siempre, para todos (recepción, consolidación, enriquecimiento, clasificación, tickets, recordatorios, re-escaneo). Todo grupo termina como mínimo en L1.

En ningún nivel el sistema hace merge, despliega ni cierra un hallazgo por decisión de la IA (OWASP LLM06; NIST 800-53 AC-6). El paso a `fixed` lo hace solo el verificador determinista tras un re-escaneo.

## Resultado sobre los datos del reto

| Hallazgo | SSVC | Por defecto | Condición L3 | Nivel final |
|---|---|---|---|---|
| vuln-001 | Attend | L2 | — | L2 |
| vuln-002 | Track | L1 | — (el SBOM verifica la ausencia sin intervención) | L1 |
| vuln-003 | Attend | L2 | Manipulación sospechada | L3 |
| vuln-004/005 | Attend | L2 | — | L2 |
| vuln-006 | Track | L1 | Retiro de imagen o aceptación de riesgo | L3 |
| vuln-008 | Act | L2 | Triage forense (CVE en KEV con impacto total) | L3 |
| vuln-009 | Track | L1 | Reinicio de flota | L3 |

## Consecuencias

- **A favor:** el límite humano-máquina es auditable y explicable en una línea ("SSVC fija el piso; reversibilidad y confianza en el dato pueden subirlo"). Cada nivel queda registrado en el ledger con sus razones (`human_required_reasons`).
- **En contra:** más casos llegan a una persona que con un modelo basado solo en SSVC (vuln-006 y vuln-009). Se acepta porque son acciones difíciles de revertir.
- **Mitigación del costo humano:** las reglas aprendidas (G5b) permiten que casos repetidos se resuelvan solos, pero tampoco pueden bajar el nivel.

## Implementación

- `vulnpipe/models.py`: `AutonomyLevel`, `Decision.autonomy_level`, `Decision.human_required_reasons`, `Decision.forensic_triage_required`.
- `vulnpipe/policy.py`: `Policy.requires_forensic_triage(facts)` decide cuándo aplica la sexta condición (la condición vive en `config/policy.yaml`; que fuerce L3 está en código).
- `vulnpipe/route.py` (F3): cálculo del nivel. El mapeo SSVC → nivel y las condiciones L3 están en código, no en `config/policy.yaml`, porque son garantías de seguridad, no parámetros de negocio.
- Tests previstos: un caso por fila de la tabla anterior y un test que verifique que el nivel nunca baja.
