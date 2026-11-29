# ① Diagrama del pipeline

> **Estado:** aprobado (2026-11-28). Las partes de F3 a F7 describen la arquitectura objetivo; se marcan como construidas a medida que avanzan.

Cuatro vistas del mismo sistema. Todas se leen **de izquierda a derecha y de arriba hacia abajo**, y usan la misma convención de colores:

| Color | Significado |
|---|---|
| Verde | Automático (código determinista) |
| Amarillo | IA: sugiere, nunca decide |
| Rojo | Decisión humana |
| Gris | Evidencia y registro |

Los servicios de AWS aparecen con su ícono oficial ([AWS Architecture Icons](https://aws.amazon.com/architecture/icons/)).

---

## 1. Flujo de una vulnerabilidad

De la detección al cierre o a la decisión documentada. Cada franja es una etapa (fases de ISO/IEC 30111); los números entre paréntesis, como "(3)", indican a qué franja vuelve un caso en lugar de cruzar el diagrama con una flecha.

![Flujo de una vulnerabilidad](diagramas/01-flujo.png)

**Dónde interviene una persona y por qué:**

| Punto | Cuándo | Fundamento |
|---|---|---|
| Aprobar merge, rebuild o mitigación | Attend y Act (L2) | CISA SSVC: atención de supervisión; [ADR-001](adr/0001-autonomia-ssvc-y-condiciones.md) |
| Aceptar riesgo, retirar activo, confirmar `not_affected` sin verificación, reiniciar flota | Siempre (L3) | ADR-001: acciones irreversibles o que bajan el riesgo |
| Revisar sospecha de manipulación | Siempre (L3) | OWASP LLM01 |
| Firmar "sin indicios de compromiso" | Triage forense (L3) | Hoy lo hace una persona. El agente forense está diseñado en [ADR-003](adr/0003-agente-de-triage-forense.md) (podría escalar, nunca descartar), no construido |
| Activar una regla aprendida | Siempre | La IA propone, una persona aprueba |

---

## 2. Arquitectura en AWS

Un solo núcleo de código (`vulnpipe`) corre igual en local (CLI) y en Lambda.

![Arquitectura en AWS](diagramas/02-aws.png)

| Control | Cómo se aplica |
|---|---|
| Mínimo privilegio (NIST 800-53 AC-6) | Un rol IAM por función, todos con límite de permisos; solo `AgentFn` llama al modelo, y a uno solo; `DecisionFn` es una Function URL con autenticación IAM: solo la invoca el rol de aprobadores |
| Auditoría (AU-2 / AU-12) | Ledger con hash encadenado en S3 con Object Lock; versión de política y de prompt en cada entrada |
| Sin llaves de larga duración | GitHub Actions despliega con OIDC y con aprobación del environment; los tokens de GitHub y la clave de la IA viven en Secrets Manager |
| Datos sensibles | Destino: Bedrock, dentro de la cuenta, para que el código y los datos no salgan de AWS. Hoy, de forma temporal y solo en `challenge`, la API de Anthropic ([ADR-004](adr/0004-modelo-de-ia.md), supuesto S29) |
| Falla silenciosa | Cola de errores (SQS) y 5 alarmas en CloudWatch que llegan a Slack por SNS; heartbeat por fuente en el barrido diario |
| Cambios automáticos acotados | El PR de corrección lo escribe el código, no la IA; se fusiona solo si es parche semver de riesgo Low o Medium y el CI obligatorio pasa; cada fusión queda como runbook ([ADR-001 rev. 3](adr/0001-autonomia-ssvc-y-condiciones.md)) |

---

## 3. Arquitectura del agente de IA

Principio: **el LLM sugiere, el código decide.** El agente investiga lo que hoy es trabajo manual; cada salida se valida antes de usarse y solo puede **subir** el riesgo.

![Arquitectura del agente de IA](diagramas/03-agente.png)

| Riesgo del agente | Control | Referencia |
|---|---|---|
| Inyección de prompt indirecta (advisories, logs) | Datos en `untrusted_data`, guard, clasificador aislado; el agente no puede bajar el riesgo | OWASP LLM01 · NIST AI 600-1 |
| Salida insegura | Esquema validado; markdown y enlaces escapados; nunca se ejecutan comandos generados | OWASP LLM05 |
| Agencia excesiva | Sin herramientas: el pipeline le entrega los datos en el prompt; la IA no ejecuta, no fusiona, no despliega ni cierra | OWASP LLM06 · AC-6 |
| Confabulación | Citas verificables; versiones contra el registro | OWASP LLM09 |
| Costo o avalancha | Solo Attend, Act o manipulación; límite de llamadas; modo determinista al superarlo | NIST AI 600-1 |

---

## 4. Ciclo de vida de un hallazgo (estados OpenVEX)

Cada transición queda en el ledger con su actor. Las que no aparecen se rechazan.

![Ciclo de vida de un hallazgo](diagramas/04-estados-vex.png)

---

## Recorrido de las vulnerabilidades del reto

| Hallazgo | Recorrido |
|---|---|
| vuln-001 | Recepción → SSVC Attend → tope de 3 días → la IA confirma reachability → PR → una persona aprueba → re-escaneo → `fixed` |
| vuln-002 | Recepción → Track → el SBOM verifica la ausencia → `not_affected` (`component_not_present`) → se cierra sin corrección |
| vuln-003 | Recepción → **el guard marca manipulación** → Attend + L3 → la IA contrasta fuentes y encuentra la contradicción → seguridad revisa → `under_investigation` |
| vuln-004 + 005 | Consolidadas por la imagen base → Attend → carril SO en contenedor → Plataforma reconstruye → re-escaneo parcial (30 de 38) → sigue `affected` |
| vuln-006 | Track → L3 → una persona acepta el riesgo o retira la imagen → `affected` con fecha de revisión |
| vuln-008 | KEV → Act → **triage forense** por una persona (L3) → firma "sin indicios" o se escala a incidente |

---

## Cómo se generan

Los diagramas son código, para que se puedan versionar y revisar como el resto del repositorio:

```
python docs/diagramas/build.py                                   # genera los SVG
powershell -File docs/diagramas/export_png.ps1                   # exporta PNG con Microsoft Edge
```

`build.py` define cada diagrama con posiciones fijas; `svgkit.py` dibuja nodos, grupos y flechas ortogonales con los íconos de `docs/diagramas/icons/`.
