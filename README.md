# vulnpipe · Tratamiento de vulnerabilidades con IA

**Reto técnico Cloud Security (AI-driven) · Alegra · noviembre de 2026**

vulnpipe lleva cada vulnerabilidad de **código y de sistema operativo Linux** desde la detección hasta su **corrección o una decisión documentada**, con la mínima intervención manual y trazabilidad completa. Prioriza por el **riesgo real en el entorno** (CISA SSVC), no por la severidad del CVE; la IA analiza, verifica y redacta, pero **sugiere y el código decide**: nunca baja el riesgo, cierra ni despliega por su cuenta en vulnerabilidades clasificadas como Altas o Criticas.

Está construido y **desplegado en AWS**: recibe los escaneos, prioriza, abre tickets en un tablero de Github, avisa por Slack, abre el PR de corrección de los casos de bajo riesgo, lo fusiona solo cuando el CI pasa y deja escrito un runbook de lo que funcionó.

---

## Entregables

| # | Entregable | Dónde |
|---|---|---|
| 1 | **Diagrama del pipeline** | [docs/01-diagrama.md](docs/01-diagrama.md) (flujo, arquitectura en AWS, agente de IA y estados) |
| 2 | **Documento de diseño** (2 páginas: las 4 preguntas y la tecnología) | [PDF](docs/Documento-de-diseno-vulnpipe.pdf) · [Word](docs/Documento-de-diseno-vulnpipe.docx) · [web](docs/02-diseno.md) |
| 3 | **Resultados sobre las 6 vulnerabilidades** (prioridad, acción y por qué) | [PDF](docs/Resultados-6-vulnerabilidades.pdf) · [Word](docs/Resultados-6-vulnerabilidades.docx) |
| 4 | **Artefacto funcional** | Este repositorio: [cómo probarlo en 2 minutos](#pruébalo-en-2-minutos-sin-credenciales) · [cómo funciona en AWS](#así-funciona-en-aws) |
| 5 | **Anexos** | [Normas, marcos y sus valores](docs/Anexo-normas-y-valores.pdf) · [Prompts de la construcción](annexes/conversaciones/README.md) · [Intentos que no funcionaron](annexes/intentos-fallidos.md) · [Prompts del agente](annexes/prompts/v1/) · [Comparativa de modelos de IA](docs/comparativa-modelos/README.md) · [Ejecución con un modelo real](docs/ejemplo-ejecucion-ia/README.md) · [Decisiones de arquitectura (ADR)](docs/adr/) · [Supuestos](docs/supuestos.md) |

---

## Pruébalo en 2 minutos (sin credenciales)

No necesitas cuenta de AWS ni claves de IA: la demo corre en tu equipo con los datos del reto. Las respuestas de la IA en la demo **no vienen de un modelo**: están escritas a mano para probar el código que verifica a la IA. La ejecución con Claude real está en [docs/ejemplo-ejecucion-ia](docs/ejemplo-ejecucion-ia/README.md) y en la [comparativa de modelos](docs/comparativa-modelos/README.md).

**Requisitos:** Python 3.12 o superior y git.

```bash
git clone https://github.com/SebiceC/alegra-vuln-pipeline.git
cd alegra-vuln-pipeline
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux o Mac:  source .venv/bin/activate
pip install -e ".[dev]"
python scripts/demo.py
```

`scripts/demo.py` recorre el ciclo de vida completo con fechas fijas, para que el resultado sea siempre el mismo:

| Paso | Qué muestra |
|---|---|
| Semana 1 | Recepción de las 11 vulnerabilidades (las 6 del reto y 5 adicionales), priorización y análisis de IA |
| Decisiones humanas | Aprobar correcciones, asignar un dueño, aceptar un riesgo con fecha |
| Aprendizaje | La IA propone reglas a partir de esas decisiones; una persona aprueba una |
| Semanas 2 y 3 | Re-escaneos: cierres por evidencia, una corrección parcial, una regresión y la regla aprendida aplicada sola |
| Barrido | Un CVE entra al catálogo KEV y el caso sube solo a Critical |
| Verificación | El registro de auditoría (ledger) mantiene intacta su cadena de hashes |

Al final, las salidas quedan en `out/demo/`:

| Archivo | Contenido |
|---|---|
| `report.md` | Tabla con la prioridad, el plazo, el estado y la acción de cada caso |
| `vex.json` | El estado de cada vulnerabilidad en formato estándar OpenVEX |
| `tickets.json` | Los tickets tal como se crean en GitHub Issues |
| `ledger.jsonl` | Cada decisión registrada y encadenada por hash |
| `runbooks.md` | Las correcciones que funcionaron |

Otros comandos útiles:

```bash
pytest                                                       # todas las pruebas
vulnpipe explain G-8b70e9c9 --out out/demo                   # por qué vuln-003 tiene su prioridad
vulnpipe run data/sample_vulns.json --out out/mia --llm none  # una corrida sin IA
```

---

## Así funciona en AWS

El pipeline está desplegado en una cuenta propia de AWS. Como esa cuenta no es accesible desde fuera, aquí está la evidencia en capturas y en lo que sí es público.

**Lo que puedes ver directamente, sin cuenta:**

- [**GitHub Actions**](https://github.com/SebiceC/alegra-vuln-pipeline/actions): el CI de cada cambio (pruebas, plantillas, demo completa y búsqueda de secretos) y los despliegues a AWS.
- [**Tablero de casos**](https://github.com/users/SebiceC/projects/1/views/1) y [**issues**](https://github.com/SebiceC/alegra-vuln-pipeline/issues?q=label%3Avulnpipe): un ticket por caso, creado por el pipeline en la nube.
- [**PR #11**](https://github.com/SebiceC/alegra-vuln-pipeline/pull/11) y [**PR #12**](https://github.com/SebiceC/alegra-vuln-pipeline/pull/12): correcciones abiertas por el pipeline y **fusionadas automáticamente** cuando el CI pasó.
- **Canal de Slack** con los avisos: [unirse con este enlace](https://join.slack.com/t/retotecnicoalegra/shared_invite/zt-4ih3kp76b-RUIxYZVXZfVYcGifyCghdQ).

### 1. Un escaneo llega y el pipeline lo procesa

Cada lote que llega a S3 dispara una ejecución de Step Functions: recepción y priorización, análisis de IA (solo en los casos importantes) y publicación de la evidencia.

![Ejecución en Step Functions](docs/img/01-step-functions.jpeg)

Si la IA falla, el pipeline **sigue sin ella** (el paso queda en naranja) y ninguna decisión se pierde:

![Agente de IA caído y el pipeline continúa](docs/img/02-step-functions-ia-caida.jpeg)

### 2. Cada caso llega como ticket al tablero

![Tablero de casos](docs/img/03-tablero.jpeg)

El ticket muestra la prioridad, el plazo, **por qué** (cada punto de la tabla de CISA SSVC) y el análisis de la IA verificado por código:

![Ticket de un caso](docs/img/04-ticket.jpeg)

### 3. Los equipos reciben un resumen en Slack

Un mensaje por lote, no uno por hallazgo. Las alarmas (pipeline caído, IA con errores, notificaciones fallidas) llegan al mismo canal:

![Resumen en Slack](docs/img/05-slack-resumen.jpeg)

![Alarma en Slack](docs/img/06-slack-alarma.jpeg)

### 4. Los casos de bajo riesgo se corrigen solos

Para riesgo Low o Medium con un parche disponible, el pipeline abre el PR, el CI lo valida y GitHub lo **fusiona solo**. Los saltos de versión mayores y los casos importantes siempre los aprueba una persona.

![PR fusionado automáticamente](docs/img/07-pr-automerge.jpeg)

### 5. Lo que funcionó queda escrito

Cada corrección fusionada genera un runbook; cuando el re-escaneo confirma que la vulnerabilidad desapareció, queda **confirmado**:

![Runbooks](docs/img/08-runbooks.jpeg)

---

## Cómo está construido

**Principio:** el LLM sugiere, el código decide. La IA **no tiene herramientas que ejecutar**: devuelve un resultado que el código verifica (cada cita contra el código fuente, cada versión contra el registro de paquetes) y que solo puede **subir** el riesgo.

| Pieza | Tecnología |
|---|---|
| Orquestación | AWS EventBridge, Step Functions y Lambda (Python 3.13) |
| Estado y evidencia | DynamoDB; S3 con Object Lock y un registro encadenado por hash |
| IA | Claude Sonnet 5.5 (elegido por [comparativa medida](docs/comparativa-modelos/README.md)); destino de producción: Amazon Bedrock |
| Personas | GitHub Issues y Projects; resumen y alarmas por SNS → Slack |
| Infraestructura | AWS SAM, desplegada desde GitHub Actions con OIDC (sin llaves de larga duración) |
| Criterio | CISA SSVC, KEV, FIRST EPSS, CVSS v4.0, OpenVEX ([qué es cada uno](docs/Anexo-normas-y-valores.pdf)) |

**Seguridad del propio repositorio:** el CI corre pruebas, valida las plantillas, ejecuta la demo completa y busca secretos (gitleaks) en todo el historial; Dependabot actualiza dependencias; `main` exige el CI para fusionar; el despliegue requiere aprobación y usa credenciales temporales por OIDC; cada rol de AWS tiene un límite de permisos (permissions boundary).

---

## Lo que es de ejemplo

- **Las vulnerabilidades son las del reto** (CVE ficticios), más cinco casos que agregué para cubrir situaciones adicionales. Por eso **KEV y EPSS son simulados**.
- **El inventario de activos** ([data/inventory.json](data/inventory.json)) es ficticio: dueños, exposición y función de cada servicio salen del reto y de [supuestos documentados](docs/supuestos.md). En producción vendría de los tags de AWS, ECS, Inspector y CODEOWNERS.
- **Los repositorios de código** de `data/repos/` son fragmentos de ejemplo para que la IA verifique si el código vulnerable se usa. Los PR de corrección los modifican dentro de este mismo repositorio.
- **El proveedor de IA en la nube es la API de Anthropic**, de forma temporal: AWS aún no habilitó Bedrock en la cuenta ([ADR-004](docs/adr/0004-modelo-de-ia.md)). El destino de producción es Bedrock.

## Siguientes pasos

Conectar Amazon Inspector y Security Hub como fuentes reales (el adaptador ASFF ya existe), generar el inventario desde AWS, el agente de triage forense con herramientas de solo lectura ([ADR-003](docs/adr/0003-agente-de-triage-forense.md)) y un sistema de gestión de IA alineado con ISO/IEC 42001.

## Estructura

```
docs/        diagramas, documento de diseño, resultados, anexo de normas, ADR, supuestos
vulnpipe/    paquete Python: núcleo, agente de IA, CLI y handlers de Lambda
scripts/     demo del ciclo completo y comparativa de modelos
data/        vulnerabilidades del reto, re-escaneos, inventario y repos de ejemplo (ficticios)
infra/       plantillas de AWS (bootstrap y aplicación) y empaquetado
tests/       pruebas automatizadas
annexes/     prompts de la construcción, prompts del agente e intentos que no funcionaron
```
