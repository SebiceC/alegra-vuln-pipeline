# vulnpipe · Documento de diseño

> Reto Cloud Security: del reaccionar a prevenir · Alegra · noviembre de 2026 · Versión para imprimir: [PDF](Documento-de-diseno-vulnpipe.pdf) · [Word](Documento-de-diseno-vulnpipe.docx)

vulnpipe lleva cada vulnerabilidad de código y de sistema operativo **desde la detección hasta su corrección o una decisión documentada**. Una idea guía todo el diseño: **la IA sugiere y el código decide**. La IA puede subir el riesgo de un caso, nunca bajarlo.

## Parte 1 · Priorización y tratamiento

### 1. ¿Qué atiendo primero?

Cada caso recibe un **riesgo Critical, High, Medium o Low**, pero no lo da el CVSS: lo calcula la **tabla de CISA SSVC** con el contexto del caso, y eso fija el plazo: 72 horas, 7, 30 o 90 días (si está en KEV, nunca más de 14 días, CISA BOD 26-04). Dentro de cada nivel, va primero lo que vence antes. Ejemplo: vuln-008 tiene CVSS **medio**, pero se está explotando y está expuesta → riesgo **Critical**; vuln-002 tiene CVSS **crítico**, pero no está en producción → riesgo **Low**.

- **Información más allá de la severidad:** si se está explotando (KEV, exploit público), si el activo está expuesto y requiere autenticación, el impacto técnico, qué tan crítico es el servicio y si el componente realmente se ejecuta.
- **Duplicados:** se agrupan por causa raíz. vuln-004 y vuln-005 son el mismo OpenSSL de la imagen base: un caso, un dueño, una corrección.
- **Ruido:** solo se descarta con evidencia. vuln-002 se cierra porque el SBOM confirma que el paquete no está; vuln-006 no se descarta solo por no ejecutarse: lo decide una persona.

### 2. ¿En qué cambia el código frente al sistema operativo?

| | Código | Sistema operativo |
|---|---|---|
| **Quién corrige** | El equipo dueño del repositorio | Plataforma, dueña de la imagen base o de los servidores |
| **Cómo** | Un PR que actualiza la dependencia: en riesgo Low o Medium lo abre el pipeline solo; en High o Critical lo prepara la IA y lo aprueba una persona | Reconstruir la imagen base y redesplegar los servicios que la usan; en servidores, parche y reinicio aprobado |
| **Cuándo se cierra** | Cuando el re-escaneo ya no lo encuentra | Servicio por servicio, a medida que se redespliega |

## Parte 2 · Automatización y riesgos

### 3. ¿Qué se resuelve sin intervención humana?

- **Automático (riesgo Low y Medium):** priorizar, asignar dueño y plazo, abrir el ticket y avisar por Slack. Si es una dependencia con versión verificada, el pipeline **abre el PR**; si además es un parche (1.2.0 → 1.2.1), **se fusiona solo cuando el CI pasa**: es un cambio estándar preaprobado. Lo que funcionó queda como **runbook** para la próxima vez, y el re-escaneo cierra el caso.
- **Con aprobación (riesgo High y Critical):** la IA prepara el análisis y la corrección; una persona aprueba.
- **Siempre una persona:** sospecha de manipulación, posible explotación, aceptar un riesgo o retirar un activo, y reiniciar servidores.

**El límite** lo marcan tres preguntas: ¿el riesgo pide actuar ya?, ¿el cambio es seguro (un parche que pasa los tests) o puede romper algo? y ¿la evidencia es confiable? Si alguna genera duda, decide una persona. Un salto de versión mayor o un CI en rojo nunca se fusiona solo. La IA nunca cierra, fusiona ni despliega: lo hace el código, bajo esas reglas.

### 4. ¿Qué podría salir mal en el propio pipeline?

| Riesgo | Cómo se controla |
|---|---|
| **Alguien manipula el texto del escáner para engañar a la IA (vuln-003)** | Se detecta con reglas, con la IA y contrastando con otra fuente; el caso pasa a revisión humana |
| **La IA inventa evidencia o versiones** | El código comprueba cada cita y cada versión; lo falso se descarta |
| **La IA hace más de lo que debe** | No tiene herramientas ni permisos: solo devuelve texto que el código valida |
| **Alguien altera las decisiones o la evidencia** | Registro encadenado e inmutable (S3 Object Lock); cualquier cambio se detecta |
| **El pipeline falla en silencio** | Alarmas en Slack; si la IA cae, el pipeline sigue sin ella |

## Tecnología

### 5. ¿Qué tecnologías uso y por qué?

| Tecnología | Por qué |
|---|---|
| **AWS Step Functions, Lambda y EventBridge** | **Es la nube de Alegra**, que ya usa Lambda, SQS y SNS y está migrando a serverless: el equipo lo opera sin aprender otra plataforma. Se activa con cada escaneo, sin servidores, y cada paso queda visible y con reintentos |
| **DynamoDB y S3 con Object Lock** | Guarda el historial de cada caso entre escaneos y una evidencia que nadie puede borrar |
| **Claude Sonnet 5.5 (Amazon Bedrock)** | El mejor resultado medido: 100 % de respuestas válidas frente a 89 % de Haiku y 93 % de Opus, a USD 0,11 por lote ([comparativa](comparativa-modelos/README.md)). Bedrock mantiene los datos en AWS y Alegra ya lo usa para IA |
| **GitHub Issues y Slack** | **Son las herramientas de trabajo de los equipos de Alegra:** el caso llega como tarjeta al tablero y el resumen al canal de Slack, sin entrar a la consola |
| **SAM y GitHub Actions** | GitHub Actions es el CI/CD de Alegra; la infraestructura es código revisable y se despliega sin llaves de larga duración |
| **CISA SSVC, KEV, EPSS y OpenVEX** | Criterios públicos y explicables: cualquier decisión se puede justificar |

**Descartado:** un agente autónomo con herramientas, porque las tareas son conocidas y darle poder de acción a la IA abre la puerta a la manipulación. **Costo:** menos de USD 2 al mes al volumen del reto.

El detalle técnico de cada decisión está en [adr/](adr/), los supuestos en [supuestos.md](supuestos.md) y la arquitectura en [01-diagrama.md](01-diagrama.md).
