# Anexo · Intentos que no funcionaron

Lo que salió mal mientras se construía vulnpipe: qué pasó, por qué y cómo se corrigió. Están en orden de construcción y agrupados por tema. Cada corrección quedó en el código, en una prueba o en un documento, y aquí se indica dónde.

**Lo que dejan en limpio:**

- **Lo que se escribe de memoria falla.** Hubo conteos, nombres y formatos que parecían obvios y no lo eran. Ahora se verifican contra la fuente o con una prueba.
- **Probar en la nube revela lo que lo local esconde.** Casi la mitad de los fallos aparecieron solo al desplegar: permisos, empaquetado, tokens. La demo local estaba en verde todo ese tiempo.
- **Un fallo silencioso es peor que uno ruidoso.** Varios errores (prompts sin empaquetar, una clave mal pegada) los absorbió un manejo de errores correcto. Por eso se agregaron alarmas, métricas y verificaciones antes de desplegar.

---

## 1. Diseño y documentación

| Intento | Qué pasó | Corrección |
|---|---|---|
| Diagramas en Mermaid | Con tantos nodos se volvían ilegibles: cajas apiladas y flechas cruzadas | Diagramas generados en SVG con un script propio ([docs/diagramas/build.py](../docs/diagramas/build.py)), con una disposición controlada |
| Escribir de memoria la tabla de decisión de SSVC | Los conteos y algunas filas no coincidían con la tabla oficial de CISA | Se transcribió la tabla completa (36 filas) desde la fuente y una prueba comprueba cada fila |
| Documento de diseño con plantilla ISO 27001 (rotulado, código documental, control de versiones) | Ocupaba espacio y no respondía directamente a las 4 preguntas; el límite es de 2 páginas | Se quitó el control documental y se reescribió alrededor de las 4 preguntas y la tecnología |
| Segunda versión del documento | Visualmente cargada (cajas, colores, rótulos) | Versión sobria: texto, una tabla y nada de rotulación |
| Documento de resultados organizado por norma | No respondía lo que pide el reto: prioridad, acción y por qué | Reorganizado: una ficha por vulnerabilidad con esos tres campos |
| Anexo de normas que empezaba por los valores | Sin el marco teórico, los valores (por ejemplo, "PoC") no se entendían | Parte 1, marco teórico; parte 2, valores |
| Llamar "la SQLi" a vuln-001 en borradores | vuln-001 es CVE-2026-31201 en xml-fastparse; la inyección SQL es vuln-007 | Se corrigió en todos los documentos; los nombres se toman del dataset, no del recuerdo |
| Mostrar el resultado solo como Act, Attend, Track\* y Track | Los equipos piensan en Critical, High, Medium y Low; la escala SSVC no se entendía en un ticket | Etiqueta de riesgo Critical/High/Medium/Low encima del cálculo SSVC ([vulnpipe/risk.py](../vulnpipe/risk.py), [ADR-001 rev. 2](../docs/adr/0001-autonomia-ssvc-y-condiciones.md)) |

## 2. Agente de IA

| Intento | Qué pasó | Corrección |
|---|---|---|
| Fijar `temperature` en las llamadas al modelo | Los modelos actuales responden 400 con valores de muestreo no predeterminados | Se quitó el parámetro ([ADR-004](../docs/adr/0004-modelo-de-ia.md)) |
| Resumen de la IA sin límite en el prompt | El código rechazaba resúmenes largos, pero el prompt no decía cuánto era el máximo | El prompt fija el límite de 600 caracteres ([annexes/prompts/v1/tasks.md](prompts/v1/tasks.md)) |
| Verificador de reachability demasiado estricto | Rechazaba una afirmación correcta de "sin autenticación" cuando la línea citada era la definición de la función de autenticación | `_entrypoint_requires_auth()` en [vulnpipe/agent/tasks.py](../vulnpipe/agent/tasks.py), con prueba |
| Opus 5.5 en la comparativa | En vuln-008 dijo que una ruta con `requireSession` "no requiere autenticación", porque la falla de jwt-lite la anula. Es razonable como riesgo, pero no es lo que mide el campo | La verificación lo rechazó, que es lo esperado. Acción: precisar en el prompt que `requires_auth` describe el control tal como existe ([comparativa](../docs/comparativa-modelos/README.md)) |
| Respuestas grabadas de la IA indexadas por ID de hallazgo | En la nube, la semana 2 trae hallazgos nuevos sin respuesta grabada: todo terminaba en `ai_error` | El modo grabado (offline) queda solo para pruebas y CI; en la nube se usa un modelo real |

## 3. Despliegue en AWS

| Intento | Qué pasó | Corrección |
|---|---|---|
| Usar Amazon Bedrock | El formulario de caso de uso de Anthropic quedó bloqueado a nivel de cuenta; hay un caso de soporte abierto | API de Anthropic de forma temporal y solo en `challenge`; la plantilla impide usarla en `production` ([ADR-004 rev. 1 y 2](../docs/adr/0004-modelo-de-ia.md)) |
| Rol de ejecución de CloudFormation sin permisos para la transformación SAM | `CreateChangeSet` fallaba al expandir `AWS::Serverless` | Permiso de la transformación en el rol ([infra/bootstrap.yaml](../infra/bootstrap.yaml)) |
| Declarar `CodeUri` en `Globals` | `cloudformation package` lo ignoró y empaquetó la carpeta `infra/` (13 KB) en lugar del código | `CodeUri` en cada función ([infra/template.yaml](../infra/template.yaml)) |
| Paquete de la Lambda sin los prompts | `FileNotFoundError` al leer el prompt. El `Catch` de Step Functions lo absorbió y el pipeline siguió sin IA, sin que nadie se enterara | [infra/build.ps1](../infra/build.ps1) copia los anexos y falla si falta un archivo requerido; alarma `avp-agent-failed` |
| Pegar la clave de la API en la terminal | Se pegó el carácter de control `^V` en lugar de la clave: la API respondía 400 sin cuerpo | Cargar la clave con `(Get-Clipboard).Trim()` y verificar el formato antes de guardarla en Secrets Manager |
| Probar las métricas de CloudWatch | Las pruebas intentaban publicar métricas en AWS real | `_put_metrics` solo publica con `METRICS_ENABLED` ([vulnpipe/handlers/aws.py](../vulnpipe/handlers/aws.py)) |
| Notificar a Slack con AWS Chatbot | Faltaba el rol vinculado al servicio de Chatbot | `CreateServiceLinkedRole` acotado a Chatbot en el rol de ejecución |
| Regla `AnthropicNecesitaSuKey` | El despliegue fallaba porque faltaba una variable en el environment de GitHub, y el error no decía cuál | Paso de validación en [deploy.yml](../.github/workflows/deploy.yml) y salida con los eventos del fallo |
| Escribir scripts de Python con heredocs en la terminal | Las secuencias de escape (`\b`, `\a`) se corrompían | Los scripts se escriben como archivos |

## 4. CI/CD y GitHub

| Intento | Qué pasó | Corrección |
|---|---|---|
| Revisores obligatorios en el environment con el repo privado | GitHub respondió 422: en una cuenta gratuita, esa protección requiere un repo público | Documentado como supuesto S25; luego el repo pasó a público ([docs/supuestos.md](../docs/supuestos.md)) |
| Rol OIDC atado al nombre del repo | GitHub usa un `sub` inmutable con los IDs del dueño y del repo, y no coincidía | Parámetro `GitHubSubjectPrefix` con el formato inmutable |
| gitleaks en los pull requests | Necesitaba permiso `pull-requests: read`, y el workflow reutilizable heredaba permisos insuficientes | Permisos explícitos en [ci.yml](../.github/workflows/ci.yml) y [deploy.yml](../.github/workflows/deploy.yml) |
| Paginación en el GitHub simulado de las pruebas | `"page=1"` coincidía como texto dentro de `"per_page=100"` | El simulador compara el final de la ruta (`&page=1`) |
| Token de PR guardado en Secrets Manager | 401: el valor guardado no era el token | Se reemplazó con `put-secret-value`; alarma `avp-notification-errors` |
| Auto-merge sobre un PR ya abierto | El PR #11 se abrió antes de proteger `main`; al activar el auto-merge, el caso ya tenía PR y quedaba fuera | `ensure_auto_merge()` y una prueba de regresión ([tests/test_remediate.py](../tests/test_remediate.py)) |
| Push después de las fusiones automáticas | Rechazado: `main` tenía los commits de los PR fusionados | `git pull --rebase` antes del push |

## 5. Notificaciones y tickets

| Intento | Qué pasó | Corrección |
|---|---|---|
| Resumen de Slack en un hilo (`threadId`) | Los resúmenes de cada lote quedaban escondidos en un hilo | Sin `threadId`: un mensaje por lote ([vulnpipe/notify.py](../vulnpipe/notify.py)) |
| Títulos de issue con Markdown escapado | Los títulos mostraban `\[ATTEND\]`: GitHub no interpreta Markdown en títulos | `_plain()` para títulos ([vulnpipe/tickets.py](../vulnpipe/tickets.py)) |
| Primer formato de ticket | Título y descripción poco claros: no decían la prioridad, el plazo ni qué hacer | Título `[CRITICAL · vence 23-nov · KEV] …` y cuerpo con el riesgo, el porqué SSVC y "Qué hacer" |
