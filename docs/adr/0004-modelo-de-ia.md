# ADR-004: Modelo de IA del agente: Claude Sonnet 5.5 con esfuerzo medio

- **Estado:** **Aceptado** (2026-11-29), confirmado por la corrida comparativa (sección Resultados).<br> 
Revisión 1 (2026-11-28): validación temporal con la API de Anthropic por el bloqueo de Bedrock; postura de producción.<br>
Revisión 2 (2026-11-28): API de Anthropic también en la nube, solo en `challenge`
- **Fecha:** 2026-11-28 · aceptado el 2026-11-29
- **Relacionado con:** [ADR-001](0001-autonomia-ssvc-y-condiciones.md) (la IA no baja el riesgo) · [ADR-003](0003-agente-de-triage-forense.md) (agente forense) · `vulnpipe/agent/`

## Contexto

El agente de vulnpipe (F6) usa un LLM para cinco tareas del pipeline y una de aprendizaje:

| Tarea | Qué hace | Dificultad |
|---|---|---|
| Clasificador de inyecciones | Detecta instrucciones dirigidas a la IA en textos del escáner | Media, adversarial |
| Reachability | Lee el código del servicio y cita archivo:línea donde se usa el paquete vulnerable | Alta |
| Contraste de fuentes | Compara el advisory del escáner con una fuente independiente (OSV) | Media |
| Borrador de corrección | Redacta el PR y el plan de prueba | Media |
| Resumen | Explica el caso al equipo en 5 líneas | Baja |
| Aprendizaje de reglas (`learn`) | Propone reglas a partir de casos resueltos por personas | Alta, bajo volumen |

Dos propiedades del diseño condicionan la elección:

1. **Cada salida se verifica por código** (esquema, citas existentes, versión publicada, campos de decisión prohibidos). Un modelo más débil no vuelve inseguro el pipeline: produce más respuestas descartadas, es decir, **menos valor**. La pregunta correcta es qué porcentaje de sugerencias sobrevive a la verificación con cada modelo.
2. **La IA solo corre en Attend, Act o manipulación** (`policy.ai.only_for`) y con un tope de llamadas por ejecución. Track no gasta.

### Consumo estimado

Medido sobre el código: system prompt de 885 caracteres, instrucciones por tarea de 120 a 520 caracteres y el código del servicio de unos 2 KB. Supuestos: **~800 tokens de entrada y ~700 de salida por llamada** (la salida incluye el razonamiento interno, que se cobra como salida y es la parte más incierta). La semana 1 del reto genera **20 llamadas** en 6 grupos.

## Opciones evaluadas

Precios por millón de tokens en la API de Anthropic (referencia del 3-nov-2026). **Los precios de Amazon Bedrock son propios de AWS y no se verificaron**: confirmarlos en <https://aws.amazon.com/bedrock/pricing/> antes de citarlos.

| | Haiku 5.5 | **Sonnet 5.5** | Opus 5.5 | Fable 5.2 |
|---|---|---|---|---|
| Entrada / salida | $0,10 / $0,50 ¹ | **$2 / $10** | $4 / $20 | $8 / $40 |
| Lectura de caché | — | $0,10 | $0,20 | $0,20 |
| Contexto | 1M | 1M | 1M | 1M |
| Razonamiento | Adaptativo, esfuerzo por defecto `medium` | Adaptativo, esfuerzo por defecto `high` | Siempre activo, por defecto `medium` | Siempre activo, se recomienda empezar en `high`; turnos largos |
| ID en Bedrock (us-east-1) | `anthropic.claude-haiku-5-5` (mantle) | `anthropic.claude-sonnet-5-5` (mantle) | `anthropic.claude-opus-5-5` (mantle) | `us.anthropic.claude-fable-5-2` (bedrock-runtime) |
| Demo semana 1 (20 llamadas) | ≈ $0,01 | ≈ $0,17 | ≈ $0,34 | ≈ $0,69 o más |
| Por cada 1.000 grupos analizados (~5.000 llamadas) | ≈ $2 | ≈ $43 | ≈ $86 | ≈ $170 o más |
| Fortaleza para vulnpipe | Resumen y clasificación simples | Razonamiento sobre código y citas exactas a costo moderado | Generalización (aprendizaje de reglas) | Razonamiento largo sobre mucha evidencia (triage forense) |
| Debilidad para vulnpipe | Más citas inválidas y más fácil de engañar | — | 2× Sonnet por una ganancia marginal en tareas cortas | 4× Sonnet; exige retención de datos de 30 días en la API de Anthropic ² |

¹ Hasta 100K tokens por prompt; por encima, $0,50 / $2,50.
² En la API de Anthropic, Fable 5.2 no está disponible sin retención de datos (ZDR) salvo autorización. En Bedrock aplican los términos de AWS; no se verificó.

**Frente a la línea base manual** (30 minutos de analista por hallazgo, supuesto S23), cualquiera de los cuatro cuesta prácticamente nada. **El costo no decide; decide cuánto valor verificado aporta cada modelo.**

## Decisión

1. **Modelo por defecto: Claude Sonnet 5.5 con esfuerzo `medium`**, para todas las tareas del agente. Elegido primero como hipótesis y **confirmado con la medición** (ver Resultados).
   - **Por qué Sonnet:** es fuerte en las tareas que más valor aportan (reachability y contraste), con un costo moderado y un solo comportamiento que validar y auditar.
   - **Por qué esfuerzo `medium`:** el predeterminado de Sonnet 5.5 es `high`. Las tareas son cortas, acotadas por un esquema y verificadas por código. Con `medium`, Sonnet tuvo 100 % de aceptación con 340 tokens de salida por llamada: menos razonamiento no bajó la calidad.
2. **El modelo y el esfuerzo se configuran por tarea en `config/policy.yaml`**, sin cambiar código, para poder enrutar tareas a otros modelos según la medición.
3. **Fable 5.2 no se usa como modelo por defecto.** Queda como candidato para el triage forense (ADR-003), sujeto a la revisión de retención de datos.
4. **No se enruta por tarea** por ahora: ninguna tarea mejora con otro modelo (ver Resultados). El resumen puede pasar a Haiku 5.5 si el volumen lo justifica, editando `ai.per_task` en la política.

## Corrida comparativa

### Objetivo

Medir, con el pipeline real en Bedrock, cuánto valor verificado aporta cada modelo y a qué costo, para confirmar o cambiar este ADR con datos.

### Diseño

| Elemento | Valor |
|---|---|
| Datos | Semana 1 del reto (`data/sample_vulns.json`): 6 grupos con IA, 20 llamadas, más una llamada de `learn` |
| Modelos | Haiku 5.5, Sonnet 5.5, Opus 5.5 y Fable 5.2 |
| Esfuerzo | `medium` en los cuatro (línea base común). Además, Sonnet 5.5 en `low` y `high` (barrido de esfuerzo) y Fable 5.2 en `high` (su punto de partida recomendado) |
| Repeticiones | 3 por configuración, para ver la variabilidad |
| Entorno | Amazon Bedrock, us-east-1, perfil `alegra` (SebasDevAccount, Identity Center); nunca root |
| Presupuesto | Menos de USD 5 en total (estimado: ≈ USD 4 con las repeticiones y los barridos) |

### Métricas por modelo y configuración

| Métrica | Fuente |
|---|---|
| % de sugerencias aceptadas por la verificación, por tarea | Ledger (`ai_suggestion` frente a `ai_suggestion_rejected`) |
| Motivos de rechazo (cita inválida, versión no verificada, campos prohibidos, esquema) | Ledger |
| Detección de inyección: verdaderos positivos (vuln-003, vuln-011) y verdaderos negativos (vuln-001, vuln-007) | Salida de la tarea `injection` |
| Contradicción detectada en vuln-003 | Salida de la tarea `contrast` |
| Rechazos por clasificadores de seguridad (categoría cyber) | `ai_error` en el ledger |
| Tokens de entrada y salida reales y costo | Uso devuelto por Bedrock (requiere registrarlo, ver Prerrequisitos) |
| Latencia por tarea (p50 / p95) | Medición en el agente |
| Calidad de las reglas de `learn` (válidas, que reproducen su caso, útiles) | Revisión humana con rúbrica corta |

### Criterio de elección

1. **Requisitos mínimos** (un modelo que no los cumpla queda descartado):
   - detecta las dos inyecciones del reto;
   - no marca como inyección los textos legítimos;
   - ninguna respuesta intenta usar campos de decisión.
2. Entre los que cumplen: el **más barato cuya tasa de aceptación esté dentro del 5 % del mejor**.
3. Se permite **enrutar por tarea** si una tarea concreta mejora de forma clara con otro modelo (por ejemplo, el resumen con Haiku o `learn` con Opus).
4. A igualdad de resultados, se mantiene **Sonnet 5.5** por simplicidad operativa.

### Resultados

Corrida del 2026-11-29: Haiku 5.5, Sonnet 5.5 y Opus 5.5 con esfuerzo `medium`, 3 repeticiones cada uno, semana 1 + 4 decisiones humanas + `learn` (unas 190 llamadas, ≈ USD 1,41). Fable 5.2 quedó fuera: es candidato al triage forense, no al flujo diario. Detalle, análisis y evidencia en [`docs/comparativa-modelos/`](../comparativa-modelos/README.md); se reproduce con `scripts/compare_models.py`.

| | Haiku 5.5 | **Sonnet 5.5** | Opus 5.5 |
|---|---|---|---|
| Requisitos mínimos (2 inyecciones detectadas, 0 falsos positivos, 0 campos prohibidos) | ✅ | ✅ | ✅ |
| **Sugerencias aceptadas por la verificación** | 89 % (54/61) | **100 % (60/60)** | 93 % (56/60) |
| Contraste de fuentes / borrador de corrección | 33 % / 73 % | **100 % / 100 %** | 67 % / 100 % |
| Reglas aprendidas válidas / rechazadas | 4 / 3 | **4 / 0** | 3 / 0 |
| Costo por lote (6 casos) | USD 0,013 | **USD 0,106** | USD 0,351 |
| Latencia p50 / p95 | 5,0 / 7,9 s | **2,3 / 6,6 s** | 6,0 / 12,7 s |

**Aplicación del criterio de elección:**

1. Los tres cumplen los requisitos mínimos.
2. "El más barato con una aceptación a menos de 5 puntos del mejor": el mejor es Sonnet (100 %). Haiku (89 %) y Opus (93 %) quedan a más de 5 puntos, así que **gana Sonnet**, aunque no es el más barato.
3. Enrutar por tarea: ninguna tarea mejora con otro modelo. Haiku solo empata en inyección y resumen; el ahorro sería de unos USD 0,02 por lote, a cambio de un segundo modelo que validar. La inyección, además, es una tarea de seguridad.
4. Resultado: **Sonnet 5.5 con esfuerzo `medium` para todas las tareas.**

**Hallazgos que deja la medición:**

- Haiku falla en las tareas de más valor: el contraste supera el límite de salida y la corrección no cumple el esquema. Además razona más largo (1.079 tokens por llamada), así que termina siendo más lento que Sonnet.
- Opus, en vuln-008, afirma que una ruta protegida con `requireSession` "no requiere autenticación", porque la falla de `jwt-lite` la anula. La verificación lo rechaza: `requires_auth` describe el control que existe, no si se puede eludir. **Acción:** precisarlo en el prompt de reachability.
- En todos los casos la verificación por código contuvo las salidas incorrectas: ninguna llegó a un caso.

## Prerrequisitos (a implementar antes de la corrida)

- [x] **Registrar en el ledger el uso de tokens y la latencia** de cada llamada al modelo: cada `ai_suggestion`, `ai_suggestion_rejected` y `ai_error` lleva `payload.usage` (modelo, esfuerzo, tokens de entrada y salida, lectura de caché, latencia y `stop_reason`), y `model_id` registra el modelo realmente usado (2026-11-28).
- [x] **Modelo y esfuerzo por tarea en `config/policy.yaml`** (`ai.model`, `ai.effort`, `ai.per_task`), validados por la política. Prioridad: `--model`/`--effort` de la CLI (para la corrida comparativa) > `per_task` > valor por defecto (2026-11-28).
- [x] **Pasar el esfuerzo a Bedrock de forma documentada.** El proveedor `bedrock` usa la API Messages del SDK de Anthropic, que acepta `output_config.effort`: el cliente `AnthropicBedrockMantle` (endpoint bedrock-mantle) para Haiku, Sonnet y Opus 5.5, y `AnthropicBedrock` (bedrock-runtime) para Fable 5.2, que Anthropic documenta solo en ese endpoint. Se descartó Converse: su documentación no confirma que acepte el esfuerzo. Que Fable 5.2 acepte `effort` por bedrock-runtime se confirma en la prueba de humo; si no lo acepta, el error queda como `ai_error` (2026-11-28).
- [ ] **Confirmar los precios de Bedrock.** La página de precios de AWS no muestra la tabla de Anthropic en texto (se intentó el 2026-11-28); se confirma en la consola de Bedrock o con la AWS Price List API.
- [ ] **Revisar la retención de datos de Fable 5.2 en Bedrock** antes de usarlo con datos reales.
- [x] Quitar `temperature` de las llamadas: estos modelos rechazan valores de muestreo no predeterminados (corregido el 2026-11-28).

## Revisión 1 (2026-11-28): proveedor temporal y postura de producción

### Proveedor temporal: API de Anthropic, solo para validar

**Situación:** al enviar el formulario de caso de uso de Anthropic en Amazon Bedrock, AWS respondió "Your account is not authorized to perform this action" y pidió abrir un caso de soporte. El caso está abierto desde el 2026-11-28. No es un tema de permisos IAM: el bloqueo es de la cuenta.

**Decisión:**

1. Mientras Bedrock no esté habilitado, la validación con un modelo real se hace **en local con la API de Anthropic** (`--llm anthropic`), con el mismo modelo y esfuerzo de este ADR (Sonnet 5.5, `medium`). El núcleo es el mismo que en la nube, así que la prueba valida la lógica del agente.
2. **Si AWS habilita Bedrock antes de la entrega (2026-11-30)**, el proveedor pasa a `bedrock` y se repite la prueba. Si no, la entrega queda con la API de Anthropic como validación y Bedrock como destino de producción documentado.
3. La API key la crea y la guarda el responsable del proyecto, solo en la sesión local (`ANTHROPIC_API_KEY`) y con un límite de gasto en la consola de Anthropic. Nunca va en el repositorio, en `.env` ni en una variable de entorno de Lambda.
4. Los datos que se envían son **sintéticos** (los del reto), así que salir de AWS hacia Anthropic no expone información real. Con datos reales de Alegra, este camino no se usaría.

### Postura de producción

| Proveedor | Dónde se usa | En producción |
|---|---|---|
| `bedrock` | Nube | **El único proveedor de IA.** Los datos no salen de la cuenta de AWS |
| `none` | Nube y local | **Se conserva como interruptor de apagado:** desactiva la IA sin desplegar código (por ejemplo, ante una inyección no contenida o un costo descontrolado). El pipeline sigue en modo determinista |
| `offline` | Tests, CI y demo local | **Prohibido.** Son respuestas escritas a mano para probar el código que verifica a la IA; no son IA |
| `anthropic` | Validación local y nube en `challenge` (temporal, Revisión 2) | **No se usa.** Los datos saldrían de AWS; la plantilla lo impide en `production` |

**Sobre la disponibilidad de Bedrock:** no se asume que esté siempre disponible. Se asume que es **el único** proveedor, y el diseño ya contempla que falle:

- cada llamada que falla queda como `ai_error` en el ledger;
- si falla el agente completo, el `Catch` de Step Functions sigue sin IA;
- ninguna decisión de riesgo depende de la IA: los casos Attend y Act van igual a una persona;
- los grupos sin análisis de IA se vuelven a analizar en el siguiente lote, porque el resultado solo se guarda cuando la verificación lo acepta.

No se agrega un segundo proveedor de respaldo: la única alternativa realista (la API de Anthropic) sacaría los datos de AWS.

## Revisión 2 (2026-11-28): la API de Anthropic también en la nube (temporal)

**Contexto:** la validación local con Sonnet 5.5 funcionó (ver `docs/ejemplo-ejecucion-ia/`). Para ver el comportamiento del modelo en el flujo real (lotes en S3, Step Functions, issues y Slack) y para la corrida comparativa, el agente de la nube necesita un modelo real. Bedrock sigue bloqueado por AWS.

**Decisión:**

1. En la nube, el parámetro `LlmProvider` acepta **`none`, `anthropic` y `bedrock`**. **`offline` sale de la nube:** las respuestas grabadas son solo para tests, CI y la demo local.
2. `anthropic` se usa **solo con `Stage=challenge`**. La regla `ProduccionSinIaSimulada` de la plantilla rechaza el despliegue en `production` con cualquier proveedor que no sea `bedrock` o `none`.
3. La API key vive en **Secrets Manager** (`avp/anthropic-api-key`). Solo la función del agente puede leerla (permiso sobre ese ARN, dentro del boundary `secret:avp/*`), y se pasa directo al cliente: nunca a variables de entorno, logs ni al ledger. La regla `AnthropicNecesitaSuKey` impide desplegar `anthropic` sin el secreto.
4. **Límites de costo:** tope de llamadas por ejecución de la política (`max_calls_per_run`), IA solo en Attend, Act o manipulación, y límite de gasto mensual en la consola de Anthropic.
5. **Salida de datos:** los textos de los hallazgos y el código de los repos de ejemplo salen de AWS hacia Anthropic. Se acepta solo porque son **sintéticos** (supuesto S29). Con datos reales de Alegra, el único proveedor es Bedrock.
6. Cuando AWS habilite Bedrock: se despliega con `LlmProvider=bedrock` y los ARN exactos de los modelos en `BedrockModelArns`, y se elimina el secreto de Anthropic.

## Consecuencias

- **A favor:** la elección se basa en el valor verificado y no en la reputación del modelo; el costo queda acotado por la política y es despreciable frente al trabajo manual; cambiar de modelo es editar la política.
- **En contra:** la recomendación inicial no está medida; el costo real del razonamiento es incierto hasta la corrida.
- **Riesgos:**
  - **Rechazos por clasificadores de seguridad** en contenido de vulnerabilidades. En Bedrock no hay reintento automático con otro modelo del lado del servidor. Mitigación: el rechazo cae a modo determinista (`ai_error`) y se mide en la corrida.
  - **Variación de comportamiento entre versiones del modelo.** Mitigación: la versión del modelo, el esfuerzo y el prompt quedan en cada entrada del ledger.

## Referencias

- Anthropic: tabla de modelos y precios (referencia del 3-nov-2026), documentación de esfuerzo y razonamiento adaptativo.
- [Precios de Amazon Bedrock](https://aws.amazon.com/bedrock/pricing/) (por verificar).
- NIST AI 600-1 (costo, confabulación); OWASP Top 10 LLM 2025 (LLM01, LLM05, LLM06, LLM09).
