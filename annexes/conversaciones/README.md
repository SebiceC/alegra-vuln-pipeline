# Anexo · Prompts de la construcción

Cómo se construyó vulnpipe con IA: los prompts clave que escribí, en mis palabras, y lo que produjo cada uno. Están agrupados por tema y en orden dentro de cada grupo. Se construyó entre el 27 y el 29 de noviembre de 2026.

Complementan otros dos anexos:

- [Intentos que no funcionaron](../intentos-fallidos.md): qué falló, por qué y cómo se corrigió.
- [Prompts del agente](../prompts/v1/): los prompts que el pipeline le envía al modelo en cada corrida.

## Cómo se usó la IA

- **Herramienta:** Claude Code (aplicación de escritorio), con Claude Opus 5.5.
- **División del trabajo:** yo defino el criterio, reviso, apruebo, despliego en AWS y hago los commits. La IA escribe código, pruebas y documentos, y propone; nada entra al repo ni a la nube sin que yo lo revise.
- **Límites que le puse:** no despliega, no usa la cuenta root, no ve ni escribe credenciales (las cargo yo en Secrets Manager) y no cambia un diagrama o documento aprobado sin explicarme antes el cambio.
- **Selección:** de unos 125 mensajes, quedan los que cambiaron una decisión. Los textos son literales, con "…" donde recorté. Las salidas de consola que pegué no se incluyen porque traen identificadores de la cuenta.

---

## 0. Arranque y método

| # | Prompt | Qué produjo |
|---|---|---|
| 1 | "te doy contexto, tengo 3 dias para hacer una prueba tecnica para este rol" (con la ficha del cargo y el PDF del reto) | Una guía de trabajo con los requisitos del reto, el contexto de Alegra y las preguntas a responder |
| 2 | "ante de empezar a construir lista los gaps que la guia aun no cumple" | Lista de vacíos antes de escribir código |
| 3 | "verifica que lo que planeamos construir cumple este requisito: 1. Diseña el sistema como si fuera a correr en producción: lo que entregues debe funcionar…" | Revisión del plan contra cada requisito del PDF |
| 4 | "dame tu las guias de las fases, yo elaboro los sistemas, despliego … y tu te encargas de documentacion aprobada y definiciones que se coman el tiempo, para yo centrarme en lo de valor" | La división del trabajo que se mantuvo hasta el final |

## 1. Criterio de priorización y normas

| # | Prompt | Qué produjo |
|---|---|---|
| 5 | "montaste en el modelo esta clase: [AutonomyLevel] … pero arriba charlarmos sobre definir la autonomia de acuerdo a track, track*, act y demas, puedes aclararme esto?" | **Corrección mía:** los niveles L0–L3 se atan a la decisión SSVC ([ADR-001](../../docs/adr/0001-autonomia-ssvc-y-condiciones.md)) |
| 6 | "sustenta en base a que normas o marcos se definieron esos deadlines de las vulnerabilidades que estan en el archivo policy.yaml" | La justificación de cada plazo ([ADR-002](../../docs/adr/0002-plazos-de-remediacion.md)) |
| 7 | "actualiza el ground truth de cisa BOD 22-01 por este reemplazo del CISA BOD 26-04" | Topes de BOD 26-04: KEV 14 días; expuesto, automatizable y de impacto total 72 horas |
| 8 | "explicame la diferencia entre triage y triage forense, porque entiendo que si describimos y estandarizamos el proceso de triage en efecto podriamos delegar este proceso de triage al agente" | El diseño del agente de triage forense ([ADR-003](../../docs/adr/0003-agente-de-triage-forense.md)), que quedó como diseño |
| 9 | "hay una confusion en el ADR-002, las fases del triage forense que incluyen AI deberian estar siempre en vulnerabilidades altas, criticas y medias" | **Corrección mía** al alcance del triage en ADR-002 y ADR-003 |

## 2. Modelo de IA

| # | Prompt | Qué produjo |
|---|---|---|
| 10 | "quiero que realices una evaluacion costo/beneficio de cada modelo de claude: haiku 5.5/sonet 5.5/opus 5.5 orientado a este proyecto…" + "Evalua tambien fable5.2" | Estimación inicial y Sonnet 5.5 como candidato provisional |
| 11 | "arranquemos con la corrida comparativa con los 3 modelos, quiero que generes la comparacion cambiando cada modelo y me entregues un documento donde se evidencie el rendimiento de cada modelo…" | La [comparativa medida](../../docs/comparativa-modelos/README.md) con los mismos casos para cada modelo |
| 12 | "en efecto sale mejor parado el sonnet 5.5 ajusta el ADR-004 definiendo sonnet 5.5 como modelo predefinido basado en la justificacion de la evaluacion" | [ADR-004](../../docs/adr/0004-modelo-de-ia.md) aceptado |
| 13 | "para este proyecto necesitamos implementar algun MCP y Harness al Agente? o no seria necesario" | La decisión de **no darle herramientas** a la IA: recibe los datos en el prompt y el código verifica su salida |
| 14 | "el modo offline esta bien siempre y cuando lo usemos para probar, en produccion no debe quedar un modo offline, solo la conexion con bedrock … si consideras que esta postura tiene algun punto debil puedes argumentarla" | La regla `ProduccionSinIaSimulada` en la plantilla y la postura de producción del ADR-004 |

## 3. Despliegue y seguridad en AWS

| # | Prompt | Qué produjo |
|---|---|---|
| 15 | "dame la guia para loguearme en sesion a traves del usuario SebasDevAccount, para no usar la cuenta root para estos temas por temas de buenas practicas en aws" | Acceso con IAM Identity Center y un perfil dedicado |
| 16 | "no despliegues nada, recuerda que soy yo el que despliega, mas bien dame la guia para desplegar con las tags y los baselines de seguridad" | **Límite a la IA.** Guías de despliegue paso a paso, con etiquetas y controles base |
| 17 | "aprovechemos para mirar todo el codigo IaC que escribiste para revisar que este con baselines de seguridad cloud" | Revisión de las plantillas: límite de permisos, cifrado, bloqueo de acceso público, TLS obligatorio |
| 18 | "consideras dejar la IaC en SAM? honestamente no tengo mucho conocimiento en IaC, preferiria simplificarlo…" | Se mantuvo SAM, desplegado con `cloudformation package/deploy` |
| 19 | "Your account is not authorized to perform this action… sale esto, debemos activarlo desde root?" (al habilitar Bedrock) | Caso de soporte abierto con AWS y la API de Anthropic como proveedor temporal, solo en `challenge` |

## 4. Notificaciones y CI/CD

| # | Prompt | Qué produjo |
|---|---|---|
| 20 | "tenemos que pensar tambien en la parte del CI/CD para que corra la notificacion hacia usuarios, puede ser por slack … que no se deba revisar todo por consola … e incluso podamos llegar a montar una task en un board" | Issues y tablero en GitHub, y resumen por lote en Slack |
| 21 | "despleguemos esto completamente en nube, con el CI/CD de github y habilitemos un espacio en slack … que las personas de alegra puedan acceder sin tener que solicitar algun correo … (es mas por temas de agilidad, porque como buena practica de seguridad no esta bien) debemos dejar eso notificado tambien" | Despliegue por GitHub Actions con OIDC y el riesgo aceptado del canal abierto ([supuesto S26](../../docs/supuestos.md)) |
| 22 | "explicame porque vamos a usar SNS, o sea que stack vamos a usar para esta notificacion" | SNS como salida única para el resumen y las alarmas de CloudWatch |

## 5. Producto: lo que cambió por mi revisión

| # | Prompt | Qué produjo |
|---|---|---|
| 23 | "no me complace que el titulo del issue y la descripcion del mismo no son muy claros, ni muestran claramente el nivel de riesgo, la respuesta del agente … tampoco sustenta claramente el triage" | **Corrección mía.** Título con riesgo, plazo y KEV; cuerpo con el porqué SSVC, "Qué hacer" y el análisis de la IA |
| 24 | "realmente estamos cumpliendo con lo que piden si el propio agente no puede resolver almenos los de criticidad baja y media como track y track*?" | El PR de corrección automático en L1, escrito por el código |
| 25 | "porque utilizamos estos track, act, attend y track* en vez de Critical, high, medium y low…?" + "y no se puede modificar la ecuacion para ajustarlo…? generalmente se suele hacer asi en empresas grandes" | La etiqueta de riesgo Critical/High/Medium/Low encima del cálculo SSVC |
| 26 | "porque no podemos permitir merges en low y medium? si se supone que el triage es creible…" + "que tambien cuando se logren esos merges … se documente el runbook al caso correspondiente" | Auto-merge de parches semver con el CI en verde, y runbooks ([ADR-001 rev. 3](../../docs/adr/0001-autonomia-ssvc-y-condiciones.md)) |
| 27 | "solo salio 1 pr, paso el CI pero no se mergeo el PR a pesar de estar en verde, a que se debe?" | **Fallo:** el auto-merge no se activaba en PR ya abiertos. Se corrigió con `ensure_auto_merge` y una prueba |
| 28 | "vi que dices que sale un inventario, como sale este inventario, te lo inventas o sale de la cuenta de aws?" | El inventario se declaró como ficticio y con supuestos documentados |
| 29 | "que tan loco es generar la infra correspondiente a esas vulnerabilidades para probarlas directamente de los logs…?" + "y esto iria en contra de esta restriccion? No necesitas acceso a sistemas reales: los ejemplos alcanzan" | Idea descartada: se queda en los ejemplos del reto |

## 6. Documentos y diagramas: versiones rechazadas

| # | Prompt | Qué produjo |
|---|---|---|
| 30 | "ajusta los diagramas, deben ser legibles de izquierda a derecha y de arriba hacia abajo … con el formato de aws, en vez de nombrar el servicio nombrarlo y agregar el icono" | Los diagramas en Mermaid se reemplazaron por SVG con íconos de AWS |
| 31 | "generalo en .doc sobre una plantilla valida para auditoria ISO27001" → "si o si el documento debe quedar de 2 paginas" → "no apruebo el documento debe ser creado especificamente con el fin de explicar la justificacion del stack tecnologico y la respuesta a estas 4 preguntas" → "el documento se ve feo, y muy cargado" | **Cuatro versiones** hasta el [documento de diseño](../../docs/Documento-de-diseno-vulnpipe.pdf) aprobado |
| 32 | "orientalo mas a responder esto puntual que piden: … qué prioridad le daría tu pipeline, qué acción tomaría y por qué" | El [documento de resultados](../../docs/Resultados-6-vulnerabilidades.pdf) organizado por vulnerabilidad |
| 33 | "ajusta el de normas para que primero yo tenga el marco teorico de que es cada norma, su finalidad en nuestro pipeline y despues la descripcion" | El [anexo de normas](../../docs/Anexo-normas-y-valores.pdf) en dos partes |
| 34 | "del diagrama 2 se mas especifico, no estamos usando amazon inspector, ni security hub…" + "los otros diagramas no cambian? Solo dame la respuesta antes de hacer cualquier cambio" | Los [diagramas](../../docs/01-diagrama.md) muestran solo lo desplegado y lo construido |
| 35 | "arranca con el README y dime que capturas debo tomar … ten presente que ellos no van a tener acceso a mi cuenta de aws" | El README con la demo sin credenciales y las 8 capturas de AWS |
