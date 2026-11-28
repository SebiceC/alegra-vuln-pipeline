# Supuestos

> **Estado:** borrador pendiente de aprobación.

El reto pide: "Si algo no está claro, toma un supuesto razonable y escríbelo". Estos son los supuestos del diseño y de la implementación.

## Datos y amenazas

| # | Supuesto | Por qué es razonable | Qué cambia si es falso |
|---|---|---|---|
| S1 | Los CVE del reto son ficticios: **KEV y EPSS son mock** | El PDF lo dice | Se reemplaza `MockProvider` por el catálogo KEV y la API de EPSS reales |
| S2 | El campo `cvss` del JSON es un CVSS base v3.x sin vector; el CVSS-BTE es una **banda estimada** | El JSON no trae versión ni vector | Con vector se calcularía el puntaje CVSS v4.0 oficial |
| S3 | Si `exploitPublic` no viene, significa **desconocido**, y se trata como `none` en SSVC con reevaluación | CISA SSVC no admite "desconocido" y pide la suposición más razonable | Si hubiera exploit, vuln-004/005/006 podrían subir de decisión |
| S4 | Los campos de texto de los escáneres (`notes`, `advisoryDescription`, `title`) son **datos no confiables** | Los controla un tercero; vuln-003 lo demuestra | — (es una regla de seguridad, no un supuesto que pueda fallar) |

## Activos e inventario

| # | Supuesto | Por qué es razonable | Qué cambia si es falso |
|---|---|---|---|
| S5 | Existe un inventario con dueño por activo (tags `team`, CODEOWNERS, `runningCount` de ECS) | Práctica estándar en AWS; CM-8 lo exige | Más hallazgos se rutean a seguridad por falta de dueño |
| S6 | `billing-api` y `reports-service` derivan de `company/base-node:20` | Es lo que permite consolidar vuln-004 y vuln-005 | Serían dos grupos con dos correcciones distintas |
| S7 | vuln-004 no trae `team`: el dueño es **Plataforma**, dueña de la imagen base | El arreglo está en la imagen base, no en un repo de aplicación | — |
| S8 | vuln-006 no trae `environment`: la imagen está en el registro de producción, **sin tareas ni ejecuciones programadas** | `runningTasks: 0` y último despliegue en 2025 | Si tuviera un cron, deja de ser `minimal` y sube de decisión |
| S9 | Hay SBOM de las imágenes de producción | Inspector y Trivy los generan | Sin SBOM, vuln-002 queda en `under_investigation` hasta verificar a mano |
| S10 | `pdf-render-lite` procesa documentos subidos por usuarios en un servicio expuesto a internet | Es lo normal en un generador de facturas en PDF | Automatable pasaría a `no` y la decisión podría bajar |
| S11 | `/invoices/import` requiere sesión, pero **el registro en Alegra es libre**, así que la autenticación es una barrera débil | Alegra ofrece prueba gratuita | vuln-001 sigue en Attend con cualquiera de los dos valores (fila 18 o 24) |

## Organización y cumplimiento

| # | Supuesto | Por qué es razonable | Qué cambia si es falso |
|---|---|---|---|
| S12 | SSVC de CISA adaptado: la **función esencial** de Alegra es la emisión de facturación electrónica de sus clientes; Public Well-being = `minimal` por defecto | La guía define "entidad" para gobierno de EE. UU.; la facturación es obligación legal de los clientes ante DIAN/SAT | Otra definición de función esencial cambiaría la decisión de los servicios de reporting |
| S13 | Los plazos por decisión SSVC son una decisión interna, contrastada con referencias públicas ([ADR-002](adr/0002-plazos-de-remediacion.md)) | NIST 800-53 SI-2 pide que la organización los defina | Se recalibran en `config/policy.yaml` |
| S14 | **Alegra no está en alcance de PCI DSS** (ningún flujo procesa, almacena o transmite datos de tarjeta) | No hay información pública de que lo esté; los pagos suelen delegarse a una pasarela | Los activos en alcance necesitarían un tope de un mes para vulnerabilidades críticas (PCI DSS v4.0.1, req. 6.3.3), aunque SSVC diera Track ([ADR-002](adr/0002-plazos-de-remediacion.md)) |
| S15 | Alegra usa **AWS WAF** frente a sus APIs públicas | La oferta del cargo lo menciona; no está confirmado que esté desplegado | La mitigación temporal de vuln-001 sería un feature flag en vez de una regla WAF |
| S16 | ISO/IEC 30111 está pensada para fabricantes que reciben reportes; aquí se adapta a hallazgos internos | Sus fases se corresponden con las etapas del pipeline | — |
| S17 | "Expuesto" (para topes de plazo y triage forense) = `exposure: internet` en el inventario | BOD 26-04 lo define como alcanzable por entidades no autenticadas o no confiables desde redes públicas; el inventario es la fuente de verdad (CM-8) | Un activo interno alcanzable desde internet por error quedaría con plazos más largos; lo mitiga el inventario de exposición (Security Hub, Inspector) |
| S18 | Los logs que usaría el agente de triage forense (CloudTrail, ALB, WAF, VPC Flow Logs) existen y se retienen al menos 90 días | Práctica habitual en AWS; NIST 800-53 AU-2/AU-12 exige generar y conservar registros de auditoría | Sin logs, el agente solo puede reportar "evidencia insuficiente" y el caso pasa entero a una persona ([ADR-003](adr/0003-agente-de-triage-forense.md)) |
| S19 | En un lote ASFF (Security Hub), el alcance del escaneo son las imágenes que aparecen en los hallazgos | Un export de Security Hub dice qué se encontró, no qué se revisó; tomar solo lo presente es conservador porque nunca permite cerrar algo ausente del lote | En producción, el alcance real vendría de la cobertura de Inspector (imágenes escaneadas), y se podrían cerrar más hallazgos |
| S20 | Si un lote no trae `scanned_at`, el plazo corre desde la hora de recepción, con un aviso explícito | Es la mejor información disponible; inventar la fecha del escaneo sería peor | Un lote viejo recibido tarde tendría plazos más largos de lo debido; el aviso permite detectarlo |
| S21 | Un activo fuera del inventario o con función desconocida cuenta como misión `support` | Es el punto medio: no lo trata como esencial sin evidencia, pero tampoco lo descarta | Un activo esencial no inventariado quedaría con una decisión SSVC más baja; el aviso "fuera del inventario" lo hace visible |
| S22 | Si un activo está expuesto a internet y no se sabe si exige autenticación, se considera automatizable | Ante la duda, CISA pide la suposición más razonable; la conservadora es que un atacante puede automatizarlo | Algunos casos subirían de decisión sin necesidad; el costo es revisión humana, no riesgo |
| S23 | El triage manual de un hallazgo toma 30 minutos de analista (`manual_triage_minutes_per_finding` en la política) | Revisar el CVE, buscar el dueño, decidir prioridad y abrir el ticket; valor conservador sin datos de Alegra | Cambia solo la métrica de ahorro; no afecta ninguna decisión. Se recalibra con datos reales |
| S24 | Una llamada del agente consume ~800 tokens de entrada y ~700 de salida (incluido el razonamiento) | Medido sobre los prompts y el código de ejemplo; el razonamiento es estimado | Cambia el costo estimado del ADR-004; la corrida comparativa lo reemplaza por el uso real |
| S25 | **Riesgo aceptado hasta la entrega:** mientras el repositorio es privado no hay *required reviewers* en el environment `aws-challenge` ni protección de la rama `main`. GitHub Free no los ofrece en repositorios privados (la API respondió 422, 2026-11-28). Compensación: el rol de despliegue solo acepta tokens OIDC del environment `aws-challenge`, que solo admite `main`; `deploy.yml` se dispara solo a mano; hay un único colaborador con escritura; las acciones van fijadas por SHA y gitleaks corre en CI | El riesgo residual es que alguien con acceso de escritura despliegue sin una segunda aprobación, y hoy solo existe una persona con ese acceso | Se cierra al hacer público el repositorio en la entrega (30-nov): se activan los *required reviewers* y la protección de `main`, y `can_admins_bypass` pasa a `false` |
