# ADR-003: Agente de triage forense: investiga solo, concluye "sin compromiso" con una persona

- **Estado:** Aprobado
- **Fecha:** 2026-11-28
- **Relacionado con:** [ADR-001](0001-autonomia-ssvc-y-condiciones.md) (sexta condición L3) · [ADR-002](0002-plazos-de-remediacion.md) (`forensic_triage_when`)
- **Alcance en el reto:** diseño documentado. La implementación con logs ficticios es opcional (si sobra tiempo en F6).

## Contexto

Hay dos tipos de triage que no deben confundirse:

| | Triage de vulnerabilidades | Triage forense |
|---|---|---|
| Pregunta | ¿Esta vulnerabilidad importa y qué tan urgente es? | ¿Alguien **ya la explotó** en nuestro activo? |
| Evidencia | CVE, KEV, EPSS, inventario, SBOM | Logs, accesos, procesos, tráfico, cambios de configuración |
| Momento | Antes de corregir | Antes y durante la corrección: parchear no expulsa a quien ya entró |
| Resultado | Prioridad, dueño y plazo | "Compromiso confirmado", "sin indicios" o "sospecha" |
| En el pipeline | Automatizado (F2–F3) | Este ADR |

CISA BOD 26-04 exige triage forense cuando el CVE está en KEV y da control total (filas 1, 3 y 9 de su Tabla 1), y su guía de implementación describe seis pasos con tiempos objetivo. Hacerlo a mano toma horas de un analista; dejarlo sin hacer significa parchear sin saber si el atacante ya está dentro.

La misión del cargo pide "agentes que detectan, investigan y remedian". El triage forense es investigación: el agente puede hacer la mayor parte, con un límite claro.

## Decisión

El agente ejecuta los pasos de la guía de BOD 26-04 con este reparto:

| Paso | Quién | Cómo |
|---|---|---|
| 1. Acotar el alcance: activos afectados, dueños, ventana de exposición (desde la publicación del exploit o la inclusión en KEV) | Agente | Consulta al inventario (CM-8) y a la inteligencia de amenazas |
| 2. Preservar evidencia **antes del parche**: snapshot del volumen EBS, exportar CloudTrail, logs de ALB/WAF y VPC Flow Logs de la ventana | **Runbook determinista** (no el LLM) | Son copias a un bucket con Object Lock: no cambian producción. Hacerlo en minutos evita que el parche destruya evidencia |
| 3. Parchear y estabilizar | Según ADR-001 | El agente prepara; una persona aprueba (L2) |
| 4. Contener | Mixto | Una IP en una lista de amenazas conocida se bloquea por runbook aprobado ("el tráfico que se sabe malicioso se bloquea automáticamente"). Aislar instancias o rotar credenciales requiere a una persona |
| 5. Analizar: explotación del endpoint vulnerable, accesos anómalos, persistencia, movimiento lateral, exfiltración | Agente (LLM con herramientas **solo de lectura**) | Consultas a CloudTrail Lake / Athena, hallazgos de GuardDuty, logs de WAF. Cada afirmación cita la consulta y el resultado que la sustenta |
| 6. Concluir | **Asimétrico** | Ver abajo |

### La regla asimétrica de la conclusión

- **"Compromiso confirmado" o "sospecha":** el agente **escala solo** a respuesta a incidentes (NIST SP 800-61r3): abre el incidente, notifica al líder de Cloud y adjunta la evidencia. Subir el riesgo no requiere permiso.
- **"Sin indicios":** el agente **no cierra**. Entrega un informe para que una persona lo firme (L3, ADR-001). Motivos:
  1. **Ausencia de evidencia no es evidencia de ausencia:** un atacante competente borra rastros.
  2. **Confabulación (OWASP LLM09):** el modelo puede pasar por alto un indicio.
  3. **Los logs contienen texto que controla el atacante (OWASP LLM01):** User-Agent, rutas, parámetros y payloads. Un atacante puede escribir en un header HTTP una instrucción dirigida a la IA, igual que el advisory de vuln-003. Por eso los logs entran como `<untrusted_data>`, pasan por el detector de inyecciones y el agente no tiene herramientas que cambien nada.

### Salida del agente: informe con evidencia citada

```
conclusión propuesta: sin indicios | sospecha | compromiso confirmado
alcance: activos, ventana de exposición
evidencia preservada: ids de snapshots y objetos en el bucket de evidencia
consultas ejecutadas: [consulta, filas devueltas, hallazgo]
línea de tiempo
indicios de compromiso encontrados (si hay)
limitaciones: fuentes faltantes, retención insuficiente
```

El código verifica el informe antes de mostrarlo: cada consulta citada debe existir en el registro de ejecución con el mismo resultado; si falta una fuente de logs, la conclusión no puede ser "sin indicios" y pasa a "evidencia insuficiente".

## Consecuencias

- **A favor:** la intervención humana pasa de horas de investigación a minutos de revisión de un informe con evidencia citada; la evidencia se preserva antes del parche; los casos de compromiso escalan sin esperar a nadie.
- **En contra:** requiere logs disponibles y retenidos (supuesto S18) y permisos de lectura amplios para el agente sobre los logs; se mitiga con un rol IAM solo de lectura, limitado a los buckets y tablas de logs (NIST 800-53 AC-6), y con el registro de cada consulta en el ledger (AU-12).
- **Riesgo residual:** una persona puede firmar "sin indicios" sin leer el informe. Se mitiga mostrando las limitaciones al inicio del informe y registrando quién firmó.

## Implementación prevista

- Disparador: `Policy.requires_forensic_triage(facts)` (ya implementado) marca `Decision.forensic_triage_required`.
- F4: tarea de incidente separada del ticket de corrección, con escalamiento de Act.
- F6 (opcional): tarea `forensic_triage` del agente sobre logs ficticios de ALB y CloudTrail en `data/logs/`, con un log que incluya una inyección en el User-Agent para probar la defensa.
- F7: runbook de preservación (Lambda con permisos de solo lectura sobre producción y escritura solo en el bucket de evidencia).
