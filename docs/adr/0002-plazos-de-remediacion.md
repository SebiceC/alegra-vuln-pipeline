# ADR-002: Plazos de remediación: la política de Alegra ejecuta, las normas justifican

- **Estado:** Aprobado
- **Fecha:** 2026-11-28 (actualizado: BOD 22-01 y BOD 19-02 reemplazadas por BOD 26-04; topes genéricos)
- **Relacionado con:** [ADR-001](0001-autonomia-ssvc-y-condiciones.md) · [ADR-003](0003-agente-de-triage-forense.md) · `config/policy.yaml`

## Contexto

El pipeline necesita plazos para cada vulnerabilidad: con ellos calcula fechas límite, recordatorios y escalamientos, y mide el cumplimiento.

Ninguna norma del marco fija estos números:

| Norma | Qué exige |
|---|---|
| NIST SP 800-53 Rev. 5, **SI-2** | Instalar las actualizaciones de seguridad dentro de un período **definido por la organización** |
| ISO/IEC 27002:2022, **8.8** | Tratar las vulnerabilidades técnicas de forma oportuna y definir una línea de tiempo para reaccionar |
| CISA **SSVC** | Plazos relativos: Track y Track\* "dentro de los plazos estándar", Attend "antes de los plazos estándar", Act "lo antes posible" |

Hay referencias públicas con números (BOD 26-04, FedRAMP, PCI DSS), pero combinarlas todas en el cálculo lo vuelve difícil de explicar y de ajustar a la realidad de Alegra: si mañana el equipo necesita 10 días en vez de 7, nadie sabría qué regla tocar.

## Decisión

**Se separa lo que justifica de lo que se ejecuta.**

| Capa | Qué contiene | ¿Se ejecuta? |
|---|---|---|
| Normas y referencias | Por qué los valores son razonables | No: solo este ADR |
| Política de Alegra (`config/policy.yaml`) | Los valores que decide Alegra | **Sí: es lo único que se ejecuta** |
| CISA SSVC | Urgencia y autonomía (ADR-001) | Sí (estándar, no se configura) |

### Regla de cálculo (una sola)

```
plazo = plazo de la política para la decisión SSVC
para cada tope cuya condición se cumpla: plazo = mín(plazo, tope)
```

- Un tope **solo acorta**; nunca alarga.
- Las condiciones de los topes usan solo cuatro hechos estructurados: `kev`, `exposed`, `automatable`, `technical_impact` (las variables de CISA BOD 26-04; las dos últimas con la definición de SSVC). Nunca texto libre del escáner.
- El plazo corre desde la **primera detección o la inclusión en KEV**, lo que ocurra primero (criterio de BOD 26-04). Si un CVE entra a KEV después, el plazo se recalcula y se acorta.
- El resultado registra qué regla lo fijó (`deadline_basis`, p. ej. `["ssvc:attend", "cap:expuesto-automatizable-total"]`).

### Valores de la política

**Plazos por decisión SSVC**

| Decisión | Mitigación | Corrección |
|---|---|---|
| Act | 24 h | 72 h |
| Attend | 48 h si el activo está expuesto a internet | 7 días |
| Track\* | — | 30 días |
| Track | — | 90 días |

**Topes**

| Tope | Condición | Máximo | Por qué |
|---|---|---|---|
| `kev` | CVE en KEV | 14 días | La tabla SSVC puede dar Track a un CVE explotado (fila 25: active / no / partial / low); sin tope tendría 90 días |
| `expuesto-automatizable-total` | Expuesto a internet + automatizable + impacto total | 3 días | Es el caso más grave sin depender de KEV; Attend le daría 7 días |

**Triage forense** (búsqueda de indicios de compromiso, ADR-003): se exige cuando el CVE está en KEV con impacto total.

### Resultado sobre los datos del reto

| Hallazgo | SSVC → política | Tope que aplica | Plazo final | Triage forense |
|---|---|---|---|---|
| vuln-001 | Attend → 7 días | expuesto-automatizable-total | **3 días** | No |
| vuln-002 | Track → 90 días | — | 90 días | No |
| vuln-003 | Attend → 7 días | expuesto-automatizable-total | **3 días** | No (Sí tras entrar a KEV en la semana 2) |
| vuln-004/005 | Attend → 7 días | — (impacto parcial) | 7 días | No |
| vuln-006 | Track → 90 días | — | 90 días | No |
| vuln-008 | Act → 72 h | kev y expuesto-automatizable-total (no acortan) | 72 h | **Sí** |
| vuln-009 | Track → 90 días | — | 90 días | No |

## Sustento de los valores

### Referencia principal: CISA BOD 26-04

**BOD 26-04, "Prioritizing Security Updates Based on Risk"** (10-jun-2026) **revoca y reemplaza** a BOD 22-01 (catálogo KEV) y BOD 19-02 (sistemas expuestos a internet). Obliga a las agencias civiles federales de EE. UU.; no obliga a Alegra y no incluye una recomendación oficial para organizaciones privadas. Se usa como la referencia pública más actual. El catálogo KEV sigue vigente con los mismos criterios.

**Tabla 1 de BOD 26-04 (plazos en días calendario):**

| # | Expuesto | KEV | Automatable | Impacto | Plazo |
|---|---|---|---|---|---|
| 1 | Sí | Sí | Sí | Total | 3 días + triage forense |
| 2 | Sí | Sí | Sí | Partial | 3 días |
| 3 | Sí | Sí | No | Total | 3 días + triage forense |
| 4 | Sí | Sí | No | Partial | 14 días |
| 5 | Sí | No | Sí | Total | 3 días |
| 6 | Sí | No | Sí | Partial | 14 días |
| 7 | Sí | No | No | Total | 14 días |
| 8 | Sí | No | No | Partial | 60 días |
| 9 | No | Sí | Sí | Total | 3 días + triage forense |
| 10 | No | Sí | Sí | Partial | 14 días |
| 11 | No | Sí | No | Total | 14 días |
| 12 | No | Sí | No | Partial | 14 días |
| 13 | No | No | Sí | Total | 60 días |
| 14 | No | No | Sí | Partial | 60 días |
| 15 | No | No | No | Total | Corregir en la próxima actualización del sistema |
| 16 | No | No | No | Partial | Corregir en la próxima actualización del sistema |

**Qué se tomó de BOD 26-04 y qué no**

| De BOD 26-04 | En la política | Motivo |
|---|---|---|
| Ningún CVE en KEV supera 14 días (filas 1–4 y 9–12) | Tope `kev` | Cierra el hueco de SSVC con CVE explotados |
| 3 días para expuesto + automatizable + total (filas 1 y 5) | Tope `expuesto-automatizable-total` | El caso más grave, que Attend dejaba en 7 días |
| Triage forense en filas 1, 3 y 9 | `forensic_triage_when` | Disparador objetivo de la evaluación de compromiso |
| El reloj desde la detección o la inclusión en KEV | Regla de cálculo | Evita reiniciar plazos |
| 3 días en filas 2 y 3 (KEV expuesto, sin las tres condiciones) | **No se adopta**: queda en 14 días por el tope `kev`, o menos si SSVC da Act | Desviación consciente para mantener dos topes en vez de dieciséis; se revisa con datos reales |
| 60 días en filas 8, 13 y 14 | **No se adopta**: rige el plazo SSVC (30 o 90 días) | La misión del activo (SSVC) es mejor criterio que la exposición sola |
| "Próxima actualización" en filas 15 y 16 | Equivale a Track (90 días) | Sustenta vuln-006 y vuln-009 |

### Otras referencias

| Referencia | Plazo | Ámbito |
|---|---|---|
| FedRAMP (base histórica) | Críticas y altas: 30 días; moderadas: 90; bajas: 180 | Proveedores cloud del gobierno de EE. UU.; las reglas de 2026 se alinean con BOD 26-04 y no se pudo confirmar el texto vigente |
| PCI DSS v4.0.1, req. 6.3.3 | Parches críticos: 1 mes desde su publicación; el resto, en un plazo definido por la entidad (el ejemplo de la norma es 3 meses) | Solo entornos con datos de tarjeta |

Track\* (30 días) coincide con PCI para críticos y con FedRAMP para altas; Track (90 días), con FedRAMP moderadas y el ejemplo de PCI.

## Supuesto declarado: PCI DSS

No sabemos si algún flujo de Alegra procesa, almacena o transmite datos de tarjeta. **Se asume que no está en alcance de PCI DSS** ([supuestos.md](../supuestos.md), S14). Si lo estuviera, bastaría con agregar un tope a la política (un mes para vulnerabilidades críticas en activos con `pci_scope: true`), sin tocar el código.

## Consecuencias

- **A favor:** una sola regla de cálculo, explicable en una línea; todos los valores se ajustan en un archivo; agregar una referencia nueva (p. ej. PCI) es agregar un tope, no cambiar código; cada plazo registra qué regla lo fijó.
- **En contra:** la política se aparta de BOD 26-04 en algunas filas (2, 3, 8, 13, 14). Es una desviación documentada, aceptable porque BOD 26-04 no obliga a Alegra.
- **Revisión:** recalibrar al tener datos reales de tiempo de corrección (métricas G8).

## Implementación

- `config/policy.yaml`: `deadlines`, `caps`, `forensic_triage_when`.
- `vulnpipe/models.py`: `RiskFacts` (los cuatro hechos), `Decision.deadline_basis`, `Decision.forensic_triage_required`.
- `vulnpipe/policy.py`: `Policy.deadline_for(decision, facts)` y `Policy.requires_forensic_triage(facts)`. La política valida que cada condición tenga al menos un campo conocido, que ningún tope sea igual o mayor que el plazo de Track y que los nombres no se repitan.
- `tests/test_policy.py`: `TestCaps` y `TestForensicTriage`.

## Fuentes

- [CISA BOD 26-04: Prioritizing Security Updates Based on Risk](https://www.cisa.gov/index.php/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk)
- [CISA BOD 26-04: Implementation Guidance](https://www.cisa.gov/index.php/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk)
- [CISA: listado de directivas (BOD 22-01 y BOD 19-02 marcadas como revocadas)](https://www.cisa.gov/news-events/directives)
- [FedRAMP: Vulnerability Detection and Response](https://www.fedramp.gov/docs/rev5/vulnerability-detection-and-response/)
- [PCI SSC FAQ 1597](https://www.pcisecuritystandards.org/faqs/1597/)
- [CISA SSVC Guide (nov. 2022)](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf)
