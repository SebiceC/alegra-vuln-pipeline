# vulnpipe · estado del tratamiento de vulnerabilidades

Generado: 2026-12-04T09:00:00+00:00 · grupos: 11 · hallazgos recibidos: 19

> KEV y EPSS son datos **mock** (CVE ficticios). CVSS-BTE es una banda estimada, informativa: la decisión la toma CISA SSVC.

## Resumen

- Por estado: affected: 5, fixed: 2, not_affected: 2, under_investigation: 2
- Abiertos por SSVC: attend: 4, track: 3
- Abiertos vencidos: 4
- Sin intervención humana: 3 de 11 (27%); requieren persona: 8
- Ruido eliminado por consolidación: 42%

## Decisiones

| Grupo | Hallazgos | CVSS → BTE | KEV / EPSS | SSVC (E/A/TI/misión → decisión) | Vence | VEX | Autonomía | Acción | Dueño | Marcas |
|---|---|---|---|---|---|---|---|---|---|---|
| `G-8b70e9c9` | w2-003 | 7.5 → critical | no / 0.18 | poc/yes/total/essential → **Attend** (fila 24) | 2026-11-30 ⚠️ vencido | under_investigation | L3 | Actualizar pdf-render-lite a 2.3.2 | invoicing | manipulación |
| `G-0571d7ec` | w2-011 | 7.1 → high | no / 0.04 | none/yes/partial/essential → **Attend** (fila 9) | 2026-12-04 ⚠️ vencido | under_investigation | L3 | Actualizar csv-stream-parser a 0.9.4 | invoicing | manipulación |
| `G-6096fb82` | w2-004 | 7.5 → high | no / 0.03 | none/yes/partial/essential → **Attend** (fila 9) | 2026-12-04 ⚠️ vencido | affected | L2 | Reconstruir company/base-node:20 con openssl 3.0.17-1 y redesplegar | platform |  |
| `G-764559ec` | w2-007 | 8.6 → high | no / - | none/yes/total/essential → **Attend** (fila 12) | 2026-11-30 ⚠️ vencido | affected | L2 | Sin corrección disponible: Regla WAF o feature flag sobre el componente afectado \(supuesto S15\) y reevaluar cuando haya parche | billing |  |
| `G-3df0b950` | w2-009 | 7.8 → medium | no / 0.05 | none/no/total/support → Track (fila 5) | 2027-02-25 | affected | L3 | Nueva AMI con kernel 6.1.115-2 y reemplazo progresivo de nodos | platform |  |
| `G-6827362e` | w2-006 | 8.8 → low | no / 0.02 | none/no/total/minimal → Track (fila 4) | 2027-02-25 | affected | L3 | Retirar la imagen o aceptar el riesgo con fecha de revisión | reporting |  |
| `G-b070b7d0` | w2-010 | 5.3 → low | no / 0.02 | none/yes/partial/support → Track (fila 8) | 2027-02-25 | affected | L1 | Actualizar slug-maker a 1.2.1 | security |  |
| `G-4fe97131` | vuln-008 | 6.5 → critical | KEV / 0.61 | active/yes/total/essential → **Act** (fila 36) | 2026-11-23 | fixed | L3 | Actualizar jwt-lite a 2.0.3 | billing | forense |
| `G-1a2496ff` | vuln-001 | 9.8 → critical | no / 0.42 | poc/yes/total/essential → **Attend** (fila 24) | 2026-11-30 | fixed | L2 | Actualizar xml-fastparse a 4.2.3 | billing |  |
| `G-362b145e` | w2-012 | 7.1 → high | no / 0.01 | none/no/total/essential → Track\* (fila 6) | 2027-01-03 | not_affected (component_not_present) | L1 |  | billing |  |
| `G-eef0ca7b` | vuln-002 | 9.1 → medium | no / 0.01 | none/no/partial/support → Track (fila 2) | 2027-02-25 | not_affected (component_not_present) | L1 |  | reporting |  |

## Por qué interviene una persona

- `G-8b70e9c9` (w2-003): 
- `G-0571d7ec` (w2-011): 
- `G-6096fb82` (w2-004): 
- `G-764559ec` (w2-007): no_fix_available
- `G-3df0b950` (w2-009): fleet_reboot
- `G-6827362e` (w2-006): retire_or_accept_risk

## Métricas

- Tiempo de procesamiento por hallazgo: 23.35 ms (línea base manual supuesta: 30 min; ahorro estimado: 9.5 h)
- Tiempo hasta la corrección (h, promedio por SSVC): {'attend': 168.0, 'act': 168.0}
- Reaperturas: 0 · reglas aprendidas aplicadas: 0
- Entradas en el ledger: 63 (verificar con `vulnpipe verify-ledger`)
