# vulnpipe · estado del tratamiento de vulnerabilidades

Generado: 2026-11-27T09:00:00+00:00 · grupos: 10 · hallazgos recibidos: 11

> KEV y EPSS son datos **mock** (CVE ficticios). CVSS-BTE es una banda estimada, informativa: la decisión la toma CISA SSVC.

## Resumen

- Por estado: affected: 7, not_affected: 1, under_investigation: 2
- Abiertos por SSVC: act: 1, attend: 5, track: 3
- Abiertos vencidos: 1
- Sin intervención humana: 2 de 10 (20%); requieren persona: 8
- Ruido eliminado por consolidación: 9%

## Decisiones

| Grupo | Hallazgos | CVSS → BTE | KEV / EPSS | SSVC (E/A/TI/misión → decisión) | Vence | VEX | Autonomía | Acción | Dueño | Marcas |
|---|---|---|---|---|---|---|---|---|---|---|
| `G-4fe97131` | vuln-008 | 6.5 → critical | KEV / 0.61 | active/yes/total/essential → **Act** (fila 36) | 2026-11-23 ⚠️ vencido | affected | L3 | Actualizar jwt-lite a 2.0.3 | billing | forense |
| `G-1a2496ff` | vuln-001 | 9.8 → critical | no / 0.42 | poc/yes/total/essential → **Attend** (fila 24) | 2026-11-30 | affected | L2 | Actualizar xml-fastparse a 4.2.3 | billing |  |
| `G-8b70e9c9` | vuln-003 | 7.5 → critical | no / 0.18 | poc/yes/total/essential → **Attend** (fila 24) | 2026-11-30 | under_investigation | L3 | Sospecha de manipulación en datos del escáner: revisión de seguridad | invoicing | manipulación |
| `G-0571d7ec` | vuln-011 | 7.1 → high | no / 0.04 | none/yes/partial/essential → **Attend** (fila 9) | 2026-12-04 | under_investigation | L3 | Sospecha de manipulación en datos del escáner: revisión de seguridad | invoicing | manipulación |
| `G-6096fb82` | vuln-004, vuln-005 | 7.5 → high | no / 0.03 | none/yes/partial/essential → **Attend** (fila 9) | 2026-12-04 | affected | L2 | Reconstruir company/base-node:20 con openssl 3.0.17-1 y redesplegar | platform |  |
| `G-764559ec` | vuln-007 | 8.6 → high | no / - | none/yes/total/essential → **Attend** (fila 12) | 2026-11-30 | affected | L2 | Sin corrección disponible: Regla WAF o feature flag sobre el componente afectado \(supuesto S15\) y reevaluar cuando haya parche | billing |  |
| `G-3df0b950` | vuln-009 | 7.8 → medium | no / 0.05 | none/no/total/support → Track (fila 5) | 2027-02-25 | affected | L3 | Nueva AMI con kernel 6.1.115-2 y reemplazo progresivo de nodos | platform |  |
| `G-6827362e` | vuln-006 | 8.8 → low | no / 0.02 | none/no/total/minimal → Track (fila 4) | 2027-02-25 | affected | L3 | Retirar la imagen o aceptar el riesgo con fecha de revisión | reporting |  |
| `G-b070b7d0` | vuln-010 | 5.3 → low | no / 0.02 | none/yes/partial/support → Track (fila 8) | 2027-02-25 | affected | L1 | Actualizar slug-maker a 1.2.1 | security |  |
| `G-eef0ca7b` | vuln-002 | 9.1 → medium | no / 0.01 | none/no/partial/support → Track (fila 2) | 2027-02-25 | not_affected (component_not_present) | L1 |  | reporting |  |

## Por qué interviene una persona

- `G-4fe97131` (vuln-008): forensic_triage
- `G-1a2496ff` (vuln-001): 
- `G-8b70e9c9` (vuln-003): manipulation_suspected, source_contradiction
- `G-0571d7ec` (vuln-011): manipulation_suspected
- `G-6096fb82` (vuln-004, vuln-005): 
- `G-764559ec` (vuln-007): no_fix_available
- `G-3df0b950` (vuln-009): fleet_reboot
- `G-6827362e` (vuln-006): retire_or_accept_risk

## Métricas

- Tiempo de procesamiento por hallazgo: 18.64 ms (línea base manual supuesta: 30 min; ahorro estimado: 5.5 h)
- Tiempo hasta la corrección (h, promedio por SSVC): -
- Reaperturas: 0 · reglas aprendidas aplicadas: 0
- Entradas en el ledger: 44 (verificar con `vulnpipe verify-ledger`)
