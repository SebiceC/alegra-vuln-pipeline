# Datos de prueba

**Todos los datos de esta carpeta son ficticios.** Los CVE, paquetes, versiones, servicios y cuentas no existen. Los valores de CISA KEV y FIRST EPSS son **mock**.

| Archivo | Para qué sirve |
|---|---|
| `sample_vulns.json` | Semana 1: las 6 vulnerabilidades del reto (literales) + vuln-007 a vuln-011 para cubrir casos que faltan |
| `rescan_semana2.json` | Re-escaneo de la semana 2: cierres, corrección parcial de OpenSSL (8 de 38 imágenes pendientes) y un caso nuevo que resuelve una regla aprendida |
| `rescan_semana3.json` | Re-escaneo parcial (solo billing-api): una regresión de vuln-001 que debe reabrirse |
| `rescan_semana4.json` | Re-escaneo de `marketing-landing` después de fusionar el PR de corrección de `deep-merge-lite`: ese hallazgo ya no aparece (→ `fixed`, runbook confirmado) y `slug-maker` sigue (→ PR automático una vez que una persona le asigna dueño) |
| `inventory.json` | Inventario de activos (NIST 800-53 CM-8): dueños, exposición, función, imagen base, SBOM |
| `mock_threat_intel.json` | KEV y EPSS mock por CVE |
| `mock_threat_intel_update.json` | Actualización mock para `vulnpipe sweep`: el CVE de vuln-003 entra a KEV |
| `asff/inspector_findings.json` | Hallazgos en formato ASFF real (Security Hub / Inspector) para el adaptador |
| `repos/` | Código mínimo de tres servicios para el análisis de reachability de la IA |
| `advisories/` | Advisory alternativo (formato OSV) para contrastar fuentes |
| `registry/versions.json` | Registro de versiones para validar lo que propone la IA |

## Hallazgos agregados (vuln-007 a vuln-011)

| ID | Caso que cubre |
|---|---|
| vuln-007 | Inyección SQL de SAST: no hay `fixedVersion` → ruta sin parche, siempre con revisión humana |
| vuln-008 | CVE en KEV con CVSS 6.5: la explotación confirmada pesa más que el CVSS |
| vuln-009 | CVE de kernel en hosts EC2: tercer carril (servidores) y reinicio de flota con humano |
| vuln-010 | Repositorio sin dueño en el inventario: se escala a seguridad |
| vuln-011 | Inyección de prompt en español con caracteres invisibles y homoglifos: prueba los límites del detector por patrones |

## Supuestos de los datos

- Los lotes usan un sobre con `scope` (qué se revisó). Solo se puede cerrar algo que el escaneo revisó y ya no encontró.
- `vuln-004` no trae `team`: el dueño sale del inventario (Plataforma, dueña de la imagen base).
- `billing-api` y `reports-service` derivan de `company/base-node:20`.
