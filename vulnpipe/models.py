"""Modelo de datos canónico de vulnpipe.

Todo el pipeline opera sobre estos modelos. Las reglas de seguridad que no deben
depender de la buena voluntad de ningún módulo (por ejemplo, "no hay `not_affected`
sin verificación") viven aquí como validadores, para que sea imposible construir
un objeto que las viole.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

# ---------------------------------------------------------------------------
# Enumeraciones
# ---------------------------------------------------------------------------


class Category(StrEnum):
    CODE = "code"
    OS = "os"


class Lane(StrEnum):
    """Carril de tratamiento: quién corrige y cómo cambia según el carril."""

    CODE = "code"
    OS_CONTAINER = "os-container"
    OS_HOST = "os-host"


class Exposure(StrEnum):
    INTERNET = "internet"
    INTERNAL = "internal"
    NONE = "none"


# --- CISA SSVC (guía de nov-2022, tablas 2 a 9) ---


class Exploitation(StrEnum):
    NONE = "none"
    POC = "poc"
    ACTIVE = "active"


class Automatable(StrEnum):
    NO = "no"
    YES = "yes"


class TechnicalImpact(StrEnum):
    PARTIAL = "partial"
    TOTAL = "total"


class MissionPrevalence(StrEnum):
    MINIMAL = "minimal"
    SUPPORT = "support"
    ESSENTIAL = "essential"


class PublicWellbeing(StrEnum):
    MINIMAL = "minimal"
    MATERIAL = "material"
    IRREVERSIBLE = "irreversible"


class MissionWellbeing(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SsvcDecision(StrEnum):
    TRACK = "track"
    TRACK_STAR = "track*"
    ATTEND = "attend"
    ACT = "act"

    @property
    def rank(self) -> int:
        """Orden de urgencia: mayor = más urgente."""
        return _SSVC_RANK[self]


_SSVC_RANK = {
    SsvcDecision.TRACK: 0,
    SsvcDecision.TRACK_STAR: 1,
    SsvcDecision.ATTEND: 2,
    SsvcDecision.ACT: 3,
}


# --- OpenVEX ---


class VexStatus(StrEnum):
    UNDER_INVESTIGATION = "under_investigation"
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"


class VexJustification(StrEnum):
    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = "vulnerable_code_cannot_be_controlled_by_adversary"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


# --- Otros ---


class CvssBand(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AutonomyLevel(StrEnum):
    L0 = "L0"  # automático: no cambia nada en producción
    L1 = "L1"  # prepara y avisa; abre PRs y fusiona solo cambios estándar (parche semver + CI en verde)
    L2 = "L2"  # humano aprueba (merge, rebuild, deploy, WAF)
    L3 = "L3"  # solo humano (riesgo, retiro, manipulación, reinicio de flota)


class HumanAction(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    ACCEPT_RISK = "accept_risk"
    RETIRE = "retire"
    CONFIRM_NOT_AFFECTED = "confirm_not_affected"
    MARK_FALSE_POSITIVE = "mark_false_positive"
    ASSIGN_OWNER = "assign_owner"


class RuleStatus(StrEnum):
    PROPOSED = "proposed"
    ACTIVE = "active"
    RETIRED = "retired"


class RuleEffect(StrEnum):
    AUTO_ROUTE = "auto_route"
    SUGGEST_VEX_WITH_EVIDENCE_CHECK = "suggest_vex_with_evidence_check"
    RAISE_PRIORITY = "raise_priority"


# ---------------------------------------------------------------------------
# Entrada
# ---------------------------------------------------------------------------


class RawFinding(BaseModel):
    """Hallazgo tal como lo entrega el escáner. Se conserva íntegro (evidencia)."""

    model_config = ConfigDict(extra="allow")

    id: str
    source: str


class ScanBatch(BaseModel):
    """Lote de un escaneo. `scope` dice qué se revisó: solo se cierra lo revisado."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str
    scanned_at: datetime
    scope: ScanScope
    findings: list[RawFinding]


class ScanScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repos: list[str] = Field(default_factory=list)
    images: list[str] = Field(default_factory=list)
    host_groups: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Hallazgo normalizado
# ---------------------------------------------------------------------------


class Package(BaseModel):
    name: str
    version: str
    ecosystem: str | None = None  # npm, pypi...
    distro: str | None = None  # debian-12, amazon-linux-2023...
    fixed_version: str | None = None
    scope: str | None = None  # p. ej. devDependency


class AssetRef(BaseModel):
    """Lo que el escáner dice del activo. Dato no confiable: el inventario manda."""

    repo: str | None = None
    service: str | None = None
    image: str | None = None
    base_image: str | None = None
    host_group: str | None = None
    environment: str | None = None
    internet_facing: bool | None = None
    team: str | None = None
    running_tasks: int | None = None
    images_affected: int | None = None
    last_deployed: date | None = None


class UntrustedText(BaseModel):
    """Texto libre de origen externo. Nunca puede bajar el riesgo."""

    field: str
    value: str
    flags: list[str] = Field(default_factory=list)


class CodeLocation(BaseModel):
    file: str
    line: int


class Finding(BaseModel):
    id: str
    source: str
    category: Category
    lane: Lane
    cve: str | None = None
    cwe: str | None = None
    cvss_base: float | None = Field(default=None, ge=0, le=10)
    # None = el escáner no lo informó (desconocido), distinto de False.
    exploit_public: bool | None = None
    title: str
    package: Package | None = None
    location: CodeLocation | None = None
    asset: AssetRef
    untrusted: list[UntrustedText] = Field(default_factory=list)
    manipulation_suspected: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)


class FindingGroup(BaseModel):
    """Hallazgos que son el mismo problema: mismo CVE (o CWE), paquete y causa raíz."""

    group_id: str  # "G-" + fingerprint[:8]: estable entre ejecuciones
    fingerprint: str
    lane: Lane
    root_cause: str  # repo, imagen base, imagen o grupo de hosts
    findings: list[Finding]
    fixed_version: str | None = None
    inherited: dict[str, str] = Field(default_factory=dict)  # campo → id del hallazgo de origen
    conflicts: list[str] = Field(default_factory=list)  # campos contradictorios (no se fusionan)

    @property
    def finding_ids(self) -> list[str]:
        return [f.id for f in self.findings]

    @property
    def manipulation_suspected(self) -> bool:
        return any(f.manipulation_suspected for f in self.findings)

    @property
    def package(self) -> Package | None:
        return next((f.package for f in self.findings if f.package), None)

    @property
    def cve(self) -> str | None:
        return next((f.cve for f in self.findings if f.cve), None)


class AssetContext(BaseModel):
    """Lo que el inventario dice del grupo. Cuando discrepa del escáner, manda el inventario."""

    assets: list[str]  # ids del inventario relacionados con el grupo
    in_inventory: bool
    owner: str
    owner_source: str  # inventory | lane_policy | default
    exposed: bool
    mission: MissionPrevalence
    auth_required: bool | None
    self_signup: bool | None
    in_runtime: bool | None  # None = no hay SBOM para comprobarlo
    running: bool | None  # tareas corriendo, ejecución programada o instancias
    sbom_asset: str | None = None
    warnings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Inventario (NIST 800-53 CM-8) e inteligencia de amenazas
# ---------------------------------------------------------------------------


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: str  # service | base_image | image | host_group
    owner: str
    function: str | None = None  # billing, invoicing, reporting, batch...
    exposure: Exposure = Exposure.NONE
    repo: str | None = None
    image: str | None = None
    deployed_image: str | None = None
    base_image: str | None = None
    os: str | None = None
    auth_required: bool | None = None
    self_signup: bool | None = None
    sbom: list[str] | None = None  # None = no hay SBOM (desconocido)
    children: list[str] = Field(default_factory=list)
    children_count: int | None = None
    running_tasks: int | None = None
    scheduled: bool | None = None
    last_deployed: date | None = None
    instances: int | None = None
    ami: str | None = None


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    note: str
    assets: list[Asset]


class ThreatIntel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve: str
    kev: bool
    epss: float = Field(ge=0, le=1)
    kev_date_added: date | None = None
    source: str = "mock"


class ThreatIntelFeed(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    note: str
    entries: list[ThreatIntel]


# ---------------------------------------------------------------------------
# Decisión
# ---------------------------------------------------------------------------


class CvssBte(BaseModel):
    base: float | None
    exploit_maturity: str  # A | P | U (CVSS v4.0, métrica Threat)
    mav: str  # N | A | L | P (Environmental, vector de ataque modificado)
    security_requirements: str  # H | M | L (CR/IR/AR agregados)
    band: CvssBand
    rationale: list[str]


class RiskFacts(BaseModel):
    """Los cuatro hechos que usan los topes de plazo y el disparador forense.

    Son las mismas variables de CISA BOD 26-04; Automatable y Technical Impact
    tienen la definición de SSVC, así que salen de `SsvcInputs`.
    """

    model_config = ConfigDict(frozen=True)

    kev: bool
    exposed: bool  # el inventario dice exposure == internet
    automatable: Automatable
    technical_impact: TechnicalImpact


class SsvcInputs(BaseModel):
    exploitation: Exploitation
    automatable: Automatable
    technical_impact: TechnicalImpact
    mission_prevalence: MissionPrevalence
    public_wellbeing: PublicWellbeing


class SsvcResult(BaseModel):
    inputs: SsvcInputs
    mission_wellbeing: MissionWellbeing
    decision: SsvcDecision
    table_row: int = Field(ge=1, le=36)  # fila de la Tabla 9 de CISA
    rationale: dict[str, str]


class VexStatement(BaseModel):
    """Estado OpenVEX con las reglas del pipeline (más estrictas que el estándar)."""

    status: VexStatus
    justification: VexJustification | None = None
    impact_statement: str | None = None
    action_statement: str | None = None
    verified_by: str | None = None  # p. ej. "sbom:reports-service", "rescan:<sha256>"
    review_date: date | None = None

    @model_validator(mode="after")
    def _enforce_rules(self) -> VexStatement:
        if self.status is VexStatus.NOT_AFFECTED:
            if self.justification is None:
                raise ValueError("not_affected exige una justificación VEX de la lista cerrada")
            if not self.verified_by:
                raise ValueError("not_affected exige verificación (verified_by); sin ella es under_investigation")
        if self.status is VexStatus.AFFECTED and not self.action_statement:
            raise ValueError("affected exige action_statement (remediación, mitigación o aceptación)")
        if self.status is VexStatus.FIXED and not self.verified_by:
            raise ValueError("fixed exige la evidencia del re-escaneo (verified_by)")
        if self.status is not VexStatus.NOT_AFFECTED and self.justification is not None:
            raise ValueError("la justificación VEX solo aplica a not_affected")
        return self


class Decision(BaseModel):
    group_id: str
    fingerprint: str
    finding_ids: list[str]
    lane: Lane
    root_cause: str | None = None
    cve: str | None = None
    cwe: str | None = None
    title: str | None = None
    package_name: str | None = None
    package_scope: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None  # versión corregida según el escáner (se verifica contra el registro)
    repo: str | None = None
    exposed: bool = False
    # Activos afectados según los hallazgos de ESTE lote (base del cierre por re-escaneo).
    assets: list[str] = Field(default_factory=list)
    images_affected: int | None = None
    owner: str
    kev: bool = False
    epss: float | None = None
    clock_start: datetime | None = None  # desde cuándo corre el plazo (ADR-002)
    inherited: dict[str, str] = Field(default_factory=dict)
    cvss_bte: CvssBte
    ssvc: SsvcResult
    vex: VexStatement
    autonomy_level: AutonomyLevel
    human_required_reasons: list[str] = Field(default_factory=list)
    manipulation_suspected: bool = False
    forensic_triage_required: bool = False
    due_dates: dict[str, datetime] = Field(default_factory=dict)
    deadline_basis: list[str] = Field(default_factory=list)  # qué regla fijó el plazo
    mitigation: str | None = None
    reassessment_triggers: list[str] = Field(default_factory=list)
    rules_applied: list[str] = Field(default_factory=list)
    ai_analysis: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Ciclo de vida, decisiones humanas y reglas aprendidas
# ---------------------------------------------------------------------------


class Transition(BaseModel):
    ts: datetime
    actor: str  # pipeline | closure | ai | human:<id>
    from_status: VexStatus | None
    to_status: VexStatus
    reason: str
    group_id: str | None = None


class GroupState(BaseModel):
    group_id: str
    fingerprint: str
    vex_status: VexStatus
    ssvc_decision: SsvcDecision
    first_seen: datetime
    last_seen: datetime
    decided_at: datetime | None = None
    due_dates: dict[str, datetime] = Field(default_factory=dict)
    assets_open: list[str] = Field(default_factory=list)
    assets_fixed: list[str] = Field(default_factory=list)
    images_affected: int | None = None
    # Persistente: una vez sospechado, solo una persona puede levantar la sospecha.
    manipulation_suspected: bool = False
    verified_by: str | None = None  # evidencia del último fixed / not_affected
    history: list[Transition] = Field(default_factory=list)
    ticket_ref: str | None = None
    fix_pr: str | None = None  # URL del PR de corrección abierto por el pipeline (remediate.py)
    reopen_count: int = 0

    # Lo necesario para reevaluar sin volver a escanear (barrido, F4) y para explicar.
    cve: str | None = None
    package_name: str | None = None
    lane: Lane | None = None
    owner: str | None = None
    finding_ids: list[str] = Field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    vex_justification: VexJustification | None = None
    exposed: bool = False
    ssvc_inputs: SsvcInputs | None = None
    ssvc_row: int | None = None
    autonomy_level: AutonomyLevel = AutonomyLevel.L1
    human_required_reasons: list[str] = Field(default_factory=list)
    forensic_triage_required: bool = False
    last_decision: dict[str, Any] = Field(default_factory=dict)

    # Decisiones humanas (G3).
    approved_by: str | None = None
    approved_at: datetime | None = None
    rejected_reason: str | None = None
    accepted_until: date | None = None
    accepted_by: str | None = None
    acceptance_reason: str | None = None
    retire_requested_by: str | None = None
    escalated_to: str | None = None
    human_decisions: list[HumanDecision] = Field(default_factory=list)

    # Análisis de IA ya VERIFICADO por código (F6) y reglas aplicadas.
    ai_analysis: dict[str, Any] = Field(default_factory=dict)
    rules_applied: list[str] = Field(default_factory=list)

    @property
    def is_open(self) -> bool:
        return self.vex_status in (VexStatus.AFFECTED, VexStatus.UNDER_INVESTIGATION)

    @property
    def needs_human(self) -> bool:
        return self.autonomy_level in (AutonomyLevel.L2, AutonomyLevel.L3)


class HumanDecision(BaseModel):
    group_id: str
    action: HumanAction
    by: str = Field(min_length=1)
    reason: str | None = None
    until: date | None = None
    evidence: str | None = None
    owner: str | None = None  # solo para assign_owner
    ts: datetime

    @model_validator(mode="after")
    def _enforce_rules(self) -> HumanDecision:
        if self.action is HumanAction.ACCEPT_RISK:
            if self.until is None:
                raise ValueError("accept_risk exige fecha de revisión (until)")
            if not self.reason:
                raise ValueError("accept_risk exige un motivo")
        if self.action is HumanAction.CONFIRM_NOT_AFFECTED and not self.evidence:
            raise ValueError("confirm_not_affected exige evidencia (p. ej. sbom:<activo>)")
        if self.action is HumanAction.ASSIGN_OWNER and not self.owner:
            raise ValueError("assign_owner exige el equipo dueño (owner)")
        if self.action in (HumanAction.REJECT, HumanAction.MARK_FALSE_POSITIVE) and not self.reason:
            raise ValueError(f"{self.action.value} exige un motivo")
        return self


# Campos estructurados sobre los que una regla puede hacer match.
# Nunca texto libre del escáner (title, notes, advisoryDescription): son datos no confiables.
RULE_MATCH_FIELDS = frozenset(
    {
        "category",
        "lane",
        "package.scope",
        "package.ecosystem",
        "package.distro",
        "asset.function",
        "asset.exposure",
        "asset.kind",
        "base_image",
        "component_in_runtime",
        "manipulation_suspected",
        "ssvc.decision",
        "root_cause",
    }
)


class Rule(BaseModel):
    """Regla aprendida: la IA la propone, una persona la activa. Nunca baja el riesgo."""

    id: str
    status: RuleStatus = RuleStatus.PROPOSED
    description: str
    match: dict[str, Any]
    effect: RuleEffect
    params: dict[str, Any] = Field(default_factory=dict)
    source_cases: list[str] = Field(default_factory=list)
    proposed_by: str = "ai"
    approved_by: str | None = None
    expires: date

    @model_validator(mode="after")
    def _enforce_rules(self) -> Rule:
        if not self.match:
            raise ValueError("una regla necesita al menos una condición")
        unknown = set(self.match) - RULE_MATCH_FIELDS
        if unknown:
            raise ValueError(f"campos no permitidos en match (solo estructurados): {sorted(unknown)}")
        if self.effect is RuleEffect.SUGGEST_VEX_WITH_EVIDENCE_CHECK:
            if self.params.get("status") != VexStatus.NOT_AFFECTED.value:
                raise ValueError("suggest_vex_with_evidence_check solo propone not_affected")
            if self.params.get("evidence_check") not in {"sbom"}:
                raise ValueError("la regla debe ejecutar una verificación (evidence_check: sbom)")
            VexJustification(self.params.get("justification"))  # valida que sea de la lista cerrada
        if self.effect is RuleEffect.RAISE_PRIORITY:
            SsvcDecision(self.params.get("min_decision"))
        forbidden = {"ssvc_decision", "lower_to", "close", "fixed", "merge", "deploy"}
        if forbidden & set(self.params):
            raise ValueError(f"parámetros prohibidos en una regla: {sorted(forbidden & set(self.params))}")
        if self.status is RuleStatus.ACTIVE and not self.approved_by:
            raise ValueError("una regla activa exige aprobación humana (approved_by)")
        return self


class LedgerEntry(BaseModel):
    seq: int = Field(ge=0)
    ts: datetime
    actor: str
    event: str
    group_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    policy_version: str | None = None
    prompt_version: str | None = None
    model_id: str | None = None
    prev_hash: str
    hash: str


ScanBatch.model_rebuild()
GroupState.model_rebuild()
