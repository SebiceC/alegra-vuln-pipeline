"""Genera los diagramas del entregable ① (SVG). Uso: python docs/diagramas/build.py

Convención de lectura: de izquierda a derecha y de arriba hacia abajo. Cada franja es una
etapa; las referencias "(3)" apuntan al número de franja en vez de cruzar el diagrama.
"""

from __future__ import annotations

from pathlib import Path

from svgkit import Box, Diagram

OUT = Path(__file__).resolve().parent

# Columnas de las franjas: el contenido empieza después del título de la franja (x=190).
COL = [200, 415, 630, 845, 1060, 1275]


def flujo() -> Diagram:
    d = Diagram(
        1520,
        1540,
        "① Flujo de una vulnerabilidad",
        "De la detección al cierre o a la decisión documentada. Cada franja se lee de izquierda a derecha; "
        "las franjas, de arriba hacia abajo.",
    )
    d.legend(30, 84)

    # 1 · Detección ---------------------------------------------------------
    d.band(110, 150, "1", "Detección", "NIST 800-53 RA-5")
    d.group(190, 120, 600, 130, "Escáneres", color="#546E7A")
    d.service("insp", 260, 150, "inspector", "Amazon Inspector\nimágenes y EC2")
    d.service("dep", 410, 150, "github", "Dependabot\ndependencias")
    d.service("sast", 560, 150, "github", "Semgrep / CodeQL\ncódigo propio")
    d.service("trivy", 710, 150, "github-actions", "Trivy en el build\nGitHub Actions")
    d.nodes["scanners"] = Box(190, 111, 600, 130)
    d.service("sh", 900, 150, "security-hub", "AWS Security Hub\nformato ASFF")
    d.service("eb", 1070, 150, "eventbridge", "Amazon EventBridge\nregla de hallazgos")
    d.service("sfn", 1250, 150, "step-functions", "AWS Step Functions\ninicia la ejecución")
    d.arrow("scanners", "sh")
    d.arrow("sh", "eb")
    d.arrow("eb", "sfn")

    # 2 · Recepción ---------------------------------------------------------
    d.band(280, 150, "2", "Recepción", "F2 · ISO 30111")
    d.step("adapt", COL[0], 323, "Adaptador de formato\nreto o ASFF", icon="lambda")
    d.decision("valid", COL[1] + 95, 355, "¿Fuente autorizada\ny registro válido?")
    d.step("norm", COL[2], 323, "Normalizar\ntexto libre = no confiable")
    d.step("guard", COL[3], 323, "Guard\ninstrucciones a la IA,\ninvisibles, homoglifos")
    d.step("ok", COL[4], 323, "Hallazgos aceptados\nlistos para verificar")
    d.step("rej", COL[5], 323, "Rechazado con motivo\nqueda en el ledger (6)", kind="evidence")
    d.arrow("sfn", "adapt", "b", "t", route=[(1250, 270), (295, 270)])
    d.arrow("adapt", "valid")
    d.arrow("valid", "norm", label="sí")
    d.arrow("norm", "guard")
    d.arrow("guard", "ok")
    # El "no" va por arriba de la fila para no cruzar la salida hacia la franja 3.
    d.arrow("valid", "rej", "t", "t", label="no", route=[(510, 298), (1370, 298)], lpos=0.06)

    # 3 · Verificación ------------------------------------------------------
    d.band(450, 140, "3", "Verificación", "F3 · decide el código")
    labels = [
        ("cons", "Consolidar\nCVE + paquete + causa raíz"),
        ("ctx", "Contexto del inventario\ndueño · exposición · SBOM"),
        ("intel", "KEV + EPSS\nexplotación y probabilidad"),
        ("bte", "CVSS v4.0 BTE\nbanda según el entorno"),
        ("ssvc", "SSVC de CISA\nTrack · Track* · Attend · Act"),
        ("plazo", "Plazo con topes\nKEV 14 d · expuesto 3 d"),
    ]
    for i, (key, text) in enumerate(labels):
        d.step(key, COL[i], 488, text, w=192)
        if i:
            d.arrow(labels[i - 1][0], key)
    d.arrow("ok", "cons", "b", "t", route=[(1155, 440), (296, 440)])

    # 4 · IA y ruteo --------------------------------------------------------
    d.band(610, 150, "4", "IA y ruteo", "F6 · la IA sugiere")
    d.decision("gate", COL[0] + 95, 680, "¿Attend, Act o\nmanipulación?")
    d.step("agent", COL[1], 648, "Agente de IA\nClaude en Bedrock", kind="ai", icon="bedrock", w=200)
    d.step("check", COL[2] + 10, 648, "Verificación por código\nsolo puede subir el riesgo", w=200)
    d.step("route", COL[3] + 20, 648, "Ruteo\ncarril · dueño ·\nautonomía L1 a L3", w=190)
    d.step(
        "adr",
        COL[4] + 20,
        648,
        "ADR-001: siempre humano\nsi hay manipulación o\nuna decisión de riesgo",
        kind="neutral",
        w=210,
    )
    d.arrow("plazo", "gate", "b", "t", route=[(1371, 600), (295, 600)])
    d.arrow("gate", "agent", label="sí")
    d.arrow("agent", "check")
    d.arrow("check", "route")
    d.arrow("route", "adr", dashed=True)
    d.arrow("gate", "route", "b", "b@0.25", label="no: sin IA", route=[(295, 745), (912, 745)], lpos=0.3)

    # 5 · Remediación por carril --------------------------------------------
    d.band(780, 230, "5", "Remediación", "quién corrige y cómo")
    d.group(192, 788, 230, 214, "Carril", color="#546E7A")
    d.nodes["lanes"] = Box(192, 788, 230, 214)
    d.step("code", 202, 812, "Código\ndueño del repo", icon="github", w=210, h=56)
    d.step("cont", 202, 874, "SO en contenedor\nPlataforma · imagen base", icon="ecr", w=210, h=56)
    d.step("host", 202, 936, "SO en servidor\nPlataforma · nueva AMI", icon="ec2", w=210, h=56)
    d.arrow("route", "lanes", "b@0.75", "t", route=[(1007, 770), (307, 770)])
    d.decision("level", 545, 895, "¿Nivel de\nautonomía?", w=150, h=80)
    d.arrow("lanes", "level")
    d.step("l1", 660, 805, "L1 · Track / Track*\nPR o ticket automático,\nsin merge", w=200)
    d.step("appr", 660, 920, "L2 · L3\nAprobación humana", kind="human", icon="user", w=200)
    d.step("merge", 945, 805, "Merge y despliegue\npor el equipo dueño", kind="human", w=200)
    d.step(
        "doc",
        945,
        920,
        "Decisión documentada\naffected + fecha de revisión\nqueda en el ledger (6)",
        kind="evidence",
        w=210,
    )
    d.arrow("level", "l1", "r", "l", route=[(640, 895), (640, 836)])
    d.arrow("level", "appr", "r", "l", route=[(640, 895), (640, 951)])
    d.text(634, 862, "L1", size=11, anchor="end")
    d.text(634, 930, "L2 · L3", size=11, anchor="end")
    d.arrow("l1", "merge")
    d.arrow("appr", "merge", "r", "l", route=[(900, 951), (900, 836)], label="aprueba")
    d.arrow("appr", "doc")
    d.text(902, 975, "acepta riesgo\no retira", size=11)

    # 6 · Cierre y evidencia ------------------------------------------------
    d.band(1030, 150, "6", "Cierre", "post-liberación")
    d.step("rescan", COL[0], 1073, "Re-escaneo\nInspector · Dependabot", icon="inspector", w=200)
    d.decision("closed", 545, 1105, "¿Estaba en el alcance\ny ya no aparece?", w=180)
    d.step("fixed", 690, 1046, "fixed\ncon evidencia del re-escaneo", w=210, h=52)
    d.step("open", 690, 1112, "Sigue abierto\nvuelve a (3)", kind="neutral", w=210, h=52)
    d.step(
        "ledger",
        1030,
        1066,
        "Ledger con hash encadenado\n+ OpenVEX en S3 Object Lock\nNIST 800-53 AU-2 / AU-12",
        kind="evidence",
        icon="s3",
        w=300,
        h=78,
    )
    d.arrow("merge", "rescan", "r", "t", route=[(1170, 836), (1170, 1020), (300, 1020)])
    d.arrow("rescan", "closed")
    d.arrow("closed", "fixed", "r", "l", route=[(660, 1105), (660, 1072)])
    d.arrow("closed", "open", "r", "l", route=[(660, 1105), (660, 1138)])
    d.text(672, 1088, "sí", size=11)
    d.text(672, 1124, "no", size=11)
    d.arrow("fixed", "ledger", "r", "l", route=[(970, 1072), (970, 1105)])

    # 7 · En paralelo -------------------------------------------------------
    d.band(1200, 150, "7", "En paralelo", "barrido y forense")
    d.step(
        "sweep",
        COL[0],
        1243,
        "Barrido diario\nplazos · escalamiento ·\nKEV nuevo · heartbeat",
        icon="eventbridge-scheduler",
        w=210,
    )
    d.step("reval", 435, 1243, "Reevaluación\nvuelve a (3)", kind="neutral", w=150)
    d.arrow("sweep", "reval")
    d.step("kev", 640, 1243, "CVE en KEV\n+ impacto total", w=150)
    d.step("forensic", 830, 1243, "Triage forense\nel agente investiga", kind="ai", icon="bedrock", w=200)
    d.decision("ind", 1135, 1275, "¿Indicios de\ncompromiso?", w=150, h=76)
    d.step("ir", 1255, 1212, "Escala a incidente\nNIST SP 800-61r3", kind="human", w=230, h=52)
    d.step("sign", 1255, 1282, 'Una persona firma\n"sin indicios"', kind="human", icon="user", w=230, h=52)
    d.arrow("kev", "forensic")
    d.arrow("forensic", "ind")
    d.arrow("ind", "ir", "r", "l", route=[(1230, 1275), (1230, 1238)])
    d.arrow("ind", "sign", "r", "l", route=[(1230, 1275), (1230, 1308)])
    d.text(1242, 1258, "sí", size=11)
    d.text(1242, 1293, "no", size=11)

    # 8 · Aprendizaje -------------------------------------------------------
    d.band(1370, 140, "8", "Aprendizaje", "cada caso, una regla")
    d.step("case", COL[0], 1408, "Caso resuelto\npor una persona", kind="evidence", w=190)
    d.step("propose", 435, 1408, "La IA propone\nregla o runbook", kind="ai", icon="bedrock", w=200)
    d.step("approve", 680, 1408, "Una persona\naprueba la regla", kind="human", icon="user", w=200)
    d.step("active", 925, 1408, "Regla activa\nse aplica en (3)", w=190)
    d.step(
        "limit",
        1160,
        1408,
        "Una regla nunca baja el riesgo,\nni cierra, ni usa texto libre",
        kind="neutral",
        w=320,
    )
    d.arrow("case", "propose")
    d.arrow("propose", "approve")
    d.arrow("approve", "active")
    return d


def aws() -> Diagram:
    d = Diagram(
        1560,
        1030,
        "② Arquitectura en AWS",
        "Un solo núcleo de código (vulnpipe) corre igual en local y en Lambda. Se lee de izquierda a derecha.",
    )
    d.legend(30, 84)
    d.group(190, 110, 1150, 900, "AWS Cloud · us-east-1", color="#232F3E")

    # Fila 1: flujo principal ---------------------------------------------------
    d.service("gh", 95, 300, "github", "GitHub\nSCA y SAST")
    d.service("insp", 270, 150, "inspector", "Amazon Inspector")
    d.service("sh", 270, 300, "security-hub", "AWS Security Hub\nASFF")
    d.service("s3in", 270, 420, "s3", "S3 incoming\ndemo del reto")
    d.service("eb", 430, 300, "eventbridge", "Amazon EventBridge\nregla")
    d.arrow("insp", "sh", "b", "t")
    d.arrow("gh", "sh", dashed=True, label="planeado")
    d.arrow("sh", "eb")
    d.arrow("s3in", "eb", "r", "b", route=[(430, 446)])

    d.group(
        520,
        140,
        640,
        372,
        "AWS Step Functions · una etapa por fase ISO/IEC 30111",
        color="#CD2264",
        dashed=False,
        icon="step-functions",
    )
    d.nodes["sfn"] = Box(520, 140, 640, 372)  # centro vertical alineado con EventBridge
    fns = [
        ("ingest", "IngestFn\nrecepción y guard"),
        ("verify", "VerifyFn\nSSVC y plazos"),
        ("closure", "ClosureFn\ncierre"),
        ("agentfn", "AgentFn\nIA con fallback"),
        ("evid", "EvidenceFn\nledger y tickets"),
    ]
    for i, (key, label) in enumerate(fns):
        d.service(key, 580 + i * 125, 300, "lambda", label)
        if i:
            d.arrow(fns[i - 1][0], key)
    d.arrow("eb", "ingest")
    d.service("bedrock", 955, 190, "bedrock", "Amazon Bedrock\nClaude + Guardrails")
    d.arrow("agentfn", "bedrock", "t", "b", label="InvokeModel · 1 modelo")

    # Salidas a la derecha.
    d.service("s3ev", 1250, 150, "s3", "S3 evidencia\nObject Lock")
    d.service("sns", 1250, 300, "sns", "Amazon SNS\navisos Act / Attend")
    d.service("issues", 1450, 420, "github", "GitHub Issues / PRs\nGitHub App mínima")
    d.arrow("evid", "s3ev", "r", "l", route=[(1190, 326), (1190, 176)])
    d.arrow("evid", "sns")
    d.arrow("evid", "issues", "r", "l", route=[(1190, 326), (1190, 446)])

    # Fila 2: decisiones humanas y operación diaria convergen en el estado ------
    d.service("sec", 95, 570, "user", "Equipo de\nseguridad")
    d.group(210, 535, 350, 150, "Decisiones humanas", color="#B71C1C")
    d.service("role", 300, 570, "iam", "Rol IAM\naprobadores")
    d.service("decision", 470, 570, "lambda", "DecisionFn\nidentidad del llamador")
    d.arrow("sec", "role")
    d.arrow("role", "decision")

    d.group(210, 700, 350, 150, "Operación diaria", color="#546E7A")
    d.service("sched", 300, 735, "eventbridge-scheduler", "EventBridge Scheduler\ndiario")
    d.service("sweep", 470, 735, "lambda", "SweepFn\nplazos · KEV · heartbeat")
    d.arrow("sched", "sweep")

    d.service("ddb", 840, 652, "dynamodb", "Amazon DynamoDB\nestado por grupo")
    d.arrow("sfn", "ddb", "b", "t")
    d.arrow("decision", "ddb", "r", "l", route=[(700, 596), (700, 678)])
    d.arrow("sweep", "ddb", "r", "l", route=[(700, 761), (700, 678)])

    d.group(990, 590, 330, 160, "Observabilidad", color="#546E7A")
    d.service("dlq", 1120, 630, "sqs", "Amazon SQS\ncola de errores")
    d.service("cw", 1260, 630, "cloudwatch", "CloudWatch\nalarmas y logs")
    d.arrow("sfn", "dlq", "b@0.9375", "t", dashed=True, label="errores")
    d.arrow("dlq", "cw")

    # Fila 3: despliegue --------------------------------------------------------
    d.service("gha", 95, 895, "github-actions", "GitHub Actions\nCI y despliegue")
    d.group(210, 870, 1110, 125, "Despliegue sin llaves de larga duración", color="#546E7A")
    d.service("oidc", 400, 895, "iam", "IAM OIDC\nrol de despliegue")
    d.service("cfn", 650, 895, "cloudformation", "AWS CloudFormation\nplantilla SAM")
    d.service("trail", 900, 895, "cloudtrail", "AWS CloudTrail\nauditoría de la cuenta")
    d.arrow("gha", "oidc")
    d.arrow("oidc", "cfn")
    d.text(
        1140,
        930,
        "Mínimo privilegio (AC-6):\nun rol por función; solo AgentFn\ninvoca Bedrock, sobre un modelo",
        size=11,
        color="#57606A",
    )
    return d


def agente() -> Diagram:
    d = Diagram(
        1560,
        820,
        "③ Arquitectura del agente de IA",
        "El LLM sugiere, el código decide. Arriba, el recorrido de izquierda a derecha; abajo, las herramientas y los puntos humanos.",
    )
    d.legend(30, 84)

    d.step("input", 30, 170, "Grupo ya decidido\npor el código\nSSVC · plazo · VEX", w=170, h=78)
    d.decision("gate", 315, 209, "¿Attend, Act o\nmanipulación?\n¿Queda presupuesto?", w=190, h=110)
    d.step(
        "prompt",
        430,
        170,
        "Prompt\nsystem versionado +\ndatos en untrusted_data",
        kind="neutral",
        w=200,
        h=78,
    )
    d.service("llm", 720, 183, "bedrock", "Claude en\nAmazon Bedrock")
    d.step(
        "tasks",
        810,
        119,
        "Tareas\n· Clasificador de inyecciones\n· Reachability\n· Contraste de fuentes\n· Borrador de corrección\n· Resumen para el equipo\n· Aprendizaje de reglas\n· Triage forense (opcional)",
        kind="ai",
        w=230,
        h=180,
        bold_first=True,
    )
    d.step(
        "verify",
        1080,
        119,
        "Verificación por código\n· Esquema pydantic\n· Citas archivo:línea existen\n· Versión existe en el registro\n· Markdown y enlaces escapados\n· ¿Intenta bajar el riesgo?",
        w=230,
        h=180,
        bold_first=True,
    )
    d.step("use", 1350, 135, "Se usa\nsolo si sube el riesgo", w=180, h=64)
    d.step(
        "drop", 1350, 230, "Se descarta\nai_suggestion_rejected\nen el ledger", kind="evidence", w=180, h=70
    )

    d.arrow("input", "gate")
    d.arrow("gate", "prompt", label="sí")
    d.arrow("prompt", "llm")
    d.arrow("llm", "tasks")
    d.arrow("tasks", "verify")
    d.arrow("verify", "use", "r", "l", route=[(1330, 209), (1330, 167)])
    d.arrow("verify", "drop", "r", "l", route=[(1330, 209), (1330, 265)])
    d.step("offline", 220, 340, "Modo determinista\nmismo resultado, sin IA", w=190, h=56)
    d.arrow("gate", "offline", "b", "t", label="no")

    # Herramientas: solo lectura.
    d.group(430, 420, 560, 170, "Herramientas · solo lectura", color="#B8860B")
    d.service("t1", 510, 465, "github", "read_file\nrepo del servicio")
    d.service("t2", 640, 465, "security-hub", "advisories\nOSV · NVD")
    d.service("t3", 770, 465, "s3", "registry\nversiones publicadas")
    d.service("t4", 910, 465, "cloudtrail", "logs (forense)\nCloudTrail · ALB · WAF")
    d.nodes["tools"] = Box(430, 420, 560, 170)
    d.arrow("llm", "tools", "b", "t@0.518", label="consulta")

    # Puntos humanos.
    d.group(1030, 420, 500, 250, "Puntos humanos", color="#B71C1C")
    d.step("rule", 1045, 460, "Regla propuesta", kind="ai", w=150, h=48)
    d.step(
        "approve",
        1225,
        460,
        "Una persona aprueba\nantes de activarla",
        kind="human",
        icon="user",
        w=290,
        h=48,
    )
    d.step("for", 1045, 530, "Triage forense", kind="ai", w=150, h=48)
    d.step("esc", 1225, 530, "Con indicios: escala\na incidente sin esperar", w=290, h=48)
    d.step("sign", 1225, 600, "Sin indicios: una persona firma", kind="human", icon="user", w=290, h=48)
    d.arrow("rule", "approve")
    d.arrow("for", "esc")
    d.arrow("for", "sign", "b", "l", route=[(1120, 624)])
    d.arrow(
        "verify",
        "rule",
        "b@0.3",
        "t@0.8",
        route=[(1149, 395), (1165, 395)],
        dashed=True,
        label="aprendizaje y forense",
    )

    d.step(
        "nolimits",
        30,
        700,
        "Sin herramientas de merge, deploy ni cierre (OWASP LLM06) · datos externos siempre como no confiables (LLM01) · salida validada (LLM05) · citas verificables (LLM09)",
        kind="human",
        w=1500,
        h=56,
    )
    return d


def vex() -> Diagram:
    d = Diagram(
        1300,
        600,
        "④ Ciclo de vida de un hallazgo (estados OpenVEX)",
        "Cada transición queda en el ledger con su actor. Las que no aparecen aquí se rechazan.",
    )
    d.legend(30, 84)
    d.step("new", 30, 240, "Hallazgo\nrecibido", kind="neutral", w=120, h=60)
    d.step("ui", 220, 240, "under_investigation", w=200, h=60)
    d.step("aff", 560, 240, "affected\ncon action_statement", w=210, h=60)
    d.step("fix", 950, 240, "fixed\ncon evidencia", w=200, h=60)
    d.step("na", 220, 440, "not_affected\njustificación verificada", w=200, h=60)
    d.step("acc", 560, 440, "affected + riesgo aceptado\nfecha de revisión", kind="human", w=210, h=60)
    d.step("ret", 950, 440, "Activo retirado\nconfirmado por inventario", kind="evidence", w=200, h=60)

    d.arrow("new", "ui", label="pipeline")
    d.arrow("ui", "aff", label="pipeline confirma\npresencia")
    d.arrow("aff", "fix", label="verificador del\nre-escaneo")
    d.arrow(
        "fix", "aff", "t", "t", route=[(1050, 190), (665, 190)], label="reaparece (regresión)", dashed=True
    )
    d.arrow("ui", "na", "b", "t", label="SBOM o persona\ncon evidencia")
    d.arrow(
        "na",
        "aff",
        "r",
        "b@0.06",
        route=[(500, 470), (500, 350), (572.6, 350)],
        label="reaparece\nen el SBOM",
        dashed=True,
    )
    d.arrow("aff", "acc", "b@0.3", "t@0.3", label="persona", lpos=0.35)
    d.arrow("acc", "aff", "t@0.62", "b@0.62", label="vence la\nrevisión", dashed=True, lpos=0.62)
    d.arrow("aff", "ret", "b@0.92", "t", route=[(753, 400), (1050, 400)], label="retiro", lpos=0.6)
    d.text(320, 545, "Nunca not_affected por un texto del escáner (vuln-003).", size=12, color="#B71C1C")
    d.text(
        1000, 545, "fixed solo si el activo estaba en el alcance del re-escaneo.", size=12, color="#2E7D32"
    )
    return d


def main() -> None:
    for name, build in (("01-flujo", flujo), ("02-aws", aws), ("03-agente", agente), ("04-estados-vex", vex)):
        build().save(OUT / f"{name}.svg")
        print("ok", name)


if __name__ == "__main__":
    main()
