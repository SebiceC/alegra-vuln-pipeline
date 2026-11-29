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
    d.service("scan", 280, 150, "user", "Escáner\nlote JSON del reto")
    d.service("s3in", 500, 150, "s3", "S3 avp-incoming\nincoming/*.json")
    d.service("eb", 720, 150, "eventbridge", "Regla EventBridge\nObject Created")
    d.service("sfn", 940, 150, "step-functions", "Step Functions\ninicia la ejecución")
    d.arrow("scan", "s3in")
    d.arrow("s3in", "eb")
    d.arrow("eb", "sfn")
    d.step(
        "real",
        1110,
        140,
        "Fuentes reales (siguiente paso):\nInspector, Dependabot y CodeQL\nvía el adaptador ASFF ya construido",
        kind="neutral",
        w=370,
        h=72,
    )

    # 2 · Recepción ---------------------------------------------------------
    d.band(280, 150, "2", "Recepción", "F2 · ISO 30111")
    d.step("adapt", COL[0], 323, "Adaptador de formato\nreto o ASFF", icon="lambda")
    d.decision("valid", COL[1] + 95, 355, "¿Fuente autorizada\ny registro válido?")
    d.step("norm", COL[2], 323, "Normalizar\ntexto libre = no confiable")
    d.step("guard", COL[3], 323, "Guard\ninstrucciones a la IA,\ninvisibles, homoglifos")
    d.step("ok", COL[4], 323, "Hallazgos aceptados\nlistos para verificar")
    d.step("rej", COL[5], 323, "Rechazado con motivo\nqueda en el ledger (6)", kind="evidence")
    d.arrow("sfn", "adapt", "b", "t", route=[(940, 270), (295, 270)])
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
        ("ssvc", "SSVC de CISA → riesgo\nAct = Critical · Attend = High\nTrack* = Medium · Track = Low"),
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
    d.step("agent", COL[1], 648, "Agente de IA\nClaude Sonnet 5.5\nsin herramientas", kind="ai", icon="bedrock", w=200)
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
    d.step("l1", 660, 805, "L1 · Low / Medium\nel pipeline abre el PR\n(lo escribe el código)", w=200)
    d.step(
        "auto",
        900,
        805,
        "Auto-merge si es parche semver\ny el CI obligatorio pasa;\nsi no, lo fusiona el equipo",
        w=240,
    )
    d.step("runbook", 1180, 805, "Runbook del cambio\nse confirma en (6)", kind="evidence", w=190)
    d.step("appr", 660, 920, "L2 · L3\nAprobación humana", kind="human", icon="user", w=200)
    d.step("team", 900, 890, "Corrige el equipo dueño\nPR, imagen base o AMI", kind="human", w=240, h=52)
    d.step(
        "doc",
        900,
        950,
        "Riesgo aceptado con fecha\no retiro · queda en el ledger (6)",
        kind="evidence",
        w=240,
        h=52,
    )
    d.arrow("level", "l1", "r", "l", route=[(640, 895), (640, 836)])
    d.arrow("level", "appr", "r", "l", route=[(640, 895), (640, 951)])
    d.text(634, 862, "L1", size=11, anchor="end")
    d.text(634, 930, "L2 · L3", size=11, anchor="end")
    d.arrow("l1", "auto")
    d.arrow("auto", "runbook")
    d.arrow("appr", "team", "r", "l", route=[(880, 951), (880, 916)])
    d.arrow("appr", "doc", "r", "l", route=[(880, 951), (880, 976)])

    # 6 · Cierre y evidencia ------------------------------------------------
    d.band(1030, 150, "6", "Cierre", "post-liberación")
    d.step("rescan", COL[0], 1073, "Re-escaneo\nlote JSON siguiente", icon="s3", w=200)
    d.decision("closed", 545, 1105, "¿Estaba en el alcance\ny ya no aparece?", w=180)
    d.step("fixed", 690, 1046, "fixed con evidencia del re-escaneo\ny runbook confirmado", w=250, h=52)
    d.step("open", 690, 1112, "Sigue abierto\nvuelve a (3)", kind="neutral", w=250, h=52)
    d.step(
        "ledger",
        1000,
        1066,
        "Ledger con hash encadenado\n+ OpenVEX en S3 Object Lock\nNIST 800-53 AU-2 / AU-12",
        kind="evidence",
        icon="s3",
        w=290,
        h=78,
    )
    d.step("notify", 1320, 1073, "Issue, tablero\ny resumen en Slack", w=170)
    d.arrow("ledger", "notify")
    d.arrow("runbook", "rescan", "r", "t", route=[(1400, 837), (1400, 1020), (300, 1020)])
    d.arrow("team", "rescan", "r", "t", route=[(1400, 916), (1400, 1020), (300, 1020)])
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
    d.step("forensic", 830, 1243, "Triage forense (L3)\nlo hace una persona", kind="human", icon="user", w=200)
    d.text(930, 1330, "Agente forense: diseñado en ADR-003, no construido", size=11, color="#57606A")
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
    d.step("propose", 435, 1408, "La IA propone\nuna regla", kind="ai", icon="bedrock", w=200)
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
        1620,
        1095,
        "② Arquitectura en AWS",
        "Solo lo desplegado: 3 buckets S3, 5 Lambdas, 1 Step Functions, DynamoDB, SNS, SQS y 5 alarmas. Se lee de izquierda a derecha.",
    )
    d.legend(30, 84)
    d.group(190, 110, 1190, 955, "AWS Cloud · us-east-1 · stacks avp-bootstrap y avp-app", color="#232F3E")

    # Fila 1: lote -> S3 -> regla -> Step Functions -> salidas ------------------
    d.service("scan", 95, 380, "user", "Lote del escáner\nJSON (aws s3 cp)")
    d.service("s3in", 270, 380, "s3", "S3 avp-incoming\nincoming/*.json\nse borra a 7 días")
    d.service("rule", 420, 380, "eventbridge", "Regla EventBridge\navp-incoming-batch\nObject Created")
    d.arrow("scan", "s3in")
    d.arrow("s3in", "rule")

    d.service("llm", 905, 135, "bedrock", "Claude Sonnet 5.5\nBedrock (destino) ·\nAPI Anthropic (temporal)")
    d.step(
        "secrets",
        1000,
        142,
        "Secrets Manager\nclave IA · 2 tokens GitHub",
        kind="evidence",
        w=170,
        h=56,
        bold_first=True,
    )

    d.group(
        500, 270, 670, 300, "Step Functions · avp-pipeline-sm", color="#CD2264", dashed=False, icon="step-functions"
    )
    d.nodes["sfn"] = Box(500, 270, 670, 300)
    d.service("pipe", 580, 380, "lambda", "avp-pipeline\nrecepción, SSVC,\nplazos y cierre")
    d.decision("needai", 735, 406, "¿necesita IA?\n(Act / Attend)", w=130, h=76)
    d.service("agentfn", 905, 380, "lambda", "avp-agent\nanálisis de IA\nverificado por código")
    d.service("evid", 1085, 380, "lambda", "avp-evidence\nledger, VEX, issues,\nPR y resumen")
    d.arrow("rule", "pipe", label="inicia")
    d.arrow("pipe", "needai")
    d.arrow("needai", "agentfn", label="sí")
    d.arrow("agentfn", "evid")
    d.arrow("needai", "evid", "b", "b", label="no · o si la IA falla", route=[(735, 545), (1085, 545)])
    d.arrow("agentfn", "llm", "t", "b", label="1 modelo")
    d.arrow("evid", "secrets", "t", "b", dashed=True)

    # Salidas.
    d.service("s3ev", 1290, 150, "s3", "S3 avp-evidence\nObject Lock: ledger,\nVEX, runbooks, estado")
    d.service("sns", 1290, 380, "sns", "SNS avp-alerts\nresumen y alarmas")
    d.step("slack", 1440, 374, "Slack\n#vulnpipe-alertas", kind="evidence", w=165, h=64, bold_first=True)
    d.arrow("sns", "slack", label="Chatbot")
    d.service("issues", 1520, 480, "github", "GitHub Issues\ny tablero (Projects)")
    d.service(
        "pr", 1520, 590, "github-actions", "PR de corrección\nCI obligatorio → auto-merge\n(parche semver, Low/Medium)"
    )
    d.text(1520, 712, "Al fusionarse, la corrida siguiente\nlo registra como runbook en S3", size=11, color="#57606A")
    d.arrow("evid", "s3ev", "r", "l", route=[(1195, 406), (1195, 176)])
    d.arrow("evid", "sns")
    d.arrow("evid", "issues", "r", "l", route=[(1195, 406), (1195, 506)])
    d.arrow("evid", "pr", "r", "l", route=[(1195, 406), (1195, 616)])

    # Fila 2: decisiones humanas y barrido diario convergen en el estado --------
    d.service("sec", 95, 640, "user", "Equipo de\nseguridad")
    d.group(210, 605, 350, 150, "Decisiones humanas", color="#B71C1C")
    d.service("role", 300, 640, "iam", "Rol IAM\naprobadores")
    d.service("decision", 470, 640, "lambda", "avp-decision\nFunction URL (IAM)")
    d.arrow("sec", "role")
    d.arrow("role", "decision", label="SigV4")

    d.group(210, 770, 350, 150, "Operación diaria", color="#546E7A")
    d.service("sched", 300, 805, "eventbridge-scheduler", "Scheduler\navp-sweep-daily · 6 a. m.")
    d.service("sweep", 470, 805, "lambda", "avp-sweep\nplazos, KEV, PR y aviso")
    d.arrow("sched", "sweep")

    d.service("ddb", 835, 722, "dynamodb", "DynamoDB avp-state\nestado por caso y lock")
    d.arrow("sfn", "ddb", "b", "t")
    d.arrow("decision", "ddb", "r", "l", route=[(700, 666), (700, 748)])
    d.arrow("sweep", "ddb", "r", "l", route=[(700, 831), (700, 748)])

    d.group(1000, 660, 360, 210, "Observabilidad", color="#546E7A")
    d.service("dlq", 1100, 700, "sqs", "SQS avp-dlq\neventos no entregados")
    d.service("cw", 1270, 700, "cloudwatch", "CloudWatch\n5 alarmas → SNS")
    d.arrow("dlq", "cw")
    d.text(
        1180,
        830,
        "La cola recibe lo que la regla y el Scheduler\nno logran entregar. Alarmas: pipeline, cola,\nagente, errores de IA y notificaciones",
        size=11,
        color="#57606A",
    )

    # Fila 3: despliegue --------------------------------------------------------
    d.service("gha", 95, 965, "github-actions", "GitHub Actions\ndeploy.yml")
    d.group(210, 940, 1150, 110, "Despliegue sin llaves de larga duración", color="#546E7A")
    d.service("oidc", 400, 965, "iam", "IAM OIDC\navp-github-deploy")
    d.service("s3art", 650, 965, "s3", "S3 avp-artifacts\npaquete de las Lambdas")
    d.service("cfn", 900, 965, "cloudformation", "CloudFormation\nplantilla SAM · avp-app")
    d.arrow("gha", "oidc", label="con aprobación")
    d.arrow("oidc", "s3art", label="sube")
    d.arrow("s3art", "cfn", label="despliega")
    d.text(
        1170,
        995,
        "Mínimo privilegio (AC-6): un rol por\nLambda, todos con el límite\navp-workload-boundary",
        size=11,
        color="#57606A",
    )
    return d


def agente() -> Diagram:
    d = Diagram(
        1560,
        820,
        "③ Arquitectura del agente de IA",
        "El LLM sugiere, el código decide. Arriba, el recorrido de izquierda a derecha; abajo, los datos que recibe y los puntos humanos.",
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
    d.service("llm", 720, 183, "bedrock", "Claude Sonnet 5.5\nBedrock o\nAPI de Anthropic")
    d.step(
        "tasks",
        810,
        119,
        "Tareas\n· Clasificador de inyecciones\n· Reachability\n· Contraste de fuentes\n· Borrador de corrección\n· Resumen para el equipo\n· Aprendizaje de reglas",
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
    d.step("drop", 1350, 230, "Se descarta\nai_suggestion_rejected\nen el ledger", kind="evidence", w=180, h=70)

    d.arrow("input", "gate")
    d.arrow("gate", "prompt", label="sí")
    d.arrow("prompt", "llm")
    d.arrow("llm", "tasks")
    d.arrow("tasks", "verify")
    d.arrow("verify", "use", "r", "l", route=[(1330, 209), (1330, 167)])
    d.arrow("verify", "drop", "r", "l", route=[(1330, 209), (1330, 265)])
    d.step("offline", 220, 340, "Modo determinista\nmismo resultado, sin IA", w=190, h=56)
    d.arrow("gate", "offline", "b", "t", label="no")

    # Datos: los reúne el pipeline y van en el prompt; la IA no consulta nada por su cuenta.
    d.group(430, 420, 560, 135, "Datos que entrega el pipeline · la IA no ejecuta nada", color="#B8860B")
    d.step("t1", 445, 470, "Archivos del repo\npara citar archivo:línea", kind="neutral", w=170, h=64)
    d.step("t2", 625, 470, "Advisory OSV\npara contrastar fuentes", kind="neutral", w=170, h=64)
    d.step("t3", 805, 470, "Versiones del registro\npara la versión corregida", kind="neutral", w=175, h=64)
    d.nodes["tools"] = Box(430, 420, 560, 135)
    d.arrow("tools", "prompt", "t@0.178", "b", label="como untrusted_data")

    # Puntos humanos.
    d.group(1030, 420, 500, 190, "Puntos humanos", color="#B71C1C")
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
    d.step(
        "for",
        1045,
        540,
        "KEV + impacto total: triage forense por una persona (L3)",
        kind="human",
        icon="user",
        w=470,
        h=56,
    )
    d.arrow("rule", "approve")
    d.arrow(
        "verify",
        "rule",
        "b@0.3",
        "t@0.8",
        route=[(1149, 395), (1165, 395)],
        dashed=True,
        label="aprendizaje",
    )

    d.step(
        "nolimits",
        30,
        700,
        "Sin herramientas: no ejecuta, no fusiona, no despliega ni cierra (OWASP LLM06) · datos externos siempre como no confiables (LLM01) · salida validada (LLM05) · citas verificables (LLM09)",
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
    d.arrow("fix", "aff", "t", "t", route=[(1050, 190), (665, 190)], label="reaparece (regresión)", dashed=True)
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
    d.text(1000, 545, "fixed solo si el activo estaba en el alcance del re-escaneo.", size=12, color="#2E7D32")
    return d


def main() -> None:
    for name, build in (("01-flujo", flujo), ("02-aws", aws), ("03-agente", agente), ("04-estados-vex", vex)):
        build().save(OUT / f"{name}.svg")
        print("ok", name)


if __name__ == "__main__":
    main()
