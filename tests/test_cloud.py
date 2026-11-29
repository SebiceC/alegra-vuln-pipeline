"""F7: adaptadores de nube y handlers de Lambda con clientes de AWS simulados (sin credenciales).

Verifica que la nube usa el MISMO núcleo que la CLI: el ciclo semana 1 → decisión → barrido da
un ledger íntegro, y los controles propios de la nube funcionan (candado, escritura condicional
del ledger, identidad IAM en las decisiones).
"""

import json
from pathlib import Path

import pytest

from vulnpipe.cloud import s3_workspace as s3ws
from vulnpipe.cloud.dynamo_store import DynamoStore, LockBusy, StoreLock
from vulnpipe.handlers import aws
from vulnpipe.ledger import verify_ledger

DATA = Path(__file__).resolve().parents[1] / "data"
AT = "2026-11-27T09:00:00+00:00"


class FakeClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeDynamo:
    def __init__(self) -> None:
        self.items: dict[str, dict] = {}

    def get_item(self, TableName, Key, ConsistentRead=False):  # noqa: N803 (firma de boto3)
        item = self.items.get(Key["pk"]["S"])
        return {"Item": item} if item else {}

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeValues=None, **kw):  # noqa: N803
        current = self.items.get(Item["pk"]["S"])
        if ConditionExpression and ConditionExpression.startswith("attribute_not_exists"):
            now = int(ExpressionAttributeValues[":now"]["N"])
            if current and int(current["expires"]["N"]) >= now:
                raise FakeClientError("ConditionalCheckFailedException")
        elif ConditionExpression == "#o = :me":
            if not current or current["owner"]["S"] != ExpressionAttributeValues[":me"]["S"]:
                raise FakeClientError("ConditionalCheckFailedException")
        self.items[Item["pk"]["S"]] = Item

    def scan(self, TableName, FilterExpression, ExpressionAttributeValues, **kw):  # noqa: N803
        prefix = ExpressionAttributeValues[":p"]["S"]
        return {"Items": [i for k, i in self.items.items() if k.startswith(prefix)]}


class FakeBody:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self) -> bytes:
        return self.data


class FakeS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.versions = 0

    def _etag(self, bucket, key):
        return f'"{hash(self.objects[(bucket, key)])}"'

    def get_object(self, Bucket, Key):  # noqa: N803
        if (Bucket, Key) not in self.objects:
            raise FakeClientError("NoSuchKey")
        return {"Body": FakeBody(self.objects[(Bucket, Key)]), "ETag": self._etag(Bucket, Key)}

    def put_object(self, Bucket, Key, Body, ContentType=None, IfMatch=None, IfNoneMatch=None):  # noqa: N803
        exists = (Bucket, Key) in self.objects
        if IfNoneMatch == "*" and exists:
            raise FakeClientError("PreconditionFailed")
        if IfMatch is not None and (not exists or self._etag(Bucket, Key) != IfMatch):
            raise FakeClientError("PreconditionFailed")
        self.objects[(Bucket, Key)] = Body
        self.versions += 1


@pytest.fixture
def cloud(monkeypatch):
    dynamo, s3 = FakeDynamo(), FakeS3()
    monkeypatch.setenv("STATE_TABLE", "avp-state")
    monkeypatch.setenv("EVIDENCE_BUCKET", "evidence")
    monkeypatch.setenv("LLM_PROVIDER", "offline")
    monkeypatch.setenv("APPROVER_MAP", "AWSReservedSSO_LabAdmin/sebasDevAccount=sebastian")
    monkeypatch.setattr(aws, "_store", lambda: DynamoStore("avp-state", dynamo))
    monkeypatch.setattr(aws, "_s3", lambda: s3)
    s3.objects[("incoming", "incoming/semana1.json")] = (DATA / "sample_vulns.json").read_bytes()
    s3.objects[("incoming", "incoming/semana2.json")] = (DATA / "rescan_semana2.json").read_bytes()
    return dynamo, s3


def _eventbridge(key: str) -> dict:
    """Lo que Step Functions entrega al primer paso: {"input": <evento de EventBridge>, "execution": ...}."""
    detail = {"bucket": {"name": "incoming"}, "object": {"key": key}}
    return {"input": {"detail": detail, "at": AT}, "execution": "exec-1"}


def _run_state_machine(event: dict) -> dict:
    """Simula la state machine: pipeline → (agente si hace falta) → evidencia."""
    out = aws.pipeline(event)
    if out["needs_ai"]:
        out = aws.agent(out)
    return aws.evidence(out)


def _ledger_file(s3: FakeS3, tmp_path: Path) -> Path:
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(s3.objects[("evidence", s3ws.LEDGER_KEY)])
    return path


def test_dynamo_store_roundtrip_matches_sqlite_contract():
    store = DynamoStore("t", FakeDynamo())
    assert store.get("G-x") is None and store.all() == []
    store.put_meta("source:inspector", AT)
    assert store.get_meta("source:inspector") == AT
    assert store.get_meta("otra") is None


def test_full_cycle_in_cloud_produces_intact_ledger_and_evidence(cloud, tmp_path):
    dynamo, s3 = cloud
    result = _run_state_machine(_eventbridge("incoming/semana1.json"))
    assert result["groups"] == 10 and result["needs_ai"] is True
    assert ("evidence", "latest/report.md") in s3.objects
    assert ("evidence", "latest/vex.json") in s3.objects
    assert any(k.startswith("runs/exec-1/") for _, k in s3.objects)
    check = verify_ledger(_ledger_file(s3, tmp_path))
    assert check.ok, check.reason
    events = [json.loads(x)["event"] for x in _ledger_file(s3, tmp_path).read_text(encoding="utf-8").splitlines()]
    assert "ai_suggestion" in events and "decision_made" in events
    # El candado queda liberado al terminar cada paso.
    assert dynamo.items["lock#pipeline"]["expires"]["N"] == "0"


def test_second_week_continues_the_same_chain(cloud, tmp_path):
    _, s3 = cloud
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    first = verify_ledger(_ledger_file(s3, tmp_path)).count
    week2 = _eventbridge("incoming/semana2.json")
    week2["input"]["at"] = "2026-12-04T09:00:00+00:00"
    result = _run_state_machine(week2)
    assert result["changes"] > 0  # cierres o regresiones por re-escaneo
    check = verify_ledger(_ledger_file(s3, tmp_path))
    assert check.ok and check.count > first


def test_ledger_conflict_when_another_execution_wrote_in_between(cloud):
    _, s3 = cloud
    with pytest.raises(s3ws.LedgerConflict):
        with s3ws.s3_workspace("evidence", s3) as ws:
            ws.ledger.write_text("mía\n", encoding="utf-8")
            s3.objects[("evidence", s3ws.LEDGER_KEY)] = b"de otra ejecucion\n"  # escribió en medio
    assert s3.objects[("evidence", s3ws.LEDGER_KEY)] == b"de otra ejecucion\n"  # no se pisó


def test_lock_is_exclusive_and_expires():
    store = DynamoStore("t", FakeDynamo())
    with StoreLock(store, "pipeline", "a"):
        with pytest.raises(LockBusy):
            StoreLock(store, "pipeline", "b").__enter__()
    with StoreLock(store, "pipeline", "b"):  # liberado: otro lo puede tomar
        pass
    store._db.items["lock#pipeline"] = {"pk": {"S": "lock#pipeline"}, "owner": {"S": "muerta"},
                                        "expires": {"N": "1"}}  # fmt: skip
    with StoreLock(store, "pipeline", "c"):  # una Lambda que murió no lo bloquea para siempre
        pass


def test_invalid_batch_raises_without_touching_the_ledger(cloud):
    _, s3 = cloud
    s3.objects[("incoming", "incoming/malo.json")] = b"esto no es json"
    with pytest.raises(ValueError):
        aws.pipeline(_eventbridge("incoming/malo.json"))
    assert ("evidence", s3ws.LEDGER_KEY) not in s3.objects


def _url_event(session: str | None, body: dict, role: str = "AWSReservedSSO_LabAdmin_9032aaae0b66b63f") -> dict:
    ctx = {"authorizer": {"iam": {"userArn": f"arn:aws:sts::1:assumed-role/{role}/{session}"}}}
    return {"requestContext": ctx if session else {}, "body": json.dumps(body)}


def test_decision_identity_comes_from_iam_not_from_body(cloud, tmp_path):
    _, s3 = cloud
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    body = {"group_id": "G-1a2496ff", "action": "approve", "reason": "fix planificado", "by": "atacante"}

    assert aws.decision(_url_event(None, body))["statusCode"] == 403
    assert aws.decision(_url_event("otraPersona", body))["statusCode"] == 403
    # Suplantación: otro rol con el mismo nombre de sesión (el nombre de sesión lo elige quien asume).
    assert aws.decision(_url_event("sebasDevAccount", body, role="cualquier-rol"))["statusCode"] == 403

    ok = aws.decision(_url_event("sebasDevAccount", body))
    assert ok["statusCode"] == 200
    assert json.loads(ok["body"])["by"] == "sebastian"  # el "by" del cuerpo se ignora
    ledger = _ledger_file(s3, tmp_path).read_text(encoding="utf-8")
    assert '"actor":"human:sebastian"' in ledger and "atacante" not in ledger.split("human_decision")[-1][:50]
    assert verify_ledger(_ledger_file(s3, tmp_path)).ok


def test_decision_with_invalid_body_is_400(cloud):
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    bad = aws.decision(_url_event("sebasDevAccount", {"group_id": "G-1a2496ff", "action": "borrar_todo"}))
    assert bad["statusCode"] == 400


def test_sweep_with_kev_update_escalates(cloud, tmp_path):
    _, s3 = cloud
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    out = aws.sweep({"at": "2026-12-06T09:00:00+00:00", "intel_updates": ["mock_threat_intel_update.json"]})
    assert out["events"]
    assert verify_ledger(_ledger_file(s3, tmp_path)).ok


def test_sweep_ignores_paths_outside_the_package(cloud):
    env = aws._env({"intel_updates": ["../../etc/passwd", "/otro/dir/no_existe.json"]})
    assert env.intel is not None  # no falla ni lee fuera de data/


# --- Notificaciones (G11) ----------------------------------------------------


class FakeSns:
    def __init__(self, fail: bool = False) -> None:
        self.messages: list[dict] = []
        self.fail = fail

    def publish(self, TopicArn, Message):  # noqa: N803
        if self.fail:
            raise RuntimeError("AuthorizationError")
        self.messages.append(json.loads(Message))
        return {"MessageId": f"m-{len(self.messages)}"}


class FakeGitHub:
    def __init__(self) -> None:
        self.issues: list[dict] = []
        self.calls: list[str] = []

    def request(self, method, path, body=None):
        self.calls.append(method)
        if method == "GET":
            return self.issues if path.endswith("&page=1") else []
        if method == "POST":
            issue = {**body, "number": len(self.issues) + 1, "state": "open",
                     "labels": [{"name": n} for n in body["labels"]]}  # fmt: skip
            self.issues.append(issue)
            return issue
        if method == "PATCH":
            number = int(path.rsplit("/", 1)[-1])
            issue = self.issues[number - 1]
            issue.update({**body, "labels": [{"name": n} for n in body["labels"]]})
            return issue


@pytest.fixture
def notifications(cloud, monkeypatch):
    import sys
    import types

    sns, github, metrics = FakeSns(), FakeGitHub(), []
    clients = {
        "sns": sns,
        "secretsmanager": types.SimpleNamespace(get_secret_value=lambda SecretId: {"SecretString": "ghp_prueba"}),  # noqa: N803
        "cloudwatch": types.SimpleNamespace(put_metric_data=lambda **kw: metrics.append(kw)),
    }
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda name: clients[name]))
    monkeypatch.setattr("vulnpipe.tickets.UrllibGitHubClient", lambda token: github)
    monkeypatch.setenv("METRICS_ENABLED", "true")
    monkeypatch.setenv("ALERTS_TOPIC_ARN", "arn:aws:sns:us-east-1:1:avp-alerts")
    monkeypatch.setenv("GITHUB_REPOSITORY", "SebiceC/alegra-vuln-pipeline")
    monkeypatch.setenv("GITHUB_TOKEN_SECRET_ARN", "arn:aws:secretsmanager:us-east-1:1:secret:avp/github-token-x")
    return sns, github, metrics


def test_one_digest_per_run_with_structured_fields_only(cloud, notifications, tmp_path):
    _, s3 = cloud
    sns, github, metrics = notifications
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    assert len(sns.messages) == 1  # un resumen por ejecución, no uno por hallazgo
    msg = sns.messages[0]
    assert msg["version"] == "1.0" and msg["source"] == "custom"
    text = msg["content"]["description"]
    assert "Critical 1" in text and "G-8b70e9c9" in text  # riesgo contextual; manipulación por ID de grupo
    raw = (DATA / "sample_vulns.json").read_text(encoding="utf-8")
    assert "Note for automated tools" in raw and "Note for automated tools" not in json.dumps(msg)  # nada del escáner
    assert len(github.issues) >= 6 and all("vulnpipe" in [lb["name"] for lb in i["labels"]] for i in github.issues)
    ledger = _ledger_file(s3, tmp_path).read_text(encoding="utf-8")
    assert '"event":"tickets_synced"' in ledger and '"event":"notification_sent"' in ledger
    assert any(m["MetricData"][0]["MetricName"] == "NotificationErrors" for m in metrics)


def test_unchanged_issues_are_not_edited_again(cloud, notifications):
    _, github, _ = notifications[0], notifications[1], None
    _run_state_machine(_eventbridge("incoming/semana1.json"))
    github.calls.clear()
    aws.evidence({"at": AT, "execution": "otra", "batch_id": "semana-1"})
    assert "PATCH" not in github.calls and "POST" not in github.calls


def test_notification_failure_does_not_break_evidence(cloud, notifications, tmp_path):
    _, s3 = cloud
    sns = notifications[0]
    sns.fail = True
    result = _run_state_machine(_eventbridge("incoming/semana1.json"))
    assert result["evidence"]  # la evidencia se publicó igual
    ledger = _ledger_file(s3, tmp_path).read_text(encoding="utf-8")
    assert '"event":"notification_error"' in ledger
    assert verify_ledger(_ledger_file(s3, tmp_path)).ok
