"""ADR-004: modelo y esfuerzo por tarea, uso de tokens y latencia en el ledger."""

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from vulnpipe.agent.providers import BedrockProvider, ProviderError, RoutedProvider, _MessagesProvider
from vulnpipe.policy import AiPolicy, ModelChoice, load_policy


def _ai(**kw):
    return AiPolicy(max_calls_per_run=5, max_tokens=100, only_for=["act"], **kw)


def test_policy_default_is_sonnet_medium():
    ai = load_policy().policy.ai
    assert ai.choice_for("summary") == ModelChoice(model="claude-sonnet-5-5", effort="medium")


def test_choice_precedence_override_over_per_task_over_default():
    ai = _ai(model="claude-sonnet-5-5", effort="medium",
             per_task={"summary": ModelChoice(model="claude-haiku-5-5", effort="low")})  # fmt: skip
    assert ai.choice_for("summary") == ModelChoice(model="claude-haiku-5-5", effort="low")
    assert ai.choice_for("reachability") == ModelChoice(model="claude-sonnet-5-5", effort="medium")
    # El override de la CLI gana; lo que no fija se hereda.
    over = ModelChoice(effort="high")
    assert ai.choice_for("summary", over) == ModelChoice(model="claude-haiku-5-5", effort="high")


def test_policy_rejects_unknown_task_and_effort():
    with pytest.raises(ValidationError):
        _ai(per_task={"triage": ModelChoice(model="x")})
    with pytest.raises(ValidationError):
        _ai(effort="extreme")


def test_bedrock_ids():
    assert BedrockProvider.bedrock_id("claude-sonnet-5-5") == "anthropic.claude-sonnet-5-5"
    assert BedrockProvider.bedrock_id("claude-fable-5-2") == "us.anthropic.claude-fable-5-2"
    assert BedrockProvider.bedrock_id("global.anthropic.claude-opus-5-5") == "global.anthropic.claude-opus-5-5"


class _FakeClient:
    def __init__(self, stop_reason="end_turn", fail=False):
        self.calls, self.stop_reason, self.fail = [], stop_reason, fail
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("AccessDeniedException")
        usage = SimpleNamespace(input_tokens=812, output_tokens=640, cache_read_input_tokens=0)
        return SimpleNamespace(usage=usage, stop_reason=self.stop_reason,
                               content=[SimpleNamespace(type="text", text='{"summary_es": "ok"}')])  # fmt: skip


class _Fake(_MessagesProvider):
    name = "fake"

    def __init__(self, client):
        super().__init__("claude-sonnet-5-5")
        self.client = client

    def _client_for(self, model):
        return self.client


def test_effort_is_sent_and_usage_recorded_without_temperature():
    client = _Fake(_FakeClient())
    routed = RoutedProvider(client, _ai(model="claude-sonnet-5-5", effort="medium"))
    out = routed.complete(task="summary", key="k", system="s", user="u", max_tokens=100)
    assert out == {"summary_es": "ok"}
    sent = client.client.calls[0]
    assert sent["output_config"] == {"effort": "medium"}
    assert "temperature" not in sent
    usage = routed.last_call
    assert (usage["input_tokens"], usage["output_tokens"], usage["effort"]) == (812, 640, "medium")
    assert usage["latency_ms"] >= 0
    assert routed.label == "fake:claude-sonnet-5-5"


def test_no_effort_means_model_default():
    client = _Fake(_FakeClient())
    client.complete(task="summary", key="k", system="s", user="u", max_tokens=100)
    assert "output_config" not in client.client.calls[0]
    assert client.last_call["effort"] == "default"


def test_refusal_and_sdk_errors_become_provider_errors():
    with pytest.raises(ProviderError, match="refusal"):
        _Fake(_FakeClient(stop_reason="refusal")).complete(task="t", key="k", system="", user="", max_tokens=1)
    failing = _Fake(_FakeClient(fail=True))
    with pytest.raises(ProviderError, match="AccessDenied"):
        failing.complete(task="t", key="k", system="", user="", max_tokens=1)
    assert "latency_ms" in failing.last_call


def test_api_error_body_is_surfaced():
    class ApiError(Exception):
        body = {"type": "error", "error": {"type": "invalid_request_error", "message": "credit balance is too low"}}

        def __str__(self):
            return "Error code: 400"

    class Failing(_FakeClient):
        def create(self, **kwargs):
            raise ApiError()

    with pytest.raises(ProviderError, match=r"\[invalid_request_error\] credit balance is too low"):
        _Fake(Failing()).complete(task="t", key="k", system="", user="", max_tokens=1)


def test_anthropic_key_comes_from_secrets_manager_in_the_cloud(monkeypatch):
    import sys
    import types

    from vulnpipe.agent.providers import AnthropicProvider

    seen = {}

    class FakeAnthropic:
        def __init__(self, api_key, max_retries):
            seen["api_key"] = api_key

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY_SECRET_ARN", "arn:aws:secretsmanager:us-east-1:1:secret:avp/anthropic-x")
    sm = types.SimpleNamespace(get_secret_value=lambda SecretId: {"SecretString": "sk-ant-prueba\n"})  # noqa: N803
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda name: sm))
    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=FakeAnthropic))
    AnthropicProvider()
    assert seen["api_key"] == "sk-ant-prueba"
    import os

    assert "ANTHROPIC_API_KEY" not in os.environ  # la key no se copia al entorno


def test_anthropic_without_key_fails_clearly(monkeypatch):
    import sys
    import types

    from vulnpipe.agent.providers import AnthropicProvider

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY_SECRET_ARN", raising=False)
    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=object))
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider()
