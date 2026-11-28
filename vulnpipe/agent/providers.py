"""Proveedores de LLM detrás de una sola interfaz: offline, Amazon Bedrock y API de Anthropic.

- `OfflineProvider`: respuestas grabadas (data/ai/offline_responses.json). Permite correr y probar
  todo sin credenciales; cada respuesta está marcada con su origen.
- `BedrockProvider`: producción en AWS (los datos no salen de la cuenta). Usa el cliente del SDK
  de Anthropic para Bedrock (API Messages), que acepta `output_config.effort` (ADR-004):
  * `AnthropicBedrockMantle` (endpoint bedrock-mantle) para Haiku/Sonnet/Opus 5.5;
  * `AnthropicBedrock` (endpoint bedrock-runtime) para Fable 5.2 y Mythos 5.2, que según la
    documentación de Anthropic solo se sirven por bedrock-runtime.
- `AnthropicProvider`: alternativa para desarrollo local.
- `BudgetedProvider`: tope de llamadas por ejecución (NIST AI 600-1: costo y avalancha). Al
  superarlo, el pipeline sigue en modo determinista: nada depende de que el modelo responda.

Cada proveedor deja en `last_call` el modelo, el esfuerzo, los tokens y la latencia de la última
llamada; el agente lo copia al ledger (prerrequisito 1 del ADR-004: sin esto no se mide el costo).
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Protocol

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

# Modelos que Anthropic documenta solo en bedrock-runtime (no en bedrock-mantle).
RUNTIME_ONLY_MARKERS = ("fable-5-2", "mythos-5-2")


class ProviderError(RuntimeError):
    pass


class BudgetExceeded(ProviderError):
    pass


class LLMProvider(Protocol):
    name: str
    model_id: str
    last_call: dict[str, Any]

    def complete(
        self,
        *,
        task: str,
        key: str,
        system: str,
        user: str,
        max_tokens: int,
        model: str | None = None,
        effort: str | None = None,
    ) -> dict[str, Any]: ...


def parse_json(text: str) -> dict[str, Any]:
    """Extrae el objeto JSON de la respuesta (tolera bloques ``` alrededor)."""
    match = re.search(r"\{.*\}", text, flags=re.S)
    if not match:
        raise ProviderError("la respuesta no contiene un objeto JSON")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        raise ProviderError(f"JSON inválido en la respuesta: {exc}") from exc


def _describe(exc: Exception) -> str:
    """Error legible: el SDK v2 deja en str(exc) solo "Error code: 400"; el motivo viene en el cuerpo.

    El cuerpo de error de la API (tipo y mensaje) no contiene la API key ni el prompt.
    """
    text = f"{type(exc).__name__}: {exc}"
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error", body)
        detail = err.get("message") if isinstance(err, dict) else None
        kind = err.get("type") if isinstance(err, dict) else None
        if detail:
            text += f" [{kind}] {detail}"
    elif body:
        text += f" {str(body)[:300]}"
    return text


def _usage_record(model: str, effort: str | None, started: float, usage: Any, stop_reason: str | None) -> dict:
    return {
        "model": model,
        "effort": effort or "default",
        "input_tokens": getattr(usage, "input_tokens", None),
        "output_tokens": getattr(usage, "output_tokens", None),
        "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", None),
        "latency_ms": round((time.perf_counter() - started) * 1000),
        "stop_reason": stop_reason,
    }


class OfflineProvider:
    name = "offline"

    def __init__(self, path: Path = DATA_DIR / "ai" / "offline_responses.json") -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        self.model_id = raw.get("_model_id", "offline")
        self._responses: dict[str, Any] = raw["responses"]
        self.last_call: dict[str, Any] = {}

    def complete(
        self,
        *,
        task: str,
        key: str,
        system: str,
        user: str,
        max_tokens: int,
        model: str | None = None,
        effort: str | None = None,
    ) -> dict[str, Any]:
        # Respuestas grabadas: no hay tokens ni latencia reales que medir.
        self.last_call = {"model": self.model_id, "effort": None, "input_tokens": None, "output_tokens": None}
        response = self._responses.get(f"{task}:{key}")
        if response is None:
            raise ProviderError(f"sin respuesta grabada para {task}:{key}")
        return dict(response)


class _MessagesProvider:
    """Base común para clientes con la API Messages del SDK de Anthropic."""

    name = "messages"

    def __init__(self, model_id: str) -> None:
        self.model_id = model_id
        self.last_call: dict[str, Any] = {}

    def _client_for(self, model: str) -> Any:  # pragma: no cover - lo implementa cada proveedor
        raise NotImplementedError

    def complete(
        self,
        *,
        task: str,
        key: str,
        system: str,
        user: str,
        max_tokens: int,
        model: str | None = None,
        effort: str | None = None,
    ) -> dict[str, Any]:
        model = model or self.model_id
        if not model:
            raise ProviderError(f"{self.name}: sin modelo configurado (policy.ai.model o variable de entorno)")
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        # Sin temperature: los modelos 5.x rechazan valores de muestreo no predeterminados (400).
        if effort:
            kwargs["output_config"] = {"effort": effort}
        started = time.perf_counter()
        try:
            message = self._client_for(model).messages.create(**kwargs)
        except Exception as exc:  # errores del SDK/AWS: el pipeline sigue en modo determinista
            self.last_call = {"model": model, "effort": effort or "default",
                              "latency_ms": round((time.perf_counter() - started) * 1000)}  # fmt: skip
            raise ProviderError(_describe(exc)) from exc
        self.last_call = _usage_record(model, effort, started, message.usage, message.stop_reason)
        if message.stop_reason == "refusal":
            raise ProviderError("el modelo rechazó la solicitud (stop_reason=refusal)")
        text = "".join(block.text for block in message.content if getattr(block, "type", "") == "text")
        return parse_json(text)


class BedrockProvider(_MessagesProvider):
    name = "bedrock"

    def __init__(self, model_id: str | None = None, region: str | None = None) -> None:
        from anthropic import AnthropicBedrock, AnthropicBedrockMantle  # pip install -e .[ai]

        super().__init__(model_id or os.environ.get("BEDROCK_MODEL_ID") or "")
        region = region or os.environ.get("AWS_REGION", "us-east-1")
        profile = os.environ.get("AWS_PROFILE")
        self._mantle = AnthropicBedrockMantle(aws_region=region, aws_profile=profile)
        self._runtime = AnthropicBedrock(aws_region=region, aws_profile=profile)

    @staticmethod
    def bedrock_id(model: str) -> str:
        """`claude-sonnet-5-5` → `anthropic.claude-sonnet-5-5` (mantle) o `us.anthropic.…` (runtime).

        La política guarda el nombre canónico del modelo; un ID que ya trae prefijo se respeta.
        """
        if "." in model:
            return model
        return f"us.anthropic.{model}" if any(m in model for m in RUNTIME_ONLY_MARKERS) else f"anthropic.{model}"

    def complete(self, *, model: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return super().complete(model=self.bedrock_id(model or self.model_id) if (model or self.model_id) else None,
                                **kwargs)  # fmt: skip

    def _client_for(self, model: str) -> Any:
        return self._runtime if any(m in model for m in RUNTIME_ONLY_MARKERS) else self._mantle


class AnthropicProvider(_MessagesProvider):
    """API de Anthropic. Local: la key viene de ANTHROPIC_API_KEY (solo en la sesión).
    Nube (Lambda): viene de Secrets Manager (ANTHROPIC_API_KEY_SECRET_ARN) y se pasa directo al
    cliente: nunca se copia a variables de entorno, logs ni al ledger."""

    name = "anthropic"

    def __init__(self, model_id: str | None = None) -> None:
        import anthropic  # pip install -e .[ai]

        api_key = os.environ.get("ANTHROPIC_API_KEY") or self._key_from_secret()
        if not api_key:
            # Falla al crear el proveedor (aviso claro) y no en cada llamada (20 errores silenciosos).
            raise ProviderError("falta ANTHROPIC_API_KEY (local) o ANTHROPIC_API_KEY_SECRET_ARN (nube)")
        super().__init__(model_id or os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5"))
        self._client = anthropic.Anthropic(api_key=api_key, max_retries=2)

    @staticmethod
    def _key_from_secret() -> str | None:
        secret_arn = os.environ.get("ANTHROPIC_API_KEY_SECRET_ARN")
        if not secret_arn:
            return None
        import boto3  # en Lambda viene en el runtime

        try:
            value = boto3.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"]
        except Exception as exc:  # noqa: BLE001 - se informa sin exponer el valor
            raise ProviderError(f"no se pudo leer la API key desde Secrets Manager: {type(exc).__name__}") from exc
        try:  # acepta la key sola o {"api_key": "..."}
            return json.loads(value)["api_key"]
        except (ValueError, KeyError, TypeError):
            return value.strip()

    def _client_for(self, model: str) -> Any:
        return self._client


class BudgetedProvider:
    """Envuelve un proveedor y corta al llegar al máximo de llamadas de la política."""

    def __init__(self, inner: LLMProvider, max_calls: int) -> None:
        self.inner, self.max_calls, self.calls = inner, max_calls, 0
        self.name, self.model_id = inner.name, inner.model_id

    @property
    def last_call(self) -> dict[str, Any]:
        return getattr(self.inner, "last_call", {})

    def complete(self, **kwargs: Any) -> dict[str, Any]:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"tope de {self.max_calls} llamadas por ejecución")
        self.calls += 1
        return self.inner.complete(**kwargs)


class RoutedProvider:
    """Fija modelo y esfuerzo de cada llamada según la tarea (policy.ai: per_task > defecto; ADR-004)."""

    def __init__(self, inner: LLMProvider, ai_policy: Any, override: Any = None) -> None:
        self.inner, self.ai_policy, self.override = inner, ai_policy, override
        self.name, self.model_id = inner.name, inner.model_id

    @property
    def last_call(self) -> dict[str, Any]:
        return getattr(self.inner, "last_call", {})

    @property
    def label(self) -> str:
        """`proveedor:modelo` de la última llamada, para el ledger (AU-12)."""
        return f"{self.name}:{self.last_call.get('model') or self.model_id}"

    def complete(self, *, task: str, **kwargs: Any) -> dict[str, Any]:
        choice = self.ai_policy.choice_for(task, self.override)
        return self.inner.complete(task=task, model=choice.model, effort=choice.effort, **kwargs)


def make_provider(name: str, model_id: str | None = None) -> LLMProvider:
    if name == "offline":
        return OfflineProvider()
    if name == "bedrock":
        return BedrockProvider(model_id)
    if name == "anthropic":
        return AnthropicProvider(model_id)
    raise ProviderError(f"proveedor desconocido: {name}")
