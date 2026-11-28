"""Proveedores de LLM detrás de una sola interfaz: offline, Amazon Bedrock y API de Anthropic.

- `OfflineProvider`: respuestas grabadas (data/ai/offline_responses.json). Permite correr y probar
  todo sin credenciales; cada respuesta está marcada con su origen.
- `BedrockProvider`: producción en AWS (los datos no salen de la cuenta).
- `AnthropicProvider`: alternativa para desarrollo local.
- `BudgetedProvider`: tope de llamadas por ejecución (NIST AI 600-1: costo y avalancha). Al
  superarlo, el pipeline sigue en modo determinista: nada depende de que el modelo responda.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Protocol

DATA_DIR = Path(__file__).resolve().parents[2] / "data"


class ProviderError(RuntimeError):
    pass


class BudgetExceeded(ProviderError):
    pass


class LLMProvider(Protocol):
    name: str
    model_id: str

    def complete(self, *, task: str, key: str, system: str, user: str, max_tokens: int) -> dict[str, Any]: ...


def parse_json(text: str) -> dict[str, Any]:
    """Extrae el objeto JSON de la respuesta (tolera bloques ``` alrededor)."""
    match = re.search(r"\{.*\}", text, flags=re.S)
    if not match:
        raise ProviderError("la respuesta no contiene un objeto JSON")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        raise ProviderError(f"JSON inválido en la respuesta: {exc}") from exc


class OfflineProvider:
    name = "offline"

    def __init__(self, path: Path = DATA_DIR / "ai" / "offline_responses.json") -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        self.model_id = raw.get("_model_id", "offline")
        self._responses: dict[str, Any] = raw["responses"]

    def complete(self, *, task: str, key: str, system: str, user: str, max_tokens: int) -> dict[str, Any]:
        response = self._responses.get(f"{task}:{key}")
        if response is None:
            raise ProviderError(f"sin respuesta grabada para {task}:{key}")
        return dict(response)


class BedrockProvider:
    name = "bedrock"

    def __init__(self, model_id: str | None = None, region: str | None = None) -> None:
        import boto3  # dependencia opcional: pip install -e .[ai]

        self.model_id = model_id or os.environ.get("BEDROCK_MODEL_ID") or ""
        if not self.model_id:
            raise ProviderError("falta BEDROCK_MODEL_ID")
        self._client = boto3.client("bedrock-runtime", region_name=region or os.environ.get("AWS_REGION", "us-east-1"))

    def complete(self, *, task: str, key: str, system: str, user: str, max_tokens: int) -> dict[str, Any]:
        response = self._client.converse(
            modelId=self.model_id,
            system=[{"text": system}],
            messages=[{"role": "user", "content": [{"text": user}]}],
            # Sin temperature: Haiku/Sonnet/Opus 5.5 rechazan valores de muestreo no predeterminados (400).
            inferenceConfig={"maxTokens": max_tokens},
        )
        text = "".join(part.get("text", "") for part in response["output"]["message"]["content"])
        return parse_json(text)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model_id: str | None = None) -> None:
        import anthropic  # dependencia opcional: pip install -e .[ai]

        self.model_id = model_id or os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")
        self._client = anthropic.Anthropic()  # lee ANTHROPIC_API_KEY del entorno

    def complete(self, *, task: str, key: str, system: str, user: str, max_tokens: int) -> dict[str, Any]:
        message = self._client.messages.create(
            model=self.model_id,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        text = "".join(block.text for block in message.content if getattr(block, "type", "") == "text")
        return parse_json(text)


class BudgetedProvider:
    """Envuelve un proveedor y corta al llegar al máximo de llamadas de la política."""

    def __init__(self, inner: LLMProvider, max_calls: int) -> None:
        self.inner, self.max_calls, self.calls = inner, max_calls, 0
        self.name, self.model_id = inner.name, inner.model_id

    def complete(self, **kwargs: Any) -> dict[str, Any]:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"tope de {self.max_calls} llamadas por ejecución")
        self.calls += 1
        return self.inner.complete(**kwargs)


def make_provider(name: str) -> LLMProvider:
    if name == "offline":
        return OfflineProvider()
    if name == "bedrock":
        return BedrockProvider()
    if name == "anthropic":
        return AnthropicProvider()
    raise ProviderError(f"proveedor desconocido: {name}")
