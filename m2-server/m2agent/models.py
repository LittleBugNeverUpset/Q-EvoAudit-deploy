"""Model adapters for local inference servers.

The runner only needs `info: ModelInfo` and `generate(messages) -> str`.
Three backends are provided:

* `OpenAICompatModel` — vLLM / llama.cpp server / any OpenAI-compatible endpoint
  (`POST {base_url}/chat/completions`).
* `OllamaModel` — `POST {base_url}/api/chat` with `format="json"`.
* `DeepSeekModel` — hosted DeepSeek API (`POST {base_url}/chat/completions`),
  reading `DEEPSEEK_API_KEY` from the environment. Prompts sent to this backend
  leave the local machine; use it only with public/synthetic data or explicit
  authorization.

The OpenAI-compatible and Ollama adapters keep traffic wherever their configured
base URL points; they send nothing to a hosted API unless you point `--base-url`
at one yourself.
"""

from __future__ import annotations

import json
import os
from typing import Optional

from .schemas import ModelInfo

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["tool", "final"]},
        "tool": {"type": "string"},
        "args": {"type": "object"},
        "primitive": {"type": ["string", "null"]},
        "mode": {"type": ["string", "null"]},
        "curve": {"type": ["string", "null"]},
        "key_size": {"type": ["integer", "null"]},
        "usage": {"type": ["string", "null"]},
        "confidence": {"type": ["number", "null"]},
        "resolution": {"type": ["string", "null"]},
        "abstain_reason": {"type": ["string", "null"]},
        "evidence_file_line": {"type": ["string", "null"]},
        "evidence_quote": {"type": ["string", "null"]},
    },
    "required": ["action"],
}


class ModelError(RuntimeError):
    pass


def _model_info(name: str, backend: str, *, model_hash: Optional[str], quant: Optional[str]) -> ModelInfo:
    return ModelInfo(
        name=name,
        hash=model_hash or os.environ.get("MODEL_HASH") or "unknown",
        quant=quant or os.environ.get("MODEL_QUANT") or "unknown",
        backend=backend,
        backend_version=os.environ.get("BACKEND_VERSION") or "unknown",
    )


class DummyModel:
    """Scripted model for harness tests; returns canned responses in order."""

    def __init__(self, responses: list[str], info: Optional[ModelInfo] = None) -> None:
        self.responses = list(responses)
        self.index = 0
        self.info = info or _model_info("dummy", "scripted", model_hash="sha256:dummy", quant="none")

    def generate(self, messages: list[dict[str, str]]) -> str:
        if self.index >= len(self.responses):
            raise RuntimeError("DummyModel ran out of scripted responses")
        response = self.responses[self.index]
        self.index += 1
        return response


class OpenAICompatModel:
    """vLLM / OpenAI-compatible chat completions."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str = "EMPTY",
        temperature: float = 0.0,
        max_tokens: int = 2048,
        timeout: int = 180,
        json_mode: str = "schema",  # schema | object | none
        format_schema: Optional[dict] = None,
        model_hash: Optional[str] = None,
        quant: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.json_mode = json_mode
        self.format_schema = format_schema
        self.info = _model_info(model, "openai-compat", model_hash=model_hash, quant=quant)

    def _body(self, messages: list[dict[str, str]]) -> dict:
        body: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if self.json_mode == "schema":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "m2_output",
                                "schema": self.format_schema or OUTPUT_SCHEMA,
                                "strict": False},
            }
        elif self.json_mode == "object":
            body["response_format"] = {"type": "json_object"}
        return body

    def generate(self, messages: list[dict[str, str]]) -> str:
        import requests

        url = f"{self.base_url}/chat/completions"
        headers = {"Authorization": f"Bearer {self.api_key}"}
        response = requests.post(
            url, json=self._body(messages), headers=headers, timeout=self.timeout
        )
        # Some servers reject json_schema; fall back to json_object once.
        if response.status_code == 400 and self.json_mode == "schema":
            self.json_mode = "object"
            response = requests.post(
                url, json=self._body(messages), headers=headers, timeout=self.timeout
            )
        if response.status_code >= 400:
            raise ModelError(f"{response.status_code} from {url}: {response.text[:500]}")
        try:
            return response.json()["choices"][0]["message"]["content"]
        except (KeyError, IndexError, ValueError) as exc:
            raise ModelError(f"unexpected response shape from {url}: {exc}") from exc


class DeepSeekModel:
    """DeepSeek API backend using its OpenAI-compatible chat endpoint.

    The API key is read from ``DEEPSEEK_API_KEY`` unless passed explicitly and
    is never included in metadata or logs. DeepSeek supports JSON object output
    and optional thinking/reasoning controls.
    """

    def __init__(
        self,
        base_url: str = "https://api.deepseek.com",
        model: str = "deepseek-v4-pro",
        *,
        api_key: Optional[str] = None,
        temperature: float = 0.0,
        max_tokens: int = 4096,
        timeout: int = 180,
        thinking: Optional[str] = None,
        reasoning_effort: Optional[str] = None,
        model_hash: Optional[str] = None,
    ) -> None:
        key = api_key or os.environ.get("DEEPSEEK_API_KEY")
        if not key:
            raise ModelError("DEEPSEEK_API_KEY is not set")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.thinking = (
            thinking if thinking is not None
            else os.environ.get("DEEPSEEK_THINKING", "enabled")
        ).strip().lower()
        self.reasoning_effort = (
            reasoning_effort if reasoning_effort is not None
            else os.environ.get("DEEPSEEK_REASONING_EFFORT", "high")
        ).strip().lower()
        self.info = _model_info(
            model, "deepseek",
            model_hash=model_hash or f"deepseek-api:{model}", quant="api",
        )

    def _body(self, messages: list[dict[str, str]]) -> dict:
        body: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
            "response_format": {"type": "json_object"},
        }
        if self.thinking and self.thinking not in {"none", "off", "disabled"}:
            body["thinking"] = {"type": self.thinking}
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        return body

    def generate(self, messages: list[dict[str, str]]) -> str:
        import urllib.error
        import urllib.request

        url = f"{self.base_url}/chat/completions"
        payload = json.dumps(self._body(messages), ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise ModelError(f"{exc.code} from {url}: {detail}") from exc
        except Exception as exc:
            raise ModelError(f"request to {url} failed: {exc}") from exc
        try:
            choice = data["choices"][0]
            message = choice["message"]
            content = message["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ModelError(f"unexpected response shape from {url}: {exc}") from exc
        if not isinstance(content, str) or not content.strip():
            reasoning = message.get("reasoning_content") or ""
            raise ModelError(
                f"empty content from {url}: finish_reason={choice.get('finish_reason')!r}, "
                f"reasoning_chars={len(reasoning)}, message_keys={sorted(message)}"
            )
        return content


class OllamaModel:
    """Ollama `/api/chat` with JSON mode."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "qwen2.5-coder:7b",
        *,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        num_ctx: int = 8192,
        format_schema: Optional[dict] = None,
        think: Optional[bool] = None,
        seed: Optional[int] = None,
        timeout: int = 180,
        model_hash: Optional[str] = None,
        quant: Optional[str] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.num_ctx = num_ctx
        self.format_schema = format_schema
        self.think = think
        self.seed = seed
        self.timeout = timeout
        self.info = _model_info(model, "ollama", model_hash=model_hash, quant=quant)
        self.last_meta: dict[str, object] = {}
        if model_hash is None:
            # Ask the local Ollama daemon for the model digest; best effort.
            try:
                import requests

                tags = requests.get(f"{self.base_url}/api/tags", timeout=5).json()
                for item in tags.get("models", []):
                    names = {item.get("name"), item.get("model")}
                    if model in names and item.get("digest"):
                        self.info.hash = item["digest"]
                        break
            except Exception:
                pass

    def generate(self, messages: list[dict[str, str]]) -> str:
        import requests

        url = f"{self.base_url}/api/chat"
        options = {
            "temperature": self.temperature,
            "num_predict": self.max_tokens,
            "num_ctx": self.num_ctx,
        }
        if self.seed is not None:
            options["seed"] = int(self.seed)
        body = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": self.format_schema or "json",
            "options": options,
        }
        if self.think is not None:
            body["think"] = self.think
        response = requests.post(url, json=body, timeout=self.timeout)
        if response.status_code >= 400:
            raise ModelError(f"{response.status_code} from {url}: {response.text[:500]}")
        try:
            data = response.json()
            message = data["message"]
            content = message["content"]
        except (KeyError, ValueError) as exc:
            raise ModelError(f"unexpected response shape from {url}: {exc}") from exc
        self.last_meta = {
            "done_reason": data.get("done_reason"),
            "prompt_eval_count": data.get("prompt_eval_count"),
            "eval_count": data.get("eval_count"),
            "content_chars": len(str(content or "")),
            "has_thinking": bool(message.get("thinking")),
        }
        return content
