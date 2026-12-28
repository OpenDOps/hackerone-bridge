"""The OpenAI-compatible chat client with JSON-schema responses (docs/design.md §6.2, task classes of the routing rows).

Temperature and retries come from the configuration; the clock and sleeper are injectable so tests
never sleep. Every answer must parse as a JSON object or ``LlmError`` is raised — the caller then
validates it against the pydantic model of its task.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import httpx


class LlmError(Exception):
    """A chat call failed or its content did not parse as JSON."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"LLM call failed ({status}): {detail}")
        self.status = status
        self.detail = detail


@dataclass
class LlmResponse:
    content: dict[str, Any]
    model: str
    prompt_tokens: int | None
    completion_tokens: int | None
    latency_ms: int


def _strict_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """A copy of the schema that satisfies the providers' strict JSON-schema mode: every property is required."""
    strict = dict(schema)
    properties = strict.get("properties", {})
    if properties:
        existing = strict.get("required", [])
        if isinstance(existing, list):
            strict["required"] = list(dict.fromkeys([*existing, *properties]))
    return strict


class LlmClient:
    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        schema_mode: Literal["json_schema", "json_object"] = "json_schema",
        timeout_seconds: float = 120.0,
        max_retries: int = 3,
        version: str = "0",
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.model = model
        self.schema_mode = schema_mode
        self.max_retries = max_retries
        self._sleeper = sleeper
        self._clock = clock
        if http_client is not None:
            http_client.headers["Authorization"] = f"Bearer {api_key}"
            http_client.headers["User-Agent"] = f"hackerone-bridge/{version}"
            self._http = http_client
        else:
            self._http = httpx.Client(
                base_url=base_url,
                headers={"Authorization": f"Bearer {api_key}", "User-Agent": f"hackerone-bridge/{version}"},
                timeout=timeout_seconds,
            )

    def close(self) -> None:
        self._http.close()

    def complete(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
        temperature: float = 0.0,
    ) -> LlmResponse:
        response_format: dict[str, Any] = (
            {
                "type": "json_schema",
                "json_schema": {
                    "name": str(schema.get("title", "response")),
                    "strict": True,
                    "schema": _strict_schema(schema),
                },
            }
            if self.schema_mode == "json_schema"
            else {"type": "json_object"}
        )
        body: dict[str, Any] = {
            "model": self.model,
            "temperature": temperature,
            "response_format": response_format,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        started = self._clock()
        payload = self._post(body)
        latency_ms = int((self._clock() - started) * 1000)
        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as error:
            raise LlmError(0, f"unexpected completion shape: {error}") from None
        try:
            parsed = json.loads(content)
        except (json.JSONDecodeError, TypeError) as error:
            raise LlmError(0, f"the model answer did not parse as JSON: {error}") from None
        if not isinstance(parsed, dict):
            raise LlmError(0, "the model answer is not a JSON object")
        usage = payload.get("usage", {}) or {}
        return LlmResponse(
            content=parsed,
            model=str(payload.get("model", self.model)),
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            latency_ms=latency_ms,
        )

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        last_error: LlmError | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = self._http.post("/chat/completions", json=body)
            except httpx.HTTPError as error:
                self._sleeper(min(30.0, 0.5 * 2**attempt))
                last_error = LlmError(0, f"transport error: {type(error).__name__}")
                continue
            if response.status_code == 429:
                wait = float(response.headers.get("Retry-After", "1"))
                self._sleeper(wait)
                last_error = LlmError(429, f"rate limited; waited {wait}s")
                continue
            if response.status_code >= 500:
                self._sleeper(min(30.0, 0.5 * 2**attempt))
                last_error = LlmError(response.status_code, "server error")
                continue
            if response.status_code >= 400:
                raise LlmError(response.status_code, response.text[:200])
            payload: dict[str, Any] = response.json()
            return payload
        raise last_error if last_error else LlmError(0, "request failed")
