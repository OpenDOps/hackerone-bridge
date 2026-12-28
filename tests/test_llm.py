"""Tests for the LLM provider, routing and the token budget."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.config import ConfigError, load_config
from h1bridge.llm import routing
from h1bridge.llm.cost import TokenBudget
from h1bridge.llm.provider import LlmClient, LlmError
from h1bridge.store import repository

LLM_BASE = "https://llm.example/v1"
MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


def make_llm(clock: Any, handler: Callable[[httpx.Request], httpx.Response], **overrides: Any) -> LlmClient:
    transport = httpx.MockTransport(handler)
    defaults: dict[str, Any] = dict(
        base_url=LLM_BASE,
        api_key="key",
        model="test-model",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=LLM_BASE),
    )
    defaults.update(overrides)
    return LlmClient(**defaults)


def completion(content: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            "model": "test-model-returned",
        },
    )


def test_complete_returns_parsed_json_with_usage(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer key"
        return completion('{"verdict": "distinct", "confidence": 0.9}')

    client = make_llm(fake_clock, handler)
    response = client.complete(system="s", user="u", schema={"type": "object"})
    assert response.content == {"verdict": "distinct", "confidence": 0.9}
    assert response.prompt_tokens == 10 and response.completion_tokens == 5
    assert response.model == "test-model-returned"


def test_non_json_content_raises(fake_clock: Any) -> None:
    client = make_llm(fake_clock, lambda request: completion("not json at all"))
    with pytest.raises(LlmError, match="did not parse as JSON"):
        client.complete(system="s", user="u", schema={"type": "object"})


def test_429_waits_for_retry_after(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if not fake_clock.sleeps:
            return httpx.Response(429, headers={"Retry-After": "3"}, json={})
        return completion("{}")

    client = make_llm(fake_clock, handler)
    assert client.complete(system="s", user="u", schema={"type": "object"}).content == {}
    assert fake_clock.sleeps == [3.0]


def test_client_error_raises_without_retry(fake_clock: Any) -> None:
    client = make_llm(fake_clock, lambda request: httpx.Response(400, text="bad request"))
    with pytest.raises(LlmError) as raised:
        client.complete(system="s", user="u", schema={"type": "object"})
    assert raised.value.status == 400


def test_routing_resolves_the_first_defined_model(config_file: Path) -> None:
    config = load_config(config_file)
    assert routing.resolve(config, "summary").name == "deepseek-flash"
    assert routing.resolve(config, "duplicate_judge").name == "glm-5.4"
    assert [model.name for model in routing.chain(config, "summary")] == [
        "deepseek-flash",
        "glm-5.4",
        "local-ollama",
    ]


def test_routing_errors(config_file: Path) -> None:
    config = load_config(config_file)
    with pytest.raises(routing.RoutingError, match="no routing row"):
        routing.resolve(config, "nonexistent")
    empty = config.model_copy(deep=True)
    empty.models = []
    with pytest.raises(routing.RoutingError, match="none of the models"):
        routing.resolve(empty, "summary")


def test_budget_tracks_the_day_and_pauses(tmp_path: Path) -> None:
    conn = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    budget = TokenBudget(conn, daily_budget=100, now=lambda: "2026-12-28T10:00:00+00:00")
    budget.record(task="summary", model="m", ok=True, prompt_tokens=10, completion_tokens=5)
    assert budget.spent_today() == 15
    assert budget.exhausted() is False
    budget.record(task="summary", model="m", ok=True, prompt_tokens=90)
    assert budget.spent_today() == 105
    assert budget.exhausted() is True
    next_day = TokenBudget(conn, daily_budget=100, now=lambda: "2026-12-29T10:00:00+00:00")
    assert next_day.spent_today() == 0
    assert next_day.exhausted() is False
    conn.close()


def test_config_error_still_named(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "absent.toml")
