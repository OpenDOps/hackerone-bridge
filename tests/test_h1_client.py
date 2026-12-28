"""Tests for the HackerOne client: pagination, Retry-After, backoff, error parsing, auth header."""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from h1bridge.h1.client import H1Client, H1Error

BASE = "https://api.hackerone.com/v1"


def make_client(clock: Any, handler: Callable[[httpx.Request], httpx.Response], **overrides: Any) -> H1Client:
    transport = httpx.MockTransport(handler)
    defaults: dict[str, Any] = dict(
        base_url=BASE,
        identifier="id",
        token="tok",
        read_per_minute=600,
        write_per_20_seconds=25,
        max_retries=2,
        version="0.1.0",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=BASE),
    )
    defaults.update(overrides)
    return H1Client(**defaults)


def test_pagination_follows_links_next_and_ignores_links_last(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "page=2" in str(request.url):
            return httpx.Response(200, json={"data": [{"id": "3"}], "links": {}})
        return httpx.Response(
            200,
            json={
                "data": [{"id": "1"}, {"id": "2"}],
                "links": {"next": f"{BASE}/reports?page=2", "last": f"{BASE}/reports?page=99"},
            },
        )

    client = make_client(fake_clock, handler)
    ids = [str(item["id"]) for item in client.paginate("/reports", {"page[size]": 100})]
    assert ids == ["1", "2", "3"]


def test_429_waits_for_retry_after(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if not fake_clock.sleeps:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"errors": [{"detail": "slow down"}]})
        return httpx.Response(200, json={"data": {"id": "1"}})

    client = make_client(fake_clock, handler)
    assert client.get("/reports/1") == {"data": {"id": "1"}}
    assert fake_clock.sleeps == [7.0]


def test_5xx_backs_off_exponentially(fake_clock: Any) -> None:
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] <= 2:
            return httpx.Response(502, text="bad gateway")
        return httpx.Response(200, json={"data": {"id": "1"}})

    client = make_client(fake_clock, handler)
    assert client.get("/reports/1") == {"data": {"id": "1"}}
    assert fake_clock.sleeps == [0.5, 1.0]


def test_json_api_error_is_parsed(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = {
            "errors": [
                {
                    "status": 403,
                    "detail": "This API token does not have permission to access the requested resource.",
                }
            ]
        }
        return httpx.Response(403, json=body)

    client = make_client(fake_clock, handler)
    with pytest.raises(H1Error) as raised:
        client.get("/reports/1")
    assert raised.value.status == 403
    assert "does not have permission" in raised.value.detail


def test_basic_auth_header_is_sent(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        expected = "Basic " + base64.b64encode(b"id:tok").decode()
        assert request.headers["Authorization"] == expected
        return httpx.Response(200, json={"data": {}})

    client = make_client(fake_clock, handler)
    client.get("/reports/1")
