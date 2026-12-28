"""Tests for the scopes, weaknesses and program sync."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.sync import scopes as scopes_sync

BASE = "https://api.hackerone.com/v1"

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


def make_client(clock: Any, handler: Callable[[httpx.Request], httpx.Response]) -> H1Client:
    transport = httpx.MockTransport(handler)
    return H1Client(
        base_url=BASE,
        identifier="id",
        token="tok",
        read_per_minute=600,
        version="0.1.0",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=BASE),
    )


@pytest.fixture
def conn(tmp_path: Path):
    connection = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    yield connection
    connection.close()


def test_sync_scopes_upserts_program_scopes_and_weaknesses(fake_clock: Any, conn, config_file: Path) -> None:
    scopes_page = {
        "data": [
            {
                "id": "s1",
                "type": "structured-scope",
                "attributes": {
                    "asset_identifier": "github.com/gonka-ai/gonka",
                    "asset_type": "SOURCE_CODE",
                    "eligible_for_bounty": True,
                    "eligible_for_submission": True,
                    "max_severity": "critical",
                    "instruction": "Protocol and chain-level issues only",
                    "reference": "R1",
                },
            },
            {
                "id": "s2",
                "type": "structured-scope",
                "attributes": {
                    "asset_identifier": "*.gonka.ai",
                    "asset_type": "WILDCARD",
                    "eligible_for_bounty": False,
                    "eligible_for_submission": True,
                    "max_severity": "high",
                },
            },
        ],
        "links": {},
    }
    weaknesses_page = {
        "data": [
            {
                "id": "w1",
                "type": "weakness",
                "attributes": {
                    "name": "Improper Input Validation",
                    "description": "Validation is missing",
                    "external_id": "cwe-20",
                },
            }
        ],
        "links": {},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/programs/gonka"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "id": "1",
                        "type": "program",
                        "attributes": {"handle": "gonka", "name": "Gonka", "custom_field_attributes": []},
                    }
                },
            )
        if "structured_scopes" in url:
            return httpx.Response(200, json=scopes_page)
        if "weaknesses" in url:
            return httpx.Response(200, json=weaknesses_page)
        return httpx.Response(404, json={"errors": [{"detail": f"unknown {url}"}]})

    client = make_client(fake_clock, handler)
    stats = scopes_sync.sync_all(client, conn, "gonka", now=lambda: "2026-12-28T00:00:00+00:00")
    assert stats == scopes_sync.ScopesSyncStats(programs=1, scopes=2, weaknesses=1)
    scope_rows = conn.execute("SELECT asset_identifier, max_severity FROM structured_scope ORDER BY id").fetchall()
    assert [str(row["asset_identifier"]) for row in scope_rows] == ["github.com/gonka-ai/gonka", "*.gonka.ai"]
    weakness = conn.execute("SELECT external_id FROM weakness WHERE id = 'w1'").fetchone()
    assert weakness is not None and weakness["external_id"] == "cwe-20"
    watermark = conn.execute("SELECT value FROM sync_state WHERE key = 'scopes_synced_at'").fetchone()
    assert watermark is not None and watermark["value"] == "2026-12-28T00:00:00+00:00"
