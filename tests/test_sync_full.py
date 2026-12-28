"""Tests for the full report listing sync: upserts, inline relationships and change detection."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.sync import full as full_sync

BASE = "https://api.hackerone.com/v1"

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


def make_client(clock: Any, pages: list[dict[str, Any]]) -> H1Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if "page=2" in str(request.url):
            return httpx.Response(200, json=pages[1])
        return httpx.Response(
            200,
            json={**pages[0], "links": {"next": f"{BASE}/reports?filter[program][]=gonka&page=2"}},
        )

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


def sample_pages() -> list[dict[str, Any]]:
    rich_report = {
        "id": "4242",
        "type": "report",
        "attributes": {
            "title": "Overflow in the settlement aggregate",
            "state": "triaged",
            "created_at": "2026-12-01T00:00:00Z",
            "submitted_at": "2026-12-01T00:00:00Z",
            "triaged_at": "2026-12-02T00:00:00Z",
            "closed_at": None,
            "disclosed_at": None,
            "last_activity_at": "2026-12-05T00:00:00Z",
            "bounty_awarded_at": "2026-12-06T00:00:00Z",
            "swag_awarded_at": None,
            "cve_ids": [],
            "source": None,
            "issue_tracker_reference_id": None,
            "issue_tracker_reference_url": None,
            "original_report_id": None,
        },
        "relationships": {
            "program": {"data": {"id": "1", "type": "program", "attributes": {"handle": "gonka"}}},
            "weakness": {
                "data": {
                    "id": "w1",
                    "type": "weakness",
                    "attributes": {"name": "Integer Overflow", "description": "Overflow", "external_id": "cwe-190"},
                }
            },
            "structured_scope": {
                "data": {
                    "id": "s1",
                    "type": "structured-scope",
                    "attributes": {
                        "asset_identifier": "github.com/gonka-ai/gonka",
                        "asset_type": "SOURCE_CODE",
                        "eligible_for_bounty": True,
                        "eligible_for_submission": True,
                        "max_severity": "critical",
                    },
                }
            },
            "severity": {
                "data": {
                    "id": "sev1",
                    "type": "severity",
                    "attributes": {"rating": "high", "author_type": "Team", "score": 7.5},
                }
            },
            "bounties": {
                "data": [
                    {
                        "id": "b1",
                        "type": "bounty",
                        "attributes": {"amount": "500", "bonus_amount": "50", "created_at": "2026-12-06T00:00:00Z"},
                    }
                ]
            },
        },
    }
    plain_report = {
        "id": "4243",
        "type": "report",
        "attributes": {"title": "Small typo in the docs", "state": "informative", "created_at": "2026-12-03T00:00:00Z"},
        "relationships": {"program": {"data": {"id": "1", "type": "program", "attributes": {"handle": "gonka"}}}},
    }
    return [
        {"data": [rich_report, plain_report], "links": {}},
        {"data": [{**plain_report, "id": "4244"}], "links": {}},
    ]


def test_full_sync_upserts_summaries_and_inline_relationships(fake_clock: Any, conn) -> None:
    client = make_client(fake_clock, sample_pages())
    stats = full_sync.sync_full(client, conn, "gonka", now=lambda: "2026-12-28T00:00:00+00:00")
    assert (stats.fetched, stats.upserted, stats.new) == (3, 3, 3)

    row = conn.execute("SELECT * FROM report WHERE id = '4242'").fetchone()
    assert row is not None
    assert row["title"] == "Overflow in the settlement aggregate"
    assert row["state"] == "triaged" and row["severity_rating"] == "high"
    assert row["weakness_id"] == "w1" and row["scope_id"] == "s1"
    assert row["first_seen_at"] == row["last_synced_at"] == "2026-12-28T00:00:00+00:00"
    bounty = conn.execute("SELECT amount, bonus_amount FROM bounty WHERE id = 'b1'").fetchone()
    assert bounty is not None and bounty["amount"] == "500"
    scope = conn.execute("SELECT asset_identifier FROM structured_scope WHERE id = 's1'").fetchone()
    assert scope is not None and scope["asset_identifier"] == "github.com/gonka-ai/gonka"
    weakness = conn.execute("SELECT external_id FROM weakness WHERE id = 'w1'").fetchone()
    assert weakness is not None and weakness["external_id"] == "cwe-190"
    watermark = conn.execute("SELECT value FROM sync_state WHERE key = 'reports_full_done_at'").fetchone()
    assert watermark is not None


def test_second_sync_of_the_same_payload_changes_nothing(fake_clock: Any, conn) -> None:
    client = make_client(fake_clock, sample_pages())
    full_sync.sync_full(client, conn, "gonka", now=lambda: "2026-12-28T00:00:00+00:00")
    second = full_sync.sync_full(client, conn, "gonka", now=lambda: "2026-12-28T01:00:00+00:00")
    assert (second.fetched, second.upserted, second.new, second.changed) == (3, 3, 0, 0)
    row = conn.execute("SELECT first_seen_at, last_synced_at FROM report WHERE id = '4242'").fetchone()
    assert row is not None
    assert row["first_seen_at"] == "2026-12-28T00:00:00+00:00"
    assert row["last_synced_at"] == "2026-12-28T01:00:00+00:00"


def test_a_changed_title_counts_as_changed(fake_clock: Any, conn) -> None:
    pages = sample_pages()
    client = make_client(fake_clock, pages)
    full_sync.sync_full(client, conn, "gonka", now=lambda: "2026-12-28T00:00:00+00:00")
    pages[0]["data"][0]["attributes"]["title"] = "Overflow in the settlement aggregate (renamed)"
    client = make_client(fake_clock, pages)
    stats = full_sync.sync_full(client, conn, "gonka", now=lambda: "2026-12-28T02:00:00+00:00")
    assert stats.changed == 1
    row = conn.execute("SELECT title FROM report WHERE id = '4242'").fetchone()
    assert row is not None and row["title"].endswith("(renamed)")
