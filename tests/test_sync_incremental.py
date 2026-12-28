"""Tests for the incremental feed: the watermark, the overlap, the foreign-key skip and the safety nets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.sync import incremental

BASE = "https://api.hackerone.com/v1"
MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


def make_client(clock: Any, handler: Any) -> H1Client:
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


def test_sync_incremental_advances_watermark_and_collects_ids(fake_clock: Any, conn) -> None:
    """Test flow:
    1. Insert a known report and set the activity watermark.
    2. Serve two activity pages; the second carries an activity for an unknown report.
    3. Serve the two safety-net queries, one returning an unknown untriaged report.
    4. Run the incremental sync.
    5. Assert the stored activities, the advanced watermark, and the affected and new report ids.
    """
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO report(id, program_handle, title, state, first_seen_at)"
            " VALUES ('4242', 'gonka', 'tracked', 'new', '2026-12-01T00:00:00+00:00')"
        )
    incremental.set_watermark(conn, "2026-12-28T00:00:00Z", now=lambda: "2026-12-28T00:00:00+00:00")

    page1 = {
        "data": [
            {
                "id": "a1",
                "type": "activity-comment",
                "attributes": {
                    "report_id": "4242",
                    "message": "hi",
                    "internal": False,
                    "created_at": "2026-12-28T00:01:00Z",
                    "updated_at": "2026-12-28T00:01:00Z",
                },
                "relationships": {"actor": {"data": {"type": "user", "attributes": {"username": "analyst"}}}},
            }
        ],
        "links": {"next": f"{BASE}/incremental/activities?page=2"},
    }
    page2 = {
        "data": [
            {
                "id": "a2",
                "type": "activity-comment",
                "attributes": {
                    "report_id": "9999",
                    "message": "unknown",
                    "internal": False,
                    "created_at": "2026-12-28T00:02:00Z",
                    "updated_at": "2026-12-28T00:02:00Z",
                },
                "relationships": {"actor": {"data": {"type": "user", "attributes": {"username": "someone"}}}},
            },
            {
                "id": "a3",
                "type": "activity-comment",
                "attributes": {
                    "report_id": "4242",
                    "message": "bye",
                    "internal": False,
                    "created_at": "2026-12-28T00:03:00Z",
                    "updated_at": "2026-12-28T00:03:00Z",
                },
                "relationships": {"actor": {"data": {"type": "user", "attributes": {"username": "analyst"}}}},
            },
        ],
        "links": {},
    }
    untriaged = {"data": [{"id": "7777", "type": "report", "attributes": {"title": "unknown untriaged"}}], "links": {}}
    recent = {"data": [], "links": {}}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "incremental/activities" in url:
            return httpx.Response(200, json=page2 if "page=2" in url else page1)
        if "triaged_at__null" in url:
            return httpx.Response(200, json=untriaged)
        if "last_activity_at__gt" in url:
            return httpx.Response(200, json=recent)
        return httpx.Response(404, json={"errors": [{"detail": url}]})

    client = make_client(fake_clock, handler)
    stats = incremental.sync_incremental(client, conn, "gonka", now=lambda: "2026-12-28T00:00:00+00:00")

    assert stats.activities == 2
    assert stats.affected_report_ids == ["4242", "7777"]
    assert stats.new_report_ids == ["7777"]
    assert stats.watermark == "2026-12-28T00:03:00Z"
    stored = [str(row["id"]) for row in conn.execute("SELECT id FROM activity ORDER BY id")]
    assert stored == ["a1", "a3"]


def test_sync_incremental_requires_a_full_sync_first(fake_clock: Any, conn) -> None:
    """Test flow:
    1. Run the incremental sync without a watermark.
    2. Assert it raises IncrementalNeedsFullSync.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"errors": [{"detail": "unexpected"}]})

    client = make_client(fake_clock, handler)
    with pytest.raises(incremental.IncrementalNeedsFullSync):
        incremental.sync_incremental(client, conn, "gonka")
