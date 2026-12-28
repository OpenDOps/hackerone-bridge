"""Tests for the detail worker: full fetch, raw archive, every table, the job queue, the 404 and redaction paths."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.h1.client import H1Client
from h1bridge.store import jobs, rawstore, repository
from h1bridge.sync import details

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


def full_report_payload() -> dict[str, Any]:
    return {
        "data": {
            "id": "4242",
            "type": "report",
            "attributes": {
                "title": "Overflow in the settlement aggregate",
                "state": "new",
                "main_state": "open",
                "vulnerability_information": "# Summary\n\nA `uint32` overflows in [settle](https://example.invalid/settle).",
                "created_at": "2026-12-01T00:00:00Z",
                "submitted_at": "2026-12-01T00:00:00Z",
                "triaged_at": None,
                "closed_at": None,
                "disclosed_at": None,
                "last_activity_at": "2026-12-05T00:00:00Z",
                "bounty_awarded_at": None,
                "swag_awarded_at": None,
                "cve_ids": [],
            },
            "relationships": {
                "program": {"data": {"id": "1", "type": "program", "attributes": {"handle": "gonka"}}},
                "weakness": {
                    "data": {
                        "id": "w1",
                        "type": "weakness",
                        "attributes": {"name": "Integer Overflow", "external_id": "cwe-190"},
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
                "summaries": {
                    "data": [
                        {
                            "id": "sum1",
                            "type": "report-summary",
                            "attributes": {
                                "category": "team",
                                "content": "A settlement overflow.",
                                "created_at": "2026-12-07T00:00:00Z",
                                "updated_at": "2026-12-07T00:00:00Z",
                            },
                        }
                    ]
                },
                "attachments": {
                    "data": [
                        {
                            "id": "att1",
                            "type": "attachment",
                            "attributes": {
                                "file_name": "poc.txt",
                                "content_type": "text/plain",
                                "file_size": 42,
                                "expiring_url": "https://example.invalid/poc.txt",
                            },
                        }
                    ]
                },
                "activities": {
                    "data": [
                        {
                            "id": "act1",
                            "type": "activity-comment",
                            "attributes": {
                                "message": "Investigating.",
                                "internal": True,
                                "created_at": "2026-12-03T00:00:00Z",
                                "updated_at": "2026-12-03T00:00:00Z",
                            },
                            "relationships": {
                                "actor": {"data": {"type": "user", "attributes": {"username": "analyst"}}}
                            },
                        },
                        {
                            "id": "act2",
                            "type": "activity-bug-new",
                            "attributes": {
                                "message": "Filed.",
                                "internal": False,
                                "created_at": "2026-12-01T00:00:00Z",
                                "updated_at": "2026-12-01T00:00:00Z",
                            },
                            "relationships": {
                                "actor": {"data": {"type": "user", "attributes": {"username": "reporter"}}}
                            },
                        },
                    ]
                },
            },
        }
    }


def test_fetch_details_stores_report_and_enqueues_jobs(fake_clock: Any, conn, tmp_path: Path) -> None:
    """Test flow:
    1. Serve one full report with two activities, one bounty, one summary and one attachment.
    2. Fetch its details and assert the stats.
    3. Assert the raw archive file exists with the expected timestamp.
    4. Assert the report_body, activity, bounty, summary and attachment rows.
    5. Assert the job queue holds the enrich, index and triage jobs.
    """
    payload = full_report_payload()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    client = make_client(fake_clock, handler)
    raw_store = rawstore.RawStore(tmp_path / "raw")
    queue = jobs.JobQueue(conn, now=lambda: "2026-12-28T00:00:00+00:00")
    stats = details.fetch_details(client, conn, raw_store, queue, ["4242"], now=lambda: "2026-12-28T00:00:00+00:00")
    assert stats == details.DetailsStats(fetched=1, activities=2, attachments=1, jobs_enqueued=3)

    archived = list((tmp_path / "raw" / "report" / "4242").glob("*.json.zst"))
    assert len(archived) == 1
    assert archived[0].name.startswith("2026-12-28T000000Z-")

    body = conn.execute("SELECT * FROM report_body WHERE report_id = '4242'").fetchone()
    assert body is not None
    assert body["vulnerability_information_md"].startswith("# Summary")
    assert "settle" in str(body["text_plain"])
    assert body["body_head_text"] == body["text_plain"]

    activity_ids = [
        str(row["id"]) for row in conn.execute("SELECT id FROM activity WHERE report_id = '4242' ORDER BY id")
    ]
    assert activity_ids == ["act1", "act2"]
    bounty = conn.execute("SELECT amount FROM bounty WHERE id = 'b1'").fetchone()
    assert bounty is not None and bounty["amount"] == "500"
    summary = conn.execute("SELECT content, source FROM summary WHERE id = 'sum1'").fetchone()
    assert summary is not None and summary["content"] == "A settlement overflow."
    attachment = conn.execute("SELECT file_name, expiring_url FROM attachment WHERE id = 'att1'").fetchone()
    assert attachment is not None and attachment["file_name"] == "poc.txt"
    assert attachment["expiring_url"] == "https://example.invalid/poc.txt"

    kinds = {str(row["kind"]) for row in conn.execute("SELECT kind FROM job")}
    assert kinds == {"enrich", "index", "triage"}
    assert queue.counts() == {"pending": 3}


def test_fetch_details_marks_404_reports_missing(fake_clock: Any, conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert a report row that the API will no longer return.
    2. Serve a 404 for it.
    3. Fetch details and assert the missing count and the missing_at stamp.
    """
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO report(id, program_handle, title, state, first_seen_at)"
            " VALUES ('4243', 'gonka', 'gone', 'new', '2026-12-01T00:00:00+00:00')"
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"errors": [{"detail": "not found"}]})

    client = make_client(fake_clock, handler)
    raw_store = rawstore.RawStore(tmp_path / "raw")
    queue = jobs.JobQueue(conn, now=lambda: "2026-12-28T00:00:00+00:00")
    stats = details.fetch_details(client, conn, raw_store, queue, ["4243"], now=lambda: "2026-12-28T00:00:00+00:00")
    assert (stats.missing, stats.fetched) == (1, 0)
    row = conn.execute("SELECT missing_at FROM report WHERE id = '4243'").fetchone()
    assert row is not None and row["missing_at"] == "2026-12-28T00:00:00+00:00"


def test_fetch_details_sets_redacted_at_for_a_redaction_activity(fake_clock: Any, conn, tmp_path: Path) -> None:
    """Test flow:
    1. Serve a report whose activities include a redaction.
    2. Fetch its details.
    3. Assert the redacted count and the redacted_at stamp.
    """
    payload = full_report_payload()
    payload["data"]["relationships"]["activities"]["data"].append(
        {
            "id": "act3",
            "type": "activity-report-redacted",
            "attributes": {
                "message": "Redacted.",
                "internal": True,
                "created_at": "2026-12-08T00:00:00Z",
                "updated_at": "2026-12-08T00:00:00Z",
            },
            "relationships": {"actor": {"data": {"type": "user", "attributes": {"username": "analyst"}}}},
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    client = make_client(fake_clock, handler)
    raw_store = rawstore.RawStore(tmp_path / "raw")
    queue = jobs.JobQueue(conn, now=lambda: "2026-12-28T00:00:00+00:00")
    stats = details.fetch_details(client, conn, raw_store, queue, ["4242"], now=lambda: "2026-12-28T00:00:00+00:00")
    assert stats.redacted == 1
    row = conn.execute("SELECT redacted_at FROM report WHERE id = '4242'").fetchone()
    assert row is not None and row["redacted_at"] == "2026-12-28T00:00:00+00:00"
