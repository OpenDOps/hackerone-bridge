"""Tests for importing a review finding as a HackerOne report."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.audit.log import AuditLog
from h1bridge.h1.client import H1Client
from h1bridge.publish.actions import PublishExecutor
from h1bridge.publish.import_h1 import (
    FindingLinkError,
    ImportFinding,
    import_finding,
    resolve_weakness_id,
)
from h1bridge.store import repository

BASE = "https://api.hackerone.com/v1"

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"

FIXED_NOW = "2026-12-28T00:00:00+00:00"


class RecordingTransport:
    def __init__(self, *, status: int, body: dict[str, Any] | None) -> None:
        self.status = status
        self.body = body
        self.calls: list[tuple[str, str, str, dict[str, Any] | None]] = []

    def h1(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        self.calls.append(("h1", method, endpoint, body))
        return self.status, self.body

    def github(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]:
        self.calls.append(("github", method, endpoint, body))
        return self.status, self.body


@pytest.fixture
def conn(tmp_path: Path):
    connection = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    yield connection
    connection.close()


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "log" / "audit.jsonl", now=lambda: FIXED_NOW)


def make_executor(conn: Any, audit: AuditLog, transport: RecordingTransport) -> PublishExecutor:
    return PublishExecutor(conn, audit, transport=transport, dry_run=True, now=lambda: FIXED_NOW)


def make_finding(**overrides: Any) -> ImportFinding:
    base: dict[str, Any] = {
        "review_run_id": "pr-2495",
        "review_issue_id": "M1",
        "title": "Unbounded settlement counts",
        "summary": "A per-slot bound is missing.",
        "impact": "A host can block later settlements.",
        "severity_rating": "medium",
        "cwe": "CWE-190",
        "where": "inference-chain settlement",
        "flow": "Send many settlements in one epoch.",
        "evidence": "the oracle test proves the overflow",
        "fix": "Add a per-slot bound.",
    }
    base.update(overrides)
    return ImportFinding(**base)


def make_import_client(clock: Any) -> tuple[H1Client, dict[str, Any]]:
    captured: dict[str, Any] = {"attachment_posts": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST" and "attachments" in url:
            captured["attachment_posts"] += 1
            return httpx.Response(201, json={"data": {"id": "att-1"}})
        if "weaknesses" in url:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "w190", "type": "weakness", "attributes": {"external_id": "cwe-190"}},
                        {"id": "w352", "type": "weakness", "attributes": {"external_id": "CWE-352"}},
                    ],
                    "links": {},
                },
            )
        return httpx.Response(404, json={"errors": [{"detail": f"unknown {url}"}]})

    transport = httpx.MockTransport(handler)
    client = H1Client(
        base_url=BASE,
        identifier="id",
        token="tok",
        read_per_minute=600,
        write_per_20_seconds=25,
        version="0.1.0",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=BASE),
    )
    return client, captured


def insert_report(conn: Any, report_id: str) -> None:
    conn.execute(
        "INSERT INTO report(id, program_handle, title, state, first_seen_at)"
        " VALUES (?, 'gonka', 'Imported finding', 'new', ?)",
        (report_id, FIXED_NOW),
    )
    conn.commit()


def test_resolve_weakness_id_matches_case_insensitively(fake_clock: Any) -> None:
    """Test flow:
    1. Resolve a CWE that appears as cwe-190 and one that appears as CWE-352.
    2. Resolve an absent CWE and a None CWE.
    3. Assert the ids match case-insensitively and the misses return None.
    """
    client, _ = make_import_client(fake_clock)
    assert resolve_weakness_id(client, "gonka", "CWE-190") == "w190"
    assert resolve_weakness_id(client, "gonka", "cwe-352") == "w352"
    assert resolve_weakness_id(client, "gonka", "CWE-999") is None
    assert resolve_weakness_id(client, "gonka", None) is None


def test_import_dry_run_uploads_nothing_and_writes_nothing(fake_clock: Any, conn, audit, tmp_path: Path) -> None:
    """Test flow:
    1. Build a finding with an attachment and a transport that would return a report id.
    2. Import without the yes flag.
    3. Assert nothing was uploaded, the transport was not called, the result is a dry-run skip, and nothing was written.
    """
    client, captured = make_import_client(fake_clock)
    transport = RecordingTransport(status=201, body={"data": {"id": "4242"}})
    executor = make_executor(conn, audit, transport)
    attachment = tmp_path / "proof.txt"
    attachment.write_bytes(b"scratch")
    finding = make_finding(attachment_paths=[attachment])
    result = import_finding(
        client,
        "gonka",
        finding,
        conn,
        executor,
        structured_scope_id="s1",
        yes=False,
        now=lambda: FIXED_NOW,
    )
    assert result.executed is False
    assert result.skipped_reason == "dry-run"
    assert result.attachment_ids == []
    assert result.report_id is None
    assert transport.calls == []
    assert captured["attachment_posts"] == 0
    assert conn.execute("SELECT COUNT(*) FROM finding_link").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM publish_action").fetchone()[0] == 0
    assert result.preview is not None
    assert "team_handle" in result.preview
    assert "weakness_id" in result.preview


def test_import_yes_uploads_builds_body_and_inserts_link(fake_clock: Any, conn, audit, tmp_path: Path) -> None:
    """Test flow:
    1. Insert the local report row the finding_link row references.
    2. Import a finding with one attachment and the yes flag.
    3. Assert the attachment was uploaded, the body carried every attribute, the executor ran once, and the link exists.
    """
    client, captured = make_import_client(fake_clock)
    transport = RecordingTransport(status=201, body={"data": {"id": "4242"}})
    executor = make_executor(conn, audit, transport)
    insert_report(conn, "4242")
    attachment = tmp_path / "proof.txt"
    attachment.write_bytes(b"scratch")
    finding = make_finding(attachment_paths=[attachment])
    result = import_finding(
        client,
        "gonka",
        finding,
        conn,
        executor,
        structured_scope_id="s1",
        yes=True,
        now=lambda: FIXED_NOW,
    )
    assert result.executed is True
    assert result.report_id == "4242"
    assert result.attachment_ids == ["att-1"]
    assert captured["attachment_posts"] == 1

    assert len(transport.calls) == 1
    target, method, endpoint, body = transport.calls[0]
    assert (target, method, endpoint) == ("h1", "POST", "/reports")
    attributes = body["data"]["attributes"]
    assert attributes["team_handle"] == "gonka"
    assert attributes["title"] == finding.title
    assert attributes["impact"] == finding.impact
    assert attributes["severity_rating"] == "medium"
    assert attributes["weakness_id"] == "w190"
    assert attributes["structured_scope_id"] == "s1"
    assert attributes["source"] == "hackerone-bridge/review:pr-2495"
    assert attributes["attachment_ids"] == ["att-1"]
    markdown = attributes["vulnerability_information"]
    for heading in ("## Summary", "## Where", "## Flow", "## Evidence", "## Fix"):
        assert heading in markdown

    row = conn.execute("SELECT * FROM finding_link").fetchone()
    assert row is not None
    assert row["review_run_id"] == "pr-2495"
    assert row["review_issue_id"] == "M1"
    assert row["h1_report_id"] == "4242"
    assert row["link_type"] == "imported"
    assert row["created_at"] == FIXED_NOW


def test_import_yes_without_local_report_raises_finding_link_error(fake_clock: Any, conn, audit) -> None:
    """Test flow:
    1. Import a finding with the yes flag while no local report row exists.
    2. Assert the write still happened but the link insert raised FindingLinkError and wrote no link.
    """
    client, _ = make_import_client(fake_clock)
    transport = RecordingTransport(status=201, body={"data": {"id": "4242"}})
    executor = make_executor(conn, audit, transport)
    finding = make_finding()
    with pytest.raises(FindingLinkError, match="no local report row"):
        import_finding(
            client,
            "gonka",
            finding,
            conn,
            executor,
            structured_scope_id=None,
            yes=True,
            now=lambda: FIXED_NOW,
        )
    assert len(transport.calls) == 1
    assert conn.execute("SELECT COUNT(*) FROM finding_link").fetchone()[0] == 0


def test_import_omits_weakness_and_scope_keys_when_absent(fake_clock: Any, conn, audit) -> None:
    """Test flow:
    1. Insert the local report row.
    2. Import a finding with no CWE and no structured scope.
    3. Assert the body omits both keys and the import executed.
    """
    client, _ = make_import_client(fake_clock)
    transport = RecordingTransport(status=201, body={"data": {"id": "4242"}})
    executor = make_executor(conn, audit, transport)
    insert_report(conn, "4242")
    finding = make_finding(cwe=None)
    result = import_finding(
        client,
        "gonka",
        finding,
        conn,
        executor,
        structured_scope_id=None,
        yes=True,
        now=lambda: FIXED_NOW,
    )
    attributes = transport.calls[0][3]["data"]["attributes"]
    assert "weakness_id" not in attributes
    assert "structured_scope_id" not in attributes
    assert result.executed is True
