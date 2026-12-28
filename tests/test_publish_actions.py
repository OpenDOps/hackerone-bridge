"""Tests for the idempotent write path: dry run, yes, replay, transport errors and hashing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from h1bridge.audit.log import AuditLog
from h1bridge.publish.actions import (
    PlannedAction,
    PublishExecutor,
    request_hash,
)
from h1bridge.store import repository

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"

FIXED_NOW = "2026-12-28T00:00:00+00:00"


class RecordingTransport:
    def __init__(
        self,
        *,
        status: int = 201,
        body: dict[str, Any] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.status = status
        self.body = body
        self.error = error
        self.calls: list[tuple[str, str, str, dict[str, Any] | None]] = []

    def h1(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict | None]:
        self.calls.append(("h1", method, endpoint, body))
        if self.error is not None:
            raise self.error
        return self.status, self.body

    def github(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict | None]:
        self.calls.append(("github", method, endpoint, body))
        if self.error is not None:
            raise self.error
        return self.status, self.body


@pytest.fixture
def conn(tmp_path: Path):
    connection = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    yield connection
    connection.close()


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "log" / "audit.jsonl", now=lambda: FIXED_NOW)


def make_action(**overrides: Any) -> PlannedAction:
    base: dict[str, Any] = {
        "step": "draft-advisory",
        "target": "github",
        "method": "POST",
        "endpoint": "/repos/gonka-ai/gonka/security-advisories",
        "body": {
            "summary": "[H1 #42] Title",
            "description": "## Impact\nA host can block later settlements.",
            "severity": "high",
            "vulnerabilities": [{"package": {"ecosystem": "other", "name": "gonka"}}],
        },
        "response_id_path": "ghsa_id",
    }
    base.update(overrides)
    return PlannedAction(**base)


def make_executor(conn, audit: AuditLog, transport: RecordingTransport) -> PublishExecutor:
    return PublishExecutor(
        conn,
        audit,
        transport=transport,
        dry_run=True,
        now=lambda: FIXED_NOW,
    )


def test_dry_run_records_nothing_and_redacts_secrets(conn, audit) -> None:
    """Test flow:
    1. Build an action whose body holds a token and a password.
    2. Execute it without the yes flag.
    3. Assert the transport was not called and the database and audit log are empty.
    4. Assert the preview names the endpoint and masks both secrets.
    """
    transport = RecordingTransport(status=201, body={"ghsa_id": "GHSA-xxxx-xxxx-xxxx"})
    action = make_action(
        body={
            "summary": "[H1 #42] Title",
            "authorization": "Bearer ghp_secret",
            "credentials": {"api_token": "abc123", "password": "hunter2"},
        }
    )
    result = make_executor(conn, audit, transport).execute(action, yes=False)
    assert transport.calls == []
    assert conn.execute("SELECT COUNT(*) FROM publish_action").fetchone()[0] == 0
    assert audit.tail() == []
    assert result.executed is False
    assert result.skipped_reason == "dry-run"
    assert action.endpoint in (result.preview or "")
    assert "[REDACTED]" in (result.preview or "")
    assert "ghp_secret" not in (result.preview or "")
    assert "hunter2" not in (result.preview or "")


def test_yes_executes_once_and_records_action_and_audit(conn, audit) -> None:
    """Test flow:
    1. Build a draft-advisory action for GitHub with a secret in the body.
    2. Execute it with the yes flag against a transport returning 201 and a ghsa id.
    3. Assert the transport was called once with the target, method and endpoint.
    4. Assert the publish_action row holds the step, target, status, response id and a redacted request body.
    5. Assert the audit log gained one publish event with the request hash and status.
    """
    transport = RecordingTransport(status=201, body={"ghsa_id": "GHSA-xxxx-xxxx-xxxx"})
    action = make_action(body={"summary": "[H1 #42] Title", "api_token": "abc123"})
    result = make_executor(conn, audit, transport).execute(action, yes=True)
    assert len(transport.calls) == 1
    assert transport.calls[0] == ("github", "POST", action.endpoint, action.body)
    assert result.executed is True and result.skipped_reason is None
    assert result.response_status == 201
    assert result.response_id == "GHSA-xxxx-xxxx-xxxx"

    row = conn.execute("SELECT * FROM publish_action").fetchone()
    assert row is not None
    assert row["step"] == "draft-advisory" and row["target"] == "github"
    assert row["endpoint"] == action.endpoint
    assert row["request_hash"] == result.request_hash
    assert row["response_status"] == 201 and row["response_id"] == "GHSA-xxxx-xxxx-xxxx"
    assert row["succeeded"] == 1
    assert "abc123" not in str(row["request_json"])
    assert "[REDACTED]" in str(row["request_json"])

    events = audit.tail()
    assert len(events) == 1
    assert events[0]["action"] == "publish draft-advisory"
    assert events[0]["target"] == action.endpoint
    assert events[0]["request_hash"] == result.request_hash
    assert events[0]["status"] == "201"


def test_repeat_is_skipped_as_already_applied(conn, audit) -> None:
    """Test flow:
    1. Execute an action with the yes flag once.
    2. Execute the identical action again.
    3. Assert the second result is a skip, the transport was still called once and one row remains.
    """
    transport = RecordingTransport(status=201, body={"ghsa_id": "GHSA-xxxx-xxxx-xxxx"})
    action = make_action()
    executor = make_executor(conn, audit, transport)
    first = executor.execute(action, yes=True)
    second = executor.execute(action, yes=True)
    assert first.executed is True
    assert second.executed is False and second.skipped_reason == "already applied"
    assert len(transport.calls) == 1
    assert conn.execute("SELECT COUNT(*) FROM publish_action").fetchone()[0] == 1


def test_transport_error_records_a_failed_row_and_raises(conn, audit) -> None:
    """Test flow:
    1. Build a transport that raises.
    2. Execute with the yes flag and assert the exception propagates.
    3. Assert one publish_action row was recorded as failed with no response status.
    4. Assert the audit log gained one event with the error status.
    """
    transport = RecordingTransport(error=RuntimeError("boom"))
    executor = make_executor(conn, audit, transport)
    with pytest.raises(RuntimeError, match="boom"):
        executor.execute(make_action(), yes=True)
    row = conn.execute("SELECT * FROM publish_action").fetchone()
    assert row is not None
    assert row["succeeded"] == 0 and row["response_status"] is None
    events = audit.tail()
    assert len(events) == 1 and events[0]["status"] == "error"


def test_distinct_bodies_hash_differently_and_both_execute(conn, audit) -> None:
    """Test flow:
    1. Build two actions that share an endpoint but differ in body.
    2. Assert their request hashes differ.
    3. Execute both with the yes flag and assert both ran and two rows were recorded.
    """
    transport = RecordingTransport(status=201, body={"ghsa_id": "GHSA-xxxx-xxxx-xxxx"})
    endpoint = "/repos/gonka-ai/gonka/security-advisories"
    first = make_action(endpoint=endpoint, body={"summary": "first"})
    second = make_action(endpoint=endpoint, body={"summary": "second"})
    assert request_hash(endpoint, first.body) != request_hash(endpoint, second.body)
    executor = make_executor(conn, audit, transport)
    assert executor.execute(first, yes=True).executed is True
    assert executor.execute(second, yes=True).executed is True
    assert len(transport.calls) == 2
    assert conn.execute("SELECT COUNT(*) FROM publish_action").fetchone()[0] == 2


def test_request_hash_is_canonical_over_key_order() -> None:
    """Test flow:
    1. Hash one body and the same body with its keys reordered.
    2. Assert the hashes match, and that a missing body hashes differently.
    """
    endpoint = "/v1/reports/42/activities"
    assert request_hash(endpoint, {"a": 1, "b": 2}) == request_hash(endpoint, {"b": 2, "a": 1})
    assert request_hash(endpoint, None) != request_hash(endpoint, {"a": 1})


def test_h1_target_dispatches_to_the_h1_transport_and_extracts_data_id(conn, audit) -> None:
    """Test flow:
    1. Build an action targeting HackerOne with a data.id response path.
    2. Execute with the yes flag.
    3. Assert the h1 transport method was called and the response id was extracted from data.id.
    """
    transport = RecordingTransport(status=200, body={"data": {"id": "4242"}})
    action = make_action(
        target="h1",
        method="POST",
        endpoint="/v1/reports/42/activities",
        response_id_path="data.id",
        body={"data": {"type": "activity-comment", "attributes": {"message": "hi", "internal": False}}},
    )
    result = make_executor(conn, audit, transport).execute(action, yes=True)
    assert transport.calls[0][0] == "h1"
    assert result.response_id == "4242"
