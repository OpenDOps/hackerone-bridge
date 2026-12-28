"""The idempotent write path to HackerOne and GitHub (docs/publishing.md §7).

Every external write goes through ``PublishExecutor.execute``: dry run by default, a request hash as
the idempotency key, one ``publish_action`` row and one ``audit_log`` event per sent request, and a
``Redactor`` that masks credentials in previews and stored request bodies.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import orjson

from h1bridge.audit.log import AuditLog
from h1bridge.store.repository import transaction, utc_now

HttpMethod = Literal["POST", "PUT", "PATCH", "DELETE"]
Target = Literal["h1", "github"]

_SENSITIVE_KEY_MARKERS = ("token", "key", "secret", "password", "authorization")
_REDACTION_MASK = "[REDACTED]"


@dataclass
class PlannedAction:
    step: str
    target: Target
    method: HttpMethod
    endpoint: str
    body: dict[str, Any] | None
    response_id_path: str | None
    publication_report_id: str | None = None


@dataclass
class ActionResult:
    executed: bool
    skipped_reason: str | None
    request_hash: str
    response_status: int | None
    response_id: str | None
    preview: str | None


def request_hash(endpoint: str, body: dict[str, Any] | None) -> str:
    """The idempotency key: SHA-256 of the endpoint and the canonical (sorted-key) request body."""
    if body is None:
        canonical = endpoint.encode("utf-8")
    else:
        canonical = endpoint.encode("utf-8") + orjson.dumps(body, option=orjson.OPT_SORT_KEYS)
    return hashlib.sha256(canonical).hexdigest()


class Transport(Protocol):
    def h1(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]: ...

    def github(self, method: str, endpoint: str, body: dict[str, Any] | None) -> tuple[int, dict[str, Any] | None]: ...


class Redactor:
    """Replaces the values of credential-bearing keys with a mask, recursively over dicts and lists."""

    def redact(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                str(key): _REDACTION_MASK if self._is_sensitive(str(key)) else self.redact(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        return value

    @staticmethod
    def _is_sensitive(key: str) -> bool:
        lowered = key.lower()
        return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


class PublishExecutor:
    """Sends one planned action and records it; ``dry_run`` is the config default, the decision is the ``yes`` flag."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        audit: AuditLog,
        *,
        transport: Transport,
        actor: str = "operator",
        dry_run: bool = True,
        now: Callable[[], str] = utc_now,
    ) -> None:
        self._conn = conn
        self._audit = audit
        self._transport = transport
        self._actor = actor
        self._dry_run = dry_run
        self._now = now
        self._redactor = Redactor()

    def execute(self, action: PlannedAction, *, yes: bool) -> ActionResult:
        digest = request_hash(action.endpoint, action.body)
        if not yes:
            return ActionResult(
                executed=False,
                skipped_reason="dry-run",
                request_hash=digest,
                response_status=None,
                response_id=None,
                preview=self._render_preview(action),
            )
        already = self._conn.execute(
            "SELECT 1 FROM publish_action WHERE request_hash = ? AND succeeded = 1 LIMIT 1",
            (digest,),
        ).fetchone()
        if already is not None:
            return ActionResult(
                executed=False,
                skipped_reason="already applied",
                request_hash=digest,
                response_status=None,
                response_id=None,
                preview=None,
            )
        try:
            status, response_body = self._send(action)
        except Exception:
            self._record(action, digest, response_status=None, response_id=None, succeeded=False)
            self._audit.log(
                self._actor,
                f"publish {action.step}",
                target=action.endpoint,
                request_hash=digest,
                status="error",
            )
            raise
        response_id = _extract_id(response_body, action.response_id_path)
        succeeded = status < 400
        self._record(action, digest, response_status=status, response_id=response_id, succeeded=succeeded)
        self._audit.log(
            self._actor,
            f"publish {action.step}",
            target=action.endpoint,
            request_hash=digest,
            status=str(status),
        )
        return ActionResult(
            executed=True,
            skipped_reason=None,
            request_hash=digest,
            response_status=status,
            response_id=response_id,
            preview=None,
        )

    def _send(self, action: PlannedAction) -> tuple[int, dict[str, Any] | None]:
        if action.target == "h1":
            return self._transport.h1(action.method, action.endpoint, action.body)
        return self._transport.github(action.method, action.endpoint, action.body)

    def _render_preview(self, action: PlannedAction) -> str:
        line = f"{action.method} {action.endpoint}"
        if action.body is None:
            return line
        redacted = self._redactor.redact(action.body)
        return line + "\n" + orjson.dumps(redacted, option=orjson.OPT_INDENT_2).decode()

    def _record(
        self,
        action: PlannedAction,
        digest: str,
        *,
        response_status: int | None,
        response_id: str | None,
        succeeded: bool,
    ) -> None:
        redacted_body = self._redactor.redact(action.body) if action.body is not None else None
        request_json = orjson.dumps(redacted_body).decode() if redacted_body is not None else None
        with transaction(self._conn):
            self._conn.execute(
                "INSERT INTO publish_action (step, target, endpoint, request_hash, request_json,"
                " response_status, response_id, succeeded, publication_report_id, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    action.step,
                    action.target,
                    action.endpoint,
                    digest,
                    request_json,
                    response_status,
                    response_id,
                    1 if succeeded else 0,
                    action.publication_report_id,
                    self._now(),
                ),
            )


def _extract_id(body: dict[str, Any] | None, path: str | None) -> str | None:
    if body is None or path is None:
        return None
    current: Any = body
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return str(current) if current is not None else None
