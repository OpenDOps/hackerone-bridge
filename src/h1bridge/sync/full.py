"""The full report listing sync (docs/design.md §6.1): pages ``GET /v1/reports`` and upserts the summaries.

The list payload carries no activities; the detail fetch with the raw archive is the detail worker
(``sync/details.py``, sequencing step 3). Inline relationship attributes of the listing (severity,
structured scope, weakness, bounties) are upserted with the report.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import orjson

from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.store.repository import transaction


@dataclass
class FullSyncStats:
    fetched: int = 0
    upserted: int = 0
    new: int = 0
    changed: int = 0


def _attributes(item: dict[str, Any]) -> dict[str, Any]:
    value = item.get("attributes")
    return value if isinstance(value, dict) else {}


def _attribute(item: dict[str, Any], name: str, default: Any = None) -> Any:
    return _attributes(item).get(name, default)


def _relationship(item: dict[str, Any], name: str) -> dict[str, Any] | None:
    data = item.get("relationships", {}).get(name, {}).get("data")
    return data if isinstance(data, dict) else None


def _relationship_list(item: dict[str, Any], name: str) -> list[dict[str, Any]]:
    data = item.get("relationships", {}).get(name, {}).get("data")
    return data if isinstance(data, list) else []


def _content_hash(item: dict[str, Any]) -> str:
    return hashlib.sha256(orjson.dumps(item, option=orjson.OPT_SORT_KEYS)).hexdigest()


def _report_row(item: dict[str, Any], handle: str, now: Callable[[], str]) -> tuple[list[Any], str]:
    severity = _relationship(item, "severity")
    severity_attributes = (severity or {}).get("attributes", {}) or {}
    report_id = str(item["id"])
    content_hash = _content_hash(item)
    row = [
        report_id,
        handle,
        _attribute(item, "title") or "(untitled)",
        _attribute(item, "state") or "new",
        _attribute(item, "main_state"),
        _attribute(item, "created_at"),
        _attribute(item, "submitted_at"),
        _attribute(item, "triaged_at"),
        _attribute(item, "closed_at"),
        _attribute(item, "disclosed_at"),
        _attribute(item, "last_activity_at"),
        _attribute(item, "bounty_awarded_at"),
        _attribute(item, "swag_awarded_at"),
        _attribute(item, "reporter_agreed_on_going_public_at"),
        str(relationship_id) if (relationship_id := (_relationship(item, "weakness") or {}).get("id")) else None,
        _attribute(item, "cwe"),
        str(scope_id) if (scope_id := (_relationship(item, "structured_scope") or {}).get("id")) else None,
        severity_attributes.get("rating"),
        severity_attributes.get("score"),
        severity_attributes.get("author_type"),
        _attribute(item, "source"),
        _attribute(item, "issue_tracker_reference_id"),
        _attribute(item, "issue_tracker_reference_url"),
        orjson.dumps(_attribute(item, "cve_ids") or []).decode(),
        _attribute(item, "original_report_id"),
        content_hash,
        now(),
        now(),
    ]
    return row, content_hash


UPSERT_REPORT = (
    "INSERT INTO report(id, program_handle, title, state, main_state, created_at, submitted_at,"
    " triaged_at, closed_at, disclosed_at, last_activity_at, bounty_awarded_at, swag_awarded_at,"
    " reporter_agreed_on_going_public_at, weakness_id, cwe, scope_id, severity_rating,"
    " severity_score, severity_author, source, issue_tracker_reference_id,"
    " issue_tracker_reference_url, cve_ids_json, original_report_id, content_hash, first_seen_at,"
    " last_synced_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
    " ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET"
    " title = excluded.title, state = excluded.state, main_state = excluded.main_state,"
    " created_at = excluded.created_at, submitted_at = excluded.submitted_at,"
    " triaged_at = excluded.triaged_at, closed_at = excluded.closed_at,"
    " disclosed_at = excluded.disclosed_at, last_activity_at = excluded.last_activity_at,"
    " bounty_awarded_at = excluded.bounty_awarded_at, swag_awarded_at = excluded.swag_awarded_at,"
    " reporter_agreed_on_going_public_at = excluded.reporter_agreed_on_going_public_at,"
    " weakness_id = excluded.weakness_id, cwe = excluded.cwe, scope_id = excluded.scope_id,"
    " severity_rating = excluded.severity_rating, severity_score = excluded.severity_score,"
    " severity_author = excluded.severity_author, source = excluded.source,"
    " issue_tracker_reference_id = excluded.issue_tracker_reference_id,"
    " issue_tracker_reference_url = excluded.issue_tracker_reference_url,"
    " cve_ids_json = excluded.cve_ids_json, original_report_id = excluded.original_report_id,"
    " content_hash = excluded.content_hash, last_synced_at = excluded.last_synced_at"
)

UPSERT_SCOPE_FROM_REPORT = (
    "INSERT INTO structured_scope(id, program_handle, asset_type, asset_identifier,"
    " eligible_for_bounty, eligible_for_submission, max_severity, instruction, reference, raw_json,"
    " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET asset_type = excluded.asset_type,"
    " asset_identifier = excluded.asset_identifier, eligible_for_bounty = excluded.eligible_for_bounty,"
    " eligible_for_submission = excluded.eligible_for_submission, max_severity = excluded.max_severity,"
    " instruction = excluded.instruction, reference = excluded.reference, raw_json = excluded.raw_json,"
    " updated_at = excluded.updated_at"
)

UPSERT_WEAKNESS_FROM_REPORT = (
    "INSERT INTO weakness(id, name, description, external_id) VALUES (?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET name = excluded.name, description = excluded.description,"
    " external_id = excluded.external_id"
)

UPSERT_BOUNTY = (
    "INSERT INTO bounty(id, report_id, amount, bonus_amount, awarded_amount, awarded_bonus_amount,"
    " awarded_currency, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET amount = excluded.amount, bonus_amount = excluded.bonus_amount,"
    " awarded_amount = excluded.awarded_amount, awarded_bonus_amount = excluded.awarded_bonus_amount,"
    " awarded_currency = excluded.awarded_currency, created_at = excluded.created_at"
)


def sync_full(
    client: H1Client, conn: sqlite3.Connection, handle: str, *, now: Callable[[], str] = repository.utc_now
) -> FullSyncStats:
    """List every report of the program (``sort = created_at``) and upsert the summary rows."""
    stats = FullSyncStats()
    for item in client.paginate("/reports", {"filter[program][]": handle, "sort": "created_at"}):
        stats.fetched += 1
        report_id = str(item["id"])
        content_hash = _content_hash(item)
        existing = conn.execute("SELECT content_hash FROM report WHERE id = ?", (report_id,)).fetchone()
        row, content_hash = _report_row(item, handle, now)
        with transaction(conn):
            conn.execute(UPSERT_REPORT, row)
            scope = _relationship(item, "structured_scope")
            scope_attributes = (scope or {}).get("attributes", {}) or {}
            if scope and scope_attributes:
                conn.execute(
                    UPSERT_SCOPE_FROM_REPORT,
                    (
                        str(scope.get("id")),
                        handle,
                        scope_attributes.get("asset_type"),
                        scope_attributes.get("asset_identifier"),
                        int(bool(scope_attributes.get("eligible_for_bounty"))),
                        int(bool(scope_attributes.get("eligible_for_submission"))),
                        scope_attributes.get("max_severity"),
                        scope_attributes.get("instruction"),
                        scope_attributes.get("reference"),
                        orjson.dumps({"id": scope.get("id"), "attributes": scope_attributes}).decode(),
                        now(),
                    ),
                )
            weakness = _relationship(item, "weakness")
            weakness_attributes = (weakness or {}).get("attributes", {}) or {}
            if weakness and weakness_attributes:
                conn.execute(
                    UPSERT_WEAKNESS_FROM_REPORT,
                    (
                        str(weakness.get("id")),
                        weakness_attributes.get("name"),
                        weakness_attributes.get("description"),
                        weakness_attributes.get("external_id"),
                    ),
                )
            for bounty_item in _relationship_list(item, "bounties"):
                bounty_attributes = bounty_item.get("attributes", {}) or {}
                conn.execute(
                    UPSERT_BOUNTY,
                    (
                        str(bounty_item.get("id")),
                        report_id,
                        bounty_attributes.get("amount"),
                        bounty_attributes.get("bonus_amount"),
                        bounty_attributes.get("awarded_amount"),
                        bounty_attributes.get("awarded_bonus_amount"),
                        bounty_attributes.get("awarded_currency"),
                        bounty_attributes.get("created_at"),
                    ),
                )
        stats.upserted += 1
        if existing is None:
            stats.new += 1
        elif existing["content_hash"] != content_hash:
            stats.changed += 1
    with transaction(conn):
        conn.execute(
            "INSERT INTO sync_state(key, value, updated_at) VALUES ('reports_full_done_at', ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (now(), now()),
        )
    return stats
