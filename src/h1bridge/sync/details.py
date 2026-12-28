"""The detail worker (docs/design.md §6.1): fetch each report in full, archive it raw, upsert every table.

The HTTP fetches run in a ``ThreadPoolExecutor``; every SQLite write happens on the calling thread because the
``sqlite3`` connection is not safe to share across threads. A 404 marks the report missing, a redaction activity
marks it redacted, and nothing is ever deleted locally. ``attachments_enabled`` gates the download step
(``sync/attachments.py``), not the attachment metadata stored here.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import orjson

from h1bridge.h1.client import H1Client, H1Error
from h1bridge.store import repository
from h1bridge.store.jobs import JobQueue
from h1bridge.store.rawstore import RawStore
from h1bridge.store.repository import transaction
from h1bridge.sync import full as full_sync

BODY_HEAD_CHARS = 12000
CONTENT_HASH_INDEX = 25  # the content_hash position in full_sync.UPSERT_REPORT's column list

JOB_ENRICH = "enrich"
JOB_INDEX = "index"
JOB_TRIAGE = "triage"

UNTRIAGED_STATES = ("new", "pending-program-review")
SUMMARY_SOURCE_HACKERONE = "hackerone"

_LINK_PATTERN = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_HEADER_PATTERN = re.compile(r"^\s{0,3}#{1,6}\s+", re.MULTILINE)
_FENCE_PATTERN = re.compile(r"```[^\n]*\n.*?```", re.DOTALL)


@dataclass
class DetailsStats:
    fetched: int = 0
    missing: int = 0
    redacted: int = 0
    activities: int = 0
    attachments: int = 0
    jobs_enqueued: int = 0


UPSERT_BODY = (
    "INSERT INTO report_body(report_id, vulnerability_information_md, text_plain, body_head_text)"
    " VALUES (?, ?, ?, ?)"
    " ON CONFLICT(report_id) DO UPDATE SET"
    " vulnerability_information_md = excluded.vulnerability_information_md,"
    " text_plain = excluded.text_plain, body_head_text = excluded.body_head_text"
)

UPSERT_ACTIVITY = (
    "INSERT INTO activity(id, report_id, type, message, internal, actor_username, actor_type,"
    " created_at, updated_at, attachments_json, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET type = excluded.type, message = excluded.message,"
    " internal = excluded.internal, actor_username = excluded.actor_username,"
    " actor_type = excluded.actor_type, created_at = excluded.created_at,"
    " updated_at = excluded.updated_at, attachments_json = excluded.attachments_json,"
    " raw_json = excluded.raw_json"
)

UPSERT_SUMMARY = (
    "INSERT INTO summary(id, report_id, source, category, content, created_at, updated_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET source = excluded.source, category = excluded.category,"
    " content = excluded.content, created_at = excluded.created_at, updated_at = excluded.updated_at"
)

UPSERT_SWAG = (
    "INSERT INTO swag(id, report_id, sent, created_at) VALUES (?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET sent = excluded.sent, created_at = excluded.created_at"
)

UPSERT_ATTACHMENT = (
    "INSERT INTO attachment(id, report_id, file_name, content_type, file_size, expiring_url)"
    " VALUES (?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET file_name = excluded.file_name,"
    " content_type = excluded.content_type, file_size = excluded.file_size,"
    " expiring_url = excluded.expiring_url"
)


def _archive_timestamp(now_value: str) -> str:
    """The ``YYYY-MM-DDTHHMMSSZ`` form rawstore.FILE_PATTERN expects, from the injected clock's ISO value."""
    return datetime.fromisoformat(now_value).astimezone(UTC).strftime("%Y-%m-%dT%H%M%SZ")


def _program_handle(item: dict[str, Any]) -> str:
    program = full_sync._relationship(item, "program")
    handle = (program or {}).get("attributes", {}).get("handle")
    return str(handle) if handle else ""


def _plain_text(markdown: str) -> str:
    text = _FENCE_PATTERN.sub(" ", markdown)
    text = _LINK_PATTERN.sub(r"\1", text)
    text = _HEADER_PATTERN.sub("", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _is_untriaged(item: dict[str, Any]) -> bool:
    if full_sync._attribute(item, "state") in UNTRIAGED_STATES:
        return True
    return full_sync._attribute(item, "triaged_at") is None


def _activity_is_redaction(activity_item: dict[str, Any]) -> bool:
    if "redact" in str(activity_item.get("type") or "").lower():
        return True
    return any("redact" in str(name).lower() for name in full_sync._attributes(activity_item))


def _upsert_scope(conn: sqlite3.Connection, item: dict[str, Any], handle: str, now: Callable[[], str]) -> None:
    scope = full_sync._relationship(item, "structured_scope")
    scope_attributes = (scope or {}).get("attributes", {}) or {}
    if scope and scope_attributes:
        conn.execute(
            full_sync.UPSERT_SCOPE_FROM_REPORT,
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


def _upsert_weakness(conn: sqlite3.Connection, item: dict[str, Any]) -> None:
    weakness = full_sync._relationship(item, "weakness")
    weakness_attributes = (weakness or {}).get("attributes", {}) or {}
    if weakness and weakness_attributes:
        conn.execute(
            full_sync.UPSERT_WEAKNESS_FROM_REPORT,
            (
                str(weakness.get("id")),
                weakness_attributes.get("name"),
                weakness_attributes.get("description"),
                weakness_attributes.get("external_id"),
            ),
        )


def _upsert_body(conn: sqlite3.Connection, report_id: str, item: dict[str, Any]) -> None:
    markdown = full_sync._attribute(item, "vulnerability_information")
    plain = _plain_text(markdown) if markdown else None
    conn.execute(UPSERT_BODY, (report_id, markdown, plain, plain[:BODY_HEAD_CHARS] if plain else None))


def _upsert_activity(conn: sqlite3.Connection, report_id: str, activity_item: dict[str, Any]) -> None:
    actor = full_sync._relationship(activity_item, "actor")
    actor_attributes = (actor or {}).get("attributes", {}) or {}
    conn.execute(
        UPSERT_ACTIVITY,
        (
            str(activity_item.get("id")),
            report_id,
            activity_item.get("type"),
            full_sync._attribute(activity_item, "message"),
            int(bool(full_sync._attribute(activity_item, "internal"))),
            actor_attributes.get("username"),
            (actor or {}).get("type"),
            full_sync._attribute(activity_item, "created_at"),
            full_sync._attribute(activity_item, "updated_at"),
            orjson.dumps(full_sync._relationship_list(activity_item, "attachments")).decode(),
            orjson.dumps(activity_item).decode(),
        ),
    )


def _upsert_summary(conn: sqlite3.Connection, report_id: str, summary_item: dict[str, Any]) -> None:
    attributes = full_sync._attributes(summary_item)
    conn.execute(
        UPSERT_SUMMARY,
        (
            str(summary_item.get("id")),
            report_id,
            SUMMARY_SOURCE_HACKERONE,
            attributes.get("category"),
            attributes.get("content") or "",
            attributes.get("created_at"),
            attributes.get("updated_at"),
        ),
    )


def _upsert_swag(conn: sqlite3.Connection, report_id: str, swag_item: dict[str, Any]) -> None:
    attributes = full_sync._attributes(swag_item)
    conn.execute(
        UPSERT_SWAG,
        (
            str(swag_item.get("id")),
            report_id,
            int(bool(attributes.get("sent"))),
            attributes.get("created_at"),
        ),
    )


def _upsert_attachment(conn: sqlite3.Connection, report_id: str, attachment_item: dict[str, Any]) -> None:
    attributes = full_sync._attributes(attachment_item)
    conn.execute(
        UPSERT_ATTACHMENT,
        (
            str(attachment_item.get("id")),
            report_id,
            attributes.get("file_name"),
            attributes.get("content_type"),
            attributes.get("file_size"),
            attributes.get("expiring_url"),
        ),
    )


def _store_report(
    conn: sqlite3.Connection,
    raw_store: RawStore,
    job_queue: JobQueue,
    report_id: str,
    payload: dict[str, Any],
    now: Callable[[], str],
    stats: DetailsStats,
) -> None:
    synced_at = now()
    item = payload.get("data")
    if not isinstance(item, dict):
        item = {}
    actual_id = str(item.get("id", report_id))
    payload_bytes = orjson.dumps(payload)
    content_hash = hashlib.sha256(payload_bytes).hexdigest()
    raw_store.write_report(actual_id, payload_bytes, timestamp=_archive_timestamp(synced_at))

    row, _ = full_sync._report_row(item, _program_handle(item), now)
    row[CONTENT_HASH_INDEX] = content_hash

    with transaction(conn):
        conn.execute(full_sync.UPSERT_REPORT, row)
        _upsert_scope(conn, item, _program_handle(item), now)
        _upsert_weakness(conn, item)
        for bounty_item in full_sync._relationship_list(item, "bounties"):
            bounty_attributes = full_sync._attributes(bounty_item)
            conn.execute(
                full_sync.UPSERT_BOUNTY,
                (
                    str(bounty_item.get("id")),
                    actual_id,
                    bounty_attributes.get("amount"),
                    bounty_attributes.get("bonus_amount"),
                    bounty_attributes.get("awarded_amount"),
                    bounty_attributes.get("awarded_bonus_amount"),
                    bounty_attributes.get("awarded_currency"),
                    bounty_attributes.get("created_at"),
                ),
            )
        _upsert_body(conn, actual_id, item)
        is_redacted = False
        for activity_item in full_sync._relationship_list(item, "activities"):
            _upsert_activity(conn, actual_id, activity_item)
            stats.activities += 1
            if _activity_is_redaction(activity_item):
                is_redacted = True
        for summary_item in full_sync._relationship_list(item, "summaries"):
            _upsert_summary(conn, actual_id, summary_item)
        swag = full_sync._relationship(item, "swag")
        if swag:
            _upsert_swag(conn, actual_id, swag)
        for attachment_item in full_sync._relationship_list(item, "attachments"):
            _upsert_attachment(conn, actual_id, attachment_item)
            stats.attachments += 1
        if is_redacted:
            conn.execute("UPDATE report SET redacted_at = ? WHERE id = ?", (synced_at, actual_id))
            stats.redacted += 1

    job_queue.enqueue(JOB_ENRICH, actual_id)
    job_queue.enqueue(JOB_INDEX, actual_id)
    stats.jobs_enqueued += 2
    if _is_untriaged(item):
        job_queue.enqueue(JOB_TRIAGE, actual_id)
        stats.jobs_enqueued += 1

    stats.fetched += 1


def fetch_details(
    client: H1Client,
    conn: sqlite3.Connection,
    raw_store: RawStore,
    job_queue: JobQueue,
    report_ids: Iterable[str],
    *,
    concurrency: int = 4,
    attachments_enabled: bool = False,
    now: Callable[[], str] = repository.utc_now,
) -> DetailsStats:
    """Fetch every report in full and store it; a 404 marks the report missing, a redaction marks it redacted."""
    stats = DetailsStats()
    identifiers = [str(report_id) for report_id in report_ids]
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(client.get, f"/reports/{report_id}"): report_id for report_id in identifiers}
        for future in as_completed(futures):
            report_id = futures[future]
            try:
                payload = future.result()
            except H1Error as error:
                if error.status == 404:
                    with transaction(conn):
                        conn.execute("UPDATE report SET missing_at = ? WHERE id = ?", (now(), report_id))
                    stats.missing += 1
                    continue
                raise
            _store_report(conn, raw_store, job_queue, report_id, payload, now, stats)
    return stats
