"""The incremental sync (docs/design.md §6.1): the activity feed with the overlap and the two safety nets.

The feed is read from ``watermark minus overlap`` in ascending order and the watermark advances only after every
page is stored, to the maximum ``updated_at`` actually stored, so a truncated feed never skips work.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import orjson

from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.store.repository import transaction

ACTIVITIES_WATERMARK_KEY = "activities_updated_at"
SAFETY_NET_LOOKBACK = timedelta(hours=1)


class IncrementalNeedsFullSync(Exception):
    """The incremental feed cannot start before a full sync has set the activity watermark."""


@dataclass
class IncrementalStats:
    activities: int = 0
    affected_report_ids: list[str] = field(default_factory=list)
    new_report_ids: list[str] = field(default_factory=list)
    watermark: str | None = None


UPSERT_ACTIVITY = (
    "INSERT INTO activity(id, report_id, type, message, internal, actor_username, actor_type,"
    " created_at, updated_at, attachments_json, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(id) DO UPDATE SET type = excluded.type, message = excluded.message,"
    " internal = excluded.internal, actor_username = excluded.actor_username,"
    " actor_type = excluded.actor_type, created_at = excluded.created_at,"
    " updated_at = excluded.updated_at, attachments_json = excluded.attachments_json,"
    " raw_json = excluded.raw_json"
)


def _attribute(item: dict[str, Any], name: str, default: Any = None) -> Any:
    attributes = item.get("attributes")
    return attributes.get(name, default) if isinstance(attributes, dict) else default


def _relationship_list(item: dict[str, Any], name: str) -> list[dict[str, Any]]:
    data = item.get("relationships", {}).get(name, {}).get("data")
    return data if isinstance(data, list) else []


def _actor_username(activity_item: dict[str, Any]) -> str | None:
    data = activity_item.get("relationships", {}).get("actor", {}).get("data")
    if not isinstance(data, dict):
        return None
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        return None
    username = attributes.get("username")
    return str(username) if username is not None else None


def _actor_type(activity_item: dict[str, Any]) -> str | None:
    data = activity_item.get("relationships", {}).get("actor", {}).get("data")
    if not isinstance(data, dict):
        return None
    actor_type = data.get("type")
    return str(actor_type) if actor_type is not None else None


def _parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _report_exists(conn: sqlite3.Connection, report_id: str) -> bool:
    return conn.execute("SELECT 1 FROM report WHERE id = ?", (report_id,)).fetchone() is not None


def _upsert_activity(conn: sqlite3.Connection, report_id: str, activity_item: dict[str, Any]) -> None:
    conn.execute(
        UPSERT_ACTIVITY,
        (
            str(activity_item.get("id")),
            report_id,
            activity_item.get("type"),
            _attribute(activity_item, "message"),
            int(bool(_attribute(activity_item, "internal"))),
            _actor_username(activity_item),
            _actor_type(activity_item),
            _attribute(activity_item, "created_at"),
            _attribute(activity_item, "updated_at"),
            orjson.dumps(_relationship_list(activity_item, "attachments")).decode(),
            orjson.dumps(activity_item).decode(),
        ),
    )


def get_watermark(conn: sqlite3.Connection) -> str | None:
    row = conn.execute("SELECT value FROM sync_state WHERE key = ?", (ACTIVITIES_WATERMARK_KEY,)).fetchone()
    return str(row["value"]) if row is not None else None


def set_watermark(conn: sqlite3.Connection, value: str, *, now: Callable[[], str] = repository.utc_now) -> None:
    with transaction(conn):
        conn.execute(
            "INSERT INTO sync_state(key, value, updated_at) VALUES (?, ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (ACTIVITIES_WATERMARK_KEY, value, now()),
        )


def sync_incremental(
    client: H1Client,
    conn: sqlite3.Connection,
    handle: str,
    *,
    overlap_seconds: int = 300,
    now: Callable[[], str] = repository.utc_now,
) -> IncrementalStats:
    """Read the activity feed from the watermark, store it idempotently, advance the watermark, run the safety nets."""
    watermark = get_watermark(conn)
    if watermark is None:
        raise IncrementalNeedsFullSync("run the full sync first")

    stats = IncrementalStats()
    watermark_dt = _parse_timestamp(watermark)
    after = _format_timestamp(watermark_dt - timedelta(seconds=overlap_seconds))

    affected: set[str] = set()
    max_updated_at: str | None = None
    for activity_item in client.paginate(
        "/incremental/activities", {"handle": handle, "updated_at_after": after, "order": "asc"}
    ):
        report_id_value = _attribute(activity_item, "report_id")
        if report_id_value is None:
            continue
        report_id = str(report_id_value)
        if not _report_exists(conn, report_id):
            continue
        _upsert_activity(conn, report_id, activity_item)
        stats.activities += 1
        affected.add(report_id)
        updated_at = _attribute(activity_item, "updated_at")
        if updated_at is not None and (max_updated_at is None or str(updated_at) > max_updated_at):
            max_updated_at = str(updated_at)

    if max_updated_at is not None and max_updated_at > watermark:
        set_watermark(conn, max_updated_at, now=now)
        stats.watermark = max_updated_at
    else:
        stats.watermark = watermark

    safety_ids: set[str] = set()
    for report_item in client.paginate("/reports", {"filter[program][]": handle, "filter[triaged_at__null]": "true"}):
        safety_ids.add(str(report_item["id"]))
    last_activity_after = _format_timestamp(watermark_dt - SAFETY_NET_LOOKBACK)
    for report_item in client.paginate(
        "/reports", {"filter[program][]": handle, "filter[last_activity_at__gt]": last_activity_after}
    ):
        safety_ids.add(str(report_item["id"]))

    stats.affected_report_ids = sorted(affected | safety_ids)
    stats.new_report_ids = sorted(report_id for report_id in safety_ids if not _report_exists(conn, report_id))
    return stats
