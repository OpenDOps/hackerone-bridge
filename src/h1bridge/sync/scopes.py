"""The scopes, weaknesses and program sync (docs/design.md §6.1)."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

import orjson

from h1bridge.h1 import scopes
from h1bridge.h1.client import H1Client
from h1bridge.store import repository
from h1bridge.store.repository import transaction


@dataclass
class ScopesSyncStats:
    programs: int = 0
    scopes: int = 0
    weaknesses: int = 0


def sync_all(
    client: H1Client, conn: sqlite3.Connection, handle: str, *, now: Callable[[], str] = repository.utc_now
) -> ScopesSyncStats:
    """Sync the program row, its structured scopes and its weaknesses; writes ``scopes_synced_at``."""
    stats = ScopesSyncStats()
    payload = scopes.program(client, handle)
    attributes = payload.get("data", {}).get("attributes", {})
    with transaction(conn):
        conn.execute(
            "INSERT INTO program(handle, name, custom_fields_json, updated_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(handle) DO UPDATE SET"
            " name = excluded.name, custom_fields_json = excluded.custom_fields_json, updated_at = excluded.updated_at",
            (
                handle,
                attributes.get("name"),
                orjson.dumps(attributes.get("custom_field_attributes") or []).decode(),
                now(),
            ),
        )
    stats.programs = 1

    for item in scopes.structured_scopes(client, handle):
        attrs = item.get("attributes", {})
        with transaction(conn):
            conn.execute(
                "INSERT INTO structured_scope(id, program_handle, asset_type, asset_identifier,"
                " eligible_for_bounty, eligible_for_submission, max_severity, instruction, reference,"
                " raw_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET"
                " asset_type = excluded.asset_type, asset_identifier = excluded.asset_identifier,"
                " eligible_for_bounty = excluded.eligible_for_bounty,"
                " eligible_for_submission = excluded.eligible_for_submission,"
                " max_severity = excluded.max_severity, instruction = excluded.instruction,"
                " reference = excluded.reference, raw_json = excluded.raw_json, updated_at = excluded.updated_at",
                (
                    str(item["id"]),
                    handle,
                    attrs.get("asset_type"),
                    attrs.get("asset_identifier"),
                    int(bool(attrs.get("eligible_for_bounty"))),
                    int(bool(attrs.get("eligible_for_submission"))),
                    attrs.get("max_severity"),
                    attrs.get("instruction"),
                    attrs.get("reference"),
                    orjson.dumps(item).decode(),
                    now(),
                ),
            )
        stats.scopes += 1

    for item in scopes.weaknesses(client, handle):
        attrs = item.get("attributes", {})
        with transaction(conn):
            conn.execute(
                "INSERT INTO weakness(id, name, description, external_id) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET"
                " name = excluded.name, description = excluded.description, external_id = excluded.external_id",
                (str(item["id"]), attrs.get("name"), attrs.get("description"), attrs.get("external_id")),
            )
        stats.weaknesses += 1

    with transaction(conn):
        conn.execute(
            "INSERT INTO sync_state(key, value, updated_at) VALUES ('scopes_synced_at', ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (now(), now()),
        )
    return stats
