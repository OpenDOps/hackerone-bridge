"""The attachment downloader (docs/design.md §6.1): quarantine, hash and size-cap every pending attachment.

``http_get`` receives an attachment's ``expiring_url`` and returns its bytes; rows without an ``expiring_url``
are skipped until a later detail fetch stores one. The bytes are written, hashed and never executed; a downloaded
``text/*`` attachment is decoded into ``attachment.text_extracted`` and marked indexed.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from h1bridge.store import repository
from h1bridge.store.repository import transaction

TEXT_JSON_CONTENT_TYPE = "application/json"


@dataclass
class AttachmentStats:
    downloaded: int = 0
    skipped_oversize: int = 0
    failed: int = 0


def _is_text(content_type: str) -> bool:
    return content_type.startswith("text/") or content_type == TEXT_JSON_CONTENT_TYPE


def download_pending(
    http_get: Callable[[str], bytes],
    conn: sqlite3.Connection,
    out_dir: Path,
    *,
    max_bytes: int,
    total_max_bytes: int,
    now: Callable[[], str] = repository.utc_now,
) -> AttachmentStats:
    """Download every attachment with a fresh URL and no local file yet, under the per-file and running-total caps."""
    stats = AttachmentStats()
    pending = conn.execute(
        "SELECT id, report_id, expiring_url, content_type FROM attachment WHERE local_path IS NULL ORDER BY id"
    ).fetchall()
    running_total = 0
    for row in pending:
        attachment_id = str(row["id"])
        report_id = str(row["report_id"])
        expiring_url = row["expiring_url"]
        if not expiring_url:
            continue
        try:
            content = http_get(str(expiring_url))
        except Exception:
            stats.failed += 1
            continue
        if len(content) > max_bytes or running_total + len(content) > total_max_bytes:
            stats.skipped_oversize += 1
            continue
        directory = out_dir / report_id
        directory.mkdir(parents=True, exist_ok=True)
        directory.joinpath(attachment_id).write_bytes(content)
        running_total += len(content)
        digest = hashlib.sha256(content).hexdigest()
        content_type = str(row["content_type"] or "")
        text_extracted = content.decode("utf-8", errors="replace") if _is_text(content_type) else None
        indexed = 1 if text_extracted is not None else 0
        with transaction(conn):
            conn.execute(
                "UPDATE attachment SET local_path = ?, sha256 = ?, downloaded_at = ?, text_extracted = ?,"
                " indexed = ? WHERE id = ?",
                (f"{report_id}/{attachment_id}", digest, now(), text_extracted, indexed, attachment_id),
            )
        stats.downloaded += 1
    return stats
