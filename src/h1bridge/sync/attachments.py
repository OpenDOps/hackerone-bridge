"""The attachment downloader (docs/design.md §6.1): quarantine, hash and size-cap every pending attachment.

``http_get`` receives an attachment id and returns its bytes; the production wiring resolves the id to a fresh
``expiring_url`` before downloading. The bytes are written, hashed and never executed or parsed.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from h1bridge.store import repository
from h1bridge.store.repository import transaction


@dataclass
class AttachmentStats:
    downloaded: int = 0
    skipped_oversize: int = 0
    failed: int = 0


def download_pending(
    http_get: Callable[[str], bytes],
    conn: sqlite3.Connection,
    out_dir: Path,
    *,
    max_bytes: int,
    total_max_bytes: int,
    now: Callable[[], str] = repository.utc_now,
) -> AttachmentStats:
    """Download every attachment with no local file yet, under the per-file and running-total caps."""
    stats = AttachmentStats()
    pending = conn.execute("SELECT id, report_id FROM attachment WHERE local_path IS NULL ORDER BY id").fetchall()
    running_total = 0
    for row in pending:
        attachment_id = str(row["id"])
        report_id = str(row["report_id"])
        try:
            content = http_get(attachment_id)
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
        with transaction(conn):
            conn.execute(
                "UPDATE attachment SET local_path = ?, sha256 = ?, downloaded_at = ? WHERE id = ?",
                (f"{report_id}/{attachment_id}", digest, now(), attachment_id),
            )
        stats.downloaded += 1
    return stats
