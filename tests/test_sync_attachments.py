"""Tests for the attachment downloader: the size caps, hashing and the failure path."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from h1bridge.store import repository
from h1bridge.sync import attachments

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


@pytest.fixture
def conn(tmp_path: Path):
    connection = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    yield connection
    connection.close()


def insert_report(conn) -> None:
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO report(id, program_handle, title, state, first_seen_at)"
            " VALUES ('4242', 'gonka', 'tracked', 'new', '2026-12-01T00:00:00+00:00')"
        )


def test_download_pending_downloads_and_records_sha256(conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert a report and two attachment rows.
    2. Fake the downloader so one attachment fits the cap and one exceeds it.
    3. Run the download.
    4. Assert the downloaded file, its sha256 and local_path, and that the oversize one is skipped.
    """
    insert_report(conn)
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO attachment(id, report_id, file_name, content_type, file_size)"
            " VALUES ('a1', '4242', 'poc.txt', 'text/plain', 100)"
        )
        conn.execute(
            "INSERT INTO attachment(id, report_id, file_name, content_type, file_size)"
            " VALUES ('a2', '4242', 'big.bin', 'application/octet-stream', 2000)"
        )

    content_small = b"\x01" * 100
    content_big = b"\x02" * 2000

    def http_get(attachment_id: str) -> bytes:
        return {"a1": content_small, "a2": content_big}[attachment_id]

    stats = attachments.download_pending(
        http_get,
        conn,
        tmp_path / "attachments",
        max_bytes=1000,
        total_max_bytes=10000,
        now=lambda: "2026-12-28T00:00:00+00:00",
    )
    assert stats == attachments.AttachmentStats(downloaded=1, skipped_oversize=1, failed=0)

    row = conn.execute("SELECT local_path, sha256, downloaded_at FROM attachment WHERE id = 'a1'").fetchone()
    assert row is not None
    assert row["sha256"] == hashlib.sha256(content_small).hexdigest()
    assert row["local_path"] == "4242/a1"
    assert row["downloaded_at"] == "2026-12-28T00:00:00+00:00"
    assert (tmp_path / "attachments" / "4242" / "a1").read_bytes() == content_small

    skipped = conn.execute("SELECT local_path FROM attachment WHERE id = 'a2'").fetchone()
    assert skipped is not None and skipped["local_path"] is None


def test_download_pending_respects_total_cap_and_records_failures(conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert four attachment rows under a tight total cap.
    2. Fake the downloader so the third would exceed the total and the fourth raises.
    3. Run the download and assert the totals and the failure count.
    """
    insert_report(conn)
    with repository.transaction(conn):
        for attachment_id in ("a1", "a2", "a3", "a4"):
            conn.execute(
                "INSERT INTO attachment(id, report_id, file_name, content_type, file_size)"
                " VALUES (?, '4242', 'f', 'text/plain', 700)",
                (attachment_id,),
            )

    def http_get(attachment_id: str) -> bytes:
        if attachment_id == "a4":
            raise OSError("download failed")
        return b"\x03" * 700

    stats = attachments.download_pending(
        http_get,
        conn,
        tmp_path / "attachments",
        max_bytes=1000,
        total_max_bytes=1500,
        now=lambda: "2026-12-28T00:00:00+00:00",
    )
    assert stats == attachments.AttachmentStats(downloaded=2, skipped_oversize=1, failed=1)
