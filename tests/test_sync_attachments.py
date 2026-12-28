"""Tests for the attachment downloader: caps, hashing, text extraction, the URL locator and the failure path."""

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


def insert_attachment(conn, attachment_id: str, content_type: str, expiring_url: str | None) -> None:
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO attachment(id, report_id, file_name, content_type, file_size, expiring_url)"
            " VALUES (?, '4242', 'f', ?, 100, ?)",
            (attachment_id, content_type, expiring_url),
        )


def test_download_pending_downloads_and_records_sha256(conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert a report and two attachment rows, each with an expiring_url.
    2. Fake the downloader by URL so one attachment fits the cap and one exceeds it.
    3. Run the download.
    4. Assert the downloaded file, its sha256 and local_path, and that the oversize one is skipped.
    """
    insert_report(conn)
    insert_attachment(conn, "a1", "text/plain", "https://example.invalid/a1")
    insert_attachment(conn, "a2", "application/octet-stream", "https://example.invalid/a2")

    content_small = b"\x01" * 100
    content_big = b"\x02" * 2000

    def http_get(url: str) -> bytes:
        return {"https://example.invalid/a1": content_small, "https://example.invalid/a2": content_big}[url]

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
    1. Insert four attachment rows with URLs under a tight total cap.
    2. Fake the downloader so the third would exceed the total and the fourth raises.
    3. Run the download and assert the totals and the failure count.
    """
    insert_report(conn)
    for attachment_id in ("a1", "a2", "a3", "a4"):
        insert_attachment(conn, attachment_id, "text/plain", f"https://example.invalid/{attachment_id}")

    def http_get(url: str) -> bytes:
        if url == "https://example.invalid/a4":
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


def test_download_pending_extracts_text_attachments_only(conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert one text/plain attachment and one binary attachment, both with URLs.
    2. Download both.
    3. Assert the text attachment is decoded into text_extracted and indexed, the binary one is not.
    """
    insert_report(conn)
    insert_attachment(conn, "txt", "text/plain", "https://example.invalid/txt")
    insert_attachment(conn, "bin", "application/octet-stream", "https://example.invalid/bin")

    def http_get(url: str) -> bytes:
        return {"https://example.invalid/txt": b"uint32 overflow", "https://example.invalid/bin": b"\x00\xff"}[url]

    attachments.download_pending(
        http_get,
        conn,
        tmp_path / "attachments",
        max_bytes=1000,
        total_max_bytes=10000,
        now=lambda: "2026-12-28T00:00:00+00:00",
    )

    text_row = conn.execute("SELECT text_extracted, indexed FROM attachment WHERE id = 'txt'").fetchone()
    assert text_row is not None
    assert text_row["text_extracted"] == "uint32 overflow"
    assert text_row["indexed"] == 1
    binary_row = conn.execute("SELECT text_extracted, indexed FROM attachment WHERE id = 'bin'").fetchone()
    assert binary_row is not None
    assert binary_row["text_extracted"] is None
    assert binary_row["indexed"] == 0


def test_download_pending_skips_rows_without_expiring_url(conn, tmp_path: Path) -> None:
    """Test flow:
    1. Insert one attachment without a URL and one with a URL.
    2. Download, asserting the no-URL row is never fetched.
    3. Assert the no-URL row keeps a NULL local_path.
    """
    insert_report(conn)
    insert_attachment(conn, "no-url", "text/plain", None)
    insert_attachment(conn, "with-url", "text/plain", "https://example.invalid/with-url")

    def http_get(url: str) -> bytes:
        assert url == "https://example.invalid/with-url"
        return b"hello"

    attachments.download_pending(
        http_get,
        conn,
        tmp_path / "attachments",
        max_bytes=1000,
        total_max_bytes=10000,
        now=lambda: "2026-12-28T00:00:00+00:00",
    )

    skipped = conn.execute("SELECT local_path FROM attachment WHERE id = 'no-url'").fetchone()
    assert skipped is not None and skipped["local_path"] is None
    downloaded = conn.execute("SELECT local_path FROM attachment WHERE id = 'with-url'").fetchone()
    assert downloaded is not None and downloaded["local_path"] == "4242/with-url"
