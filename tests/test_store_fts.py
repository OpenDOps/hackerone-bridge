"""Tests for the FTS5 report index: indexing, identifier tokens, BM25 ordering and hostile input."""

from __future__ import annotations

from pathlib import Path

import pytest

from h1bridge.store import fts, repository

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"


@pytest.fixture
def conn(tmp_path: Path):
    connection = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    yield connection
    connection.close()


def insert_report(conn, report_id: str, title: str) -> None:
    conn.execute(
        "INSERT INTO report(id, program_handle, title, state, first_seen_at)"
        " VALUES (?, 'gonka', ?, 'new', '2026-12-01T00:00:00+00:00')",
        (report_id, title),
    )


def insert_body(conn, report_id: str, text: str) -> None:
    conn.execute("INSERT INTO report_body(report_id, text_plain) VALUES (?, ?)", (report_id, text))


def insert_summary(conn, report_id: str, summary_short: str, impact_summary: str) -> None:
    conn.execute(
        "INSERT INTO report_enrichment(report_id, summary_short, impact_summary, input_hash, created_at)"
        " VALUES (?, ?, ?, 'hash', '2026-12-02T00:00:00+00:00')",
        (report_id, summary_short, impact_summary),
    )


def insert_text_attachment(conn, report_id: str, attachment_id: str, text: str) -> None:
    conn.execute(
        "INSERT INTO attachment(id, report_id, file_name, content_type, file_size, text_extracted)"
        " VALUES (?, ?, 'poc.txt', 'text/plain', 1, ?)",
        (attachment_id, report_id, text),
    )


def test_index_report_indexes_body_and_text_attachment(conn) -> None:
    """Test flow:
    1. Insert a report with a title, a body and a text attachment.
    2. Index the report.
    3. Assert words from the body and the attachment both match, and the summary joins short and impact.
    """
    insert_report(conn, "4242", "Settlement overflow")
    insert_body(conn, "4242", "a uint32 overflow in the settle aggregate")
    insert_summary(conn, "4242", "Settlement overflow", "tokens lost per slot")
    insert_text_attachment(conn, "4242", "att1", "the proof of concept triggers via MsgSettle")

    assert fts.index_report(conn, "4242") is True

    assert [hit.report_id for hit in fts.search_fts(conn, "uint32")] == ["4242"]
    assert [hit.report_id for hit in fts.search_fts(conn, "MsgSettle")] == ["4242"]
    hit = fts.search_fts(conn, "overflow")[0]
    assert hit.summary == "Settlement overflow — tokens lost per slot"


def test_identifier_tokens_land_whole(conn) -> None:
    """Test flow:
    1. Insert a report whose body carries CVE-2021-1234 and a path x/inference/keeper/foo.go.
    2. Index the report.
    3. Assert both identifiers are in report_token as whole lowercase tokens.
    """
    insert_report(conn, "4242", "A path traversal")
    insert_body(conn, "4242", "tracked as CVE-2021-1234 in x/inference/keeper/foo.go")

    assert fts.index_report(conn, "4242") is True

    tokens = {str(row["token"]) for row in conn.execute("SELECT token FROM report_token WHERE report_id = '4242'")}
    assert "cve-2021-1234" in tokens
    assert "x/inference/keeper/foo.go" in tokens


def test_reindexing_twice_yields_one_row(conn) -> None:
    """Test flow:
    1. Insert a report with a body.
    2. Index it twice.
    3. Assert report_fts holds exactly one row for the report.
    """
    insert_report(conn, "4242", "Settlement overflow")
    insert_body(conn, "4242", "a uint32 overflow")

    assert fts.index_report(conn, "4242") is True
    assert fts.index_report(conn, "4242") is True

    count = conn.execute("SELECT COUNT(*) AS n FROM report_fts WHERE report_id = '4242'").fetchone()["n"]
    assert count == 1


def test_search_fts_hostile_input_returns_empty(conn) -> None:
    """Test flow:
    1. Index a report with a body.
    2. Search with a lone double quote and a lone asterisk.
    3. Assert both return an empty list instead of raising.
    """
    insert_report(conn, "4242", "Settlement overflow")
    insert_body(conn, "4242", "a uint32 overflow")

    assert fts.index_report(conn, "4242") is True

    assert fts.search_fts(conn, '"') == []
    assert fts.search_fts(conn, "*") == []


def test_search_fts_bm25_orders_by_frequency(conn) -> None:
    """Test flow:
    1. Index one report that mentions overflow once and another that mentions it many times.
    2. Search for overflow.
    3. Assert the more frequent report ranks first with a higher score.
    """
    insert_report(conn, "r1", "Settlement bug")
    insert_body(conn, "r1", "a uint32 overflow in the settle call")
    insert_report(conn, "r2", "Overflow everywhere")
    insert_body(conn, "r2", "overflow overflow overflow overflow overflow")

    assert fts.index_report(conn, "r1") is True
    assert fts.index_report(conn, "r2") is True

    hits = fts.search_fts(conn, "overflow")
    assert [hit.report_id for hit in hits] == ["r2", "r1"]
    assert hits[0].score > hits[1].score


def test_v2_migration_adds_attachment_columns(conn) -> None:
    """Test flow:
    1. Open a fresh database with migrations.
    2. Read the attachment columns.
    3. Assert expiring_url and text_extracted exist.
    """
    columns = {str(row["name"]) for row in conn.execute("PRAGMA table_info(attachment)")}
    assert {"expiring_url", "text_extracted"} <= columns
