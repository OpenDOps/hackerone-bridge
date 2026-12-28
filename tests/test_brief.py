"""Tests for the triage brief."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import orjson
import pytest

from h1bridge.store import repository
from h1bridge.triage import brief

SINCE = "2026-12-01T00:00:00+00:00"
FIRST_RUN = "2026-12-20T00:00:00+00:00"
SECOND_RUN = "2026-12-21T00:00:00+00:00"


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    conn = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=repository.default_migrations_dir())
    yield conn
    conn.close()


def insert_report(
    conn: sqlite3.Connection,
    report_id: str,
    *,
    title: str,
    state: str,
    submitted_at: str,
    triaged_at: str | None = None,
    severity: str | None = None,
    scope_id: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO report(id, program_handle, title, state, created_at, submitted_at, triaged_at,"
        " severity_rating, scope_id, first_seen_at) VALUES (?, 'gonka', ?, ?, ?, ?, ?, ?, ?, ?)",
        (report_id, title, state, submitted_at, submitted_at, triaged_at, severity, scope_id, submitted_at),
    )


def insert_fixtures(conn: sqlite3.Connection) -> None:
    with repository.transaction(conn):
        conn.execute(
            "INSERT INTO structured_scope(id, program_handle, asset_identifier)"
            " VALUES ('scope-1', 'gonka', 'github.com/gonka-ai/gonka')"
        )
        insert_report(
            conn,
            "4242",
            title="Settlement\toverflow | in\nslot cost",
            state="new",
            submitted_at="2026-12-10T10:00:00.000Z",
            severity="low",
            scope_id="scope-1",
        )
        conn.execute(
            "INSERT INTO report_enrichment(report_id, component, kind, summary_short, input_hash, created_at)"
            " VALUES ('4242', 'devshard', 'overflow', 'The slot cost wraps, e.g. at 2^32. More text.', 'hash', ?)",
            (FIRST_RUN,),
        )
        insert_report(
            conn,
            "4243",
            title="Signature check skipped",
            state="pending-program-review",
            submitted_at="2026-12-12T10:00:00.000Z",
            severity="critical",
        )
        insert_report(
            conn,
            "4100",
            title="Old signature bypass",
            state="resolved",
            submitted_at="2026-10-01T10:00:00.000Z",
            triaged_at="2026-10-02T10:00:00.000Z",
        )
        insert_report(conn, "4001", title="Old untriaged", state="new", submitted_at="2026-11-01T10:00:00.000Z")
        insert_report(conn, "4002", title="Rejected twin", state="triaged", submitted_at="2026-09-01T10:00:00.000Z")
        conn.execute("UPDATE report SET triaged_at = submitted_at WHERE id = '4002'")
        conn.executemany(
            "INSERT INTO duplicate_candidate(report_id, candidate_id, judge_verdict, judge_confidence, decided)"
            " VALUES (?, ?, ?, ?, ?)",
            [
                ("4243", "4100", "duplicate", 0.91, None),
                ("4243", "4001", "related", 0.99, None),
                ("4242", "4002", "duplicate", 0.95, "rejected"),
            ],
        )
        conn.execute(
            "INSERT INTO job(kind, key, state, created_at) VALUES ('enrich', '4242', 'needs_operator', ?)",
            (FIRST_RUN,),
        )


def test_brief_counts_orders_marks_and_persists(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert two new reports, one old untriaged report, two triaged reports, duplicate candidates and a stuck job.
    2. Build the brief with a since that cuts the old report.
    3. Check the counts, the severity order, the duplicate and regression markers and the needs_operator list.
    4. Check that the brief and its ranked items are persisted.
    """
    insert_fixtures(connection)

    result = brief.build_brief(connection, since=SINCE, now=lambda: FIRST_RUN)

    assert result.summary["counts"] == {
        "component": {"devshard": 1, "unmapped": 1},
        "scope": {"github.com/gonka-ai/gonka": 1, "unscoped": 1},
        "severity": {"critical": 1, "low": 1},
        "kind": {"overflow": 1, "unknown": 1},
    }
    assert result.summary["regressions"] == ["4243"]
    assert result.summary["needs_operator"] == ["4242"]
    expected_lines = [
        "4243 | Signature check skipped | unmapped | unscoped | critical | (no summary)"
        " | dup: 4100 duplicate 0.91 | regression: yes",
        "4242 | Settlement overflow / in slot cost | devshard | github.com/gonka-ai/gonka | low"
        " | The slot cost wraps, e.g. at 2^32.",
    ]
    items = connection.execute(
        "SELECT report_id, line, rank FROM triage_brief_item WHERE brief_id = ? ORDER BY rank", (result.brief_id,)
    ).fetchall()
    assert [(item["report_id"], item["line"], item["rank"]) for item in items] == [
        ("4243", expected_lines[0], 1),
        ("4242", expected_lines[1], 2),
    ]
    assert f"1. {expected_lines[0]}\n2. {expected_lines[1]}\n" in result.markdown
    assert result.markdown.startswith(f"# Triage brief {FIRST_RUN}\n")
    assert "## Possible regressions\n\n- 4243\n" in result.markdown
    assert "## Needs operator\n\n- 4242\n" in result.markdown
    assert result.markdown.endswith(f"Since: {SINCE}\n")
    persisted = connection.execute("SELECT * FROM triage_brief WHERE id = ?", (result.brief_id,)).fetchone()
    assert (persisted["since_watermark"], persisted["until_watermark"]) == (SINCE, FIRST_RUN)
    assert orjson.loads(persisted["summary_json"]) == result.summary
    assert orjson.loads(brief.brief_to_json(result))["brief_id"] == result.brief_id


def test_brief_last_starts_at_the_previous_watermark(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert the fixtures and build the first brief without since, which lists every new report.
    2. Add a report submitted after the first brief.
    3. Call brief_last and check that it uses the previous until_watermark and lists only the added report.
    """
    insert_fixtures(connection)
    assert brief.latest_watermark(connection) is None
    first = brief.brief_last(connection, now=lambda: FIRST_RUN)
    assert first.summary["report_count"] == 3
    assert first.markdown.endswith("Since: the beginning\n")
    with repository.transaction(connection):
        insert_report(connection, "4300", title="Fresh report", state="new", submitted_at="2026-12-20T12:00:00.000Z")

    second = brief.brief_last(connection, now=lambda: SECOND_RUN)

    assert second.since_watermark == FIRST_RUN
    assert second.summary["report_count"] == 1
    assert "1. 4300 | Fresh report |" in second.markdown
    assert "4243 |" not in second.markdown
    assert "## Possible regressions\n\nNone.\n" in second.markdown
    assert brief.latest_watermark(connection) == SECOND_RUN


def test_brief_line_is_bounded_and_neutralizes_markup(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert a new report with a long title that holds a markdown image, an HTML tag and a terminal escape.
    2. Give it a long one-sentence summary.
    3. Check that the line stays within the cap, is cut at a word boundary and carries no live markup.
    """
    title = "![x](http://attacker.invalid/p) <img src=y> \x1b[31m " + "overflow " * 40
    with repository.transaction(connection):
        insert_report(connection, "1", title=title, state="new", submitted_at="2026-12-10T10:00:00.000Z")
        connection.execute(
            "INSERT INTO report_enrichment(report_id, summary_short, input_hash, created_at) VALUES ('1', ?, 'h', ?)",
            ("word " * 200, FIRST_RUN),
        )

    result = brief.build_brief(connection, now=lambda: FIRST_RUN)

    line = connection.execute("SELECT line FROM triage_brief_item").fetchone()["line"]
    assert len(line) <= brief.MAXIMUM_LINE_LENGTH
    assert "](" not in line and "<img" not in line and "\x1b" not in line
    assert " overflow... | unmapped" in line
    assert line.endswith(" word...")
    assert line in result.markdown


def test_brief_rejects_an_unparsable_since(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Build a brief with a since that is not a timestamp.
    2. Check that it raises and persists no brief.
    """
    with pytest.raises(ValueError):
        brief.build_brief(connection, since="yesterday", now=lambda: FIRST_RUN)

    assert connection.execute("SELECT COUNT(*) FROM triage_brief").fetchone()[0] == 0
