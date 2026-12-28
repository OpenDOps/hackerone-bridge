"""Tests for the titles-only known-findings export."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from h1bridge.export import known
from h1bridge.store import repository

CREATED_AT = "2026-12-01T00:00:00+00:00"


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
    component: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO report(id, program_handle, title, state, submitted_at, first_seen_at)"
        " VALUES (?, 'gonka', ?, ?, ?, ?)",
        (report_id, title, state, submitted_at, submitted_at),
    )
    if component is not None:
        conn.execute(
            "INSERT INTO report_enrichment(report_id, component, input_hash, created_at) VALUES (?, ?, 'hash', ?)",
            (report_id, component, CREATED_AT),
        )


def insert_fixtures(conn: sqlite3.Connection) -> None:
    with repository.transaction(conn):
        insert_report(
            conn,
            "3",
            title="Late devshard finding",
            state="resolved",
            submitted_at="2026-03-01T00:00:00.000Z",
            component="devshard",
        )
        insert_report(
            conn,
            "1",
            title="Early\tdevshard\nfinding",
            state="new",
            submitted_at="2026-01-01T00:00:00.000Z",
            component="devshard",
        )
        insert_report(
            conn,
            "2",
            title="Chain finding",
            state="resolved",
            submitted_at="2026-02-01T00:00:00.000Z",
            component="chain",
        )
        insert_report(
            conn,
            "4",
            title="Late devshard finding",
            state="duplicate",
            submitted_at="2026-04-01T00:00:00.000Z",
            component="devshard",
        )
        insert_report(conn, "5", title=" \t\n", state="new", submitted_at="2026-05-01T00:00:00.000Z")
        insert_report(conn, "6", title="# Heading style title", state="new", submitted_at="2026-06-01T00:00:00.000Z")


def test_known_titles_are_one_line_distinct_and_oldest_first(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert reports with a tab and newline in a title, a repeated title, a blank title and a title starting with #.
    2. Export without filters.
    3. Check that every state is selected, each title is one line, ordered by submission and listed once.
    """
    insert_fixtures(connection)

    assert known.known_titles(connection) == [
        "Early devshard finding",
        "Chain finding",
        "Late devshard finding",
        "Heading style title",
    ]


def test_known_titles_filter_by_component_and_state(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert the fixtures.
    2. Export with a component filter, a state filter and both.
    3. Check that each export holds only the matching titles in order.
    """
    insert_fixtures(connection)

    assert known.known_titles(connection, component="devshard") == ["Early devshard finding", "Late devshard finding"]
    assert known.known_titles(connection, state="resolved") == ["Chain finding", "Late devshard finding"]
    assert known.known_titles(connection, component="devshard", state="resolved") == ["Late devshard finding"]


def test_known_titles_respect_the_limit(connection: sqlite3.Connection) -> None:
    """Test flow:
    1. Insert the fixtures.
    2. Export with a limit of two.
    3. Check that only the two oldest titles are returned.
    """
    insert_fixtures(connection)

    assert known.known_titles(connection, limit=2) == ["Early devshard finding", "Chain finding"]


def test_write_known_writes_one_title_per_line(tmp_path: Path) -> None:
    """Test flow:
    1. Write two titles into a file under a directory that does not exist yet.
    2. Check the returned count and the file content with its trailing newline.
    """
    path = tmp_path / "exports" / "known.txt"

    assert known.write_known(path, ["First finding", "Second finding"]) == 2
    assert path.read_text(encoding="utf-8") == "First finding\nSecond finding\n"
