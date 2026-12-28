"""SQLite connection, migrations and small helpers (docs/design.md §5)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

MIGRATIONS_GLOB = "V*.sql"


def default_migrations_dir() -> Path:
    """The packaged migrations directory of this module."""
    return Path(__file__).resolve().parent / "migrations"


class StoreError(Exception):
    """The local store failed to open or migrate."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def fts5_available(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS temp.fts5_probe USING fts5(x)")
        conn.execute("DROP TABLE temp.fts5_probe")
    except sqlite3.OperationalError:
        return False
    return True


def apply_migrations(conn: sqlite3.Connection, migrations_dir: Path) -> list[str]:
    """Apply every unapplied ``V*.sql`` migration; returns the names it ran."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    conn.commit()
    applied = {int(row[0]) for row in conn.execute("SELECT version FROM schema_migrations")}
    ran: list[str] = []
    for migration in sorted(migrations_dir.glob(MIGRATIONS_GLOB)):
        version = int(migration.stem[1:].split("__", 1)[0])
        if version in applied:
            continue
        script = "BEGIN;\n" + migration.read_text(encoding="utf-8") + "\nCOMMIT;"
        try:
            conn.executescript(script)
        except sqlite3.Error as error:
            conn.execute("ROLLBACK")
            raise StoreError(f"migration {migration.name} failed: {error}") from None
        with transaction(conn):
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                (version, migration.name, utc_now()),
            )
        ran.append(migration.name)
    return ran


def connect(db_path: Path, *, migrations_dir: Path | None = None) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA synchronous = NORMAL")
    if migrations_dir is not None:
        apply_migrations(conn, migrations_dir)
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Commit on success, roll back on error."""
    with conn:
        yield conn
