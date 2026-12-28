"""The resumable job queue: one row of work per stage per key (docs/design.md §5)."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from h1bridge.store.repository import transaction, utc_now

JOB_PENDING = "pending"
JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_FAILED = "failed"
JOB_NEEDS_OPERATOR = "needs_operator"


@dataclass
class Job:
    id: int
    kind: str
    key: str
    state: str
    attempts: int


class JobQueue:
    def __init__(self, conn: sqlite3.Connection, *, now: Callable[[], str] = utc_now) -> None:
        self._conn = conn
        self._now = now

    def enqueue(self, kind: str, key: str) -> None:
        """Insert the job or reset an existing row to pending.

        A re-enqueue is a deliberate retry, so it also resets done jobs; the stage decides by its
        own idempotency.
        """
        with transaction(self._conn):
            self._conn.execute(
                "INSERT INTO job(kind, key, state, created_at) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(kind, key) DO UPDATE SET"
                " state = ?, attempts = 0, last_error = NULL, claimed_at = NULL, completed_at = NULL",
                (kind, key, JOB_PENDING, self._now(), JOB_PENDING),
            )

    def claim(self, kinds: Sequence[str]) -> Job | None:
        placeholders = ",".join("?" for _ in kinds)
        with transaction(self._conn):
            row = self._conn.execute(
                f"SELECT id, kind, key, attempts FROM job"
                f" WHERE state = ? AND kind IN ({placeholders}) ORDER BY id LIMIT 1",
                (JOB_PENDING, *kinds),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE job SET state = ?, attempts = attempts + 1, claimed_at = ? WHERE id = ?",
                (JOB_RUNNING, self._now(), row["id"]),
            )
        return Job(
            id=int(row["id"]),
            kind=str(row["kind"]),
            key=str(row["key"]),
            state=JOB_RUNNING,
            attempts=int(row["attempts"]) + 1,
        )

    def complete(self, job_id: int) -> None:
        with transaction(self._conn):
            self._conn.execute(
                "UPDATE job SET state = ?, completed_at = ? WHERE id = ?",
                (JOB_DONE, self._now(), job_id),
            )

    def fail(self, job_id: int, error: str) -> str:
        """Record the failure; past max_attempts the job waits for the operator instead of retrying."""
        with transaction(self._conn):
            row = self._conn.execute("SELECT attempts, max_attempts FROM job WHERE id = ?", (job_id,)).fetchone()
            exhausted = row is not None and int(row["attempts"]) >= int(row["max_attempts"])
            state = JOB_NEEDS_OPERATOR if exhausted else JOB_PENDING
            self._conn.execute("UPDATE job SET state = ?, last_error = ? WHERE id = ?", (state, error, job_id))
        return state

    def counts(self) -> dict[str, int]:
        rows = self._conn.execute("SELECT state, COUNT(*) AS n FROM job GROUP BY state").fetchall()
        return {str(row["state"]): int(row["n"]) for row in rows}
