"""Token accounting and the daily budget (``llm.daily_token_budget``)."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

from h1bridge.store import repository
from h1bridge.store.repository import transaction


class TokenBudget:
    def __init__(
        self, conn: sqlite3.Connection, *, daily_budget: int, now: Callable[[], str] = repository.utc_now
    ) -> None:
        self._conn = conn
        self._daily_budget = daily_budget
        self._now = now

    def record(
        self,
        *,
        task: str,
        model: str,
        ok: bool,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        latency_ms: int | None = None,
        prompt_version: str | None = None,
        input_hash: str | None = None,
    ) -> None:
        with transaction(self._conn):
            self._conn.execute(
                "INSERT INTO llm_call(ts, task, model, prompt_version, input_hash, prompt_tokens,"
                " completion_tokens, latency_ms, ok) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self._now(),
                    task,
                    model,
                    prompt_version,
                    input_hash,
                    prompt_tokens,
                    completion_tokens,
                    latency_ms,
                    int(ok),
                ),
            )

    def spent_today(self) -> int:
        today = self._now()[:10]
        row = self._conn.execute(
            "SELECT COALESCE(SUM(COALESCE(prompt_tokens, 0) + COALESCE(completion_tokens, 0)), 0) AS spent"
            " FROM llm_call WHERE substr(ts, 1, 10) = ?",
            (today,),
        ).fetchone()
        return int(row["spent"]) if row else 0

    def exhausted(self) -> bool:
        return self.spent_today() >= self._daily_budget
