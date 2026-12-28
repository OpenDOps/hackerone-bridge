"""The JSONL audit trail writer and reader (``log/audit.jsonl``)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import orjson

from h1bridge.store.repository import utc_now


class AuditLog:
    def __init__(self, path: Path, *, now: Callable[[], str] = utc_now) -> None:
        self._path = path
        self._now = now

    def log(self, actor: str, action: str, target: str | None = None, **fields: Any) -> None:
        """Append one event; the caller decides the fields and never passes credentials."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        event: dict[str, Any] = {"ts": self._now(), "actor": actor, "action": action}
        if target is not None:
            event["target"] = target
        event.update(fields)
        with self._path.open("ab") as handle:
            handle.write(orjson.dumps(event) + b"\n")

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        if not self._path.exists():
            return []
        lines = self._path.read_bytes().splitlines()
        return [orjson.loads(line) for line in lines[-limit:]]
