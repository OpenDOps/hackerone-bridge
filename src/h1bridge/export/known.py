"""The titles-only ``--known`` file of the review skill: questions, never conclusions (docs/design.md §6.6)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

DEFAULT_TITLE_LIMIT = 500
COMMENT_PREFIX = "#"


def _flatten(title: str) -> str:
    """One printable line that the reader of the known file does not ignore as a comment."""
    printable = "".join(character if character.isprintable() else " " for character in title)
    return " ".join(printable.split()).lstrip(f"{COMMENT_PREFIX} ")


def known_titles(
    conn: sqlite3.Connection,
    *,
    component: str | None = None,
    state: str | None = None,
    limit: int = DEFAULT_TITLE_LIMIT,
) -> list[str]:
    """Distinct report titles, oldest first, from at most ``limit`` reports.

    ``state=None`` selects every state; the caller filters, for example with ``state="resolved"``.
    """
    conditions = ["1 = 1"]
    parameters: list[str | int] = []
    if component is not None:
        conditions.append("e.component = ?")
        parameters.append(component)
    if state is not None:
        conditions.append("r.state = ?")
        parameters.append(state)
    rows = conn.execute(
        "SELECT r.title FROM report r LEFT JOIN report_enrichment e ON e.report_id = r.id"
        f" WHERE {' AND '.join(conditions)}"
        " ORDER BY COALESCE(r.submitted_at, r.created_at), r.id LIMIT ?",
        (*parameters, limit),
    )
    titles = (_flatten(str(row["title"])) for row in rows)
    return list(dict.fromkeys(title for title in titles if title))


def write_known(path: Path, titles: list[str]) -> int:
    """Write one title per line; returns the number of titles."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{title}\n" for title in titles), encoding="utf-8")
    return len(titles)
