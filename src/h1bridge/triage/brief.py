"""The triage brief: counts and one line per new report (docs/design.md §6.5)."""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

import orjson

from h1bridge.store import repository

SEVERITY_ORDER = ("critical", "high", "medium", "low", "none", "unrated")
COUNT_DIMENSIONS = ("component", "scope", "severity", "kind")
REGRESSION_STATES = frozenset({"closed", "resolved"})
UNMAPPED_COMPONENT = "unmapped"
UNSCOPED = "unscoped"
UNRATED_SEVERITY = "unrated"
UNKNOWN_KIND = "unknown"
NO_SUMMARY = "(no summary)"
NO_TITLE = "(no title)"
MAXIMUM_LINE_LENGTH = 300
MAXIMUM_TITLE_LENGTH = 90
MAXIMUM_LABEL_LENGTH = 50
MINIMUM_SUMMARY_LENGTH = 40
MAXIMUM_LISTED_REPORTS = 1000
MAXIMUM_LISTED_JOBS = 1000
ELLIPSIS = "..."
SENTENCE_BOUNDARY = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9])")
MARKUP_OPENING = re.compile(r"<(?=[A-Za-z/!])")

NEW_REPORTS_QUERY = """
SELECT r.id, r.title, r.severity_rating, e.component, e.kind, e.summary_short, s.asset_identifier
FROM report r
LEFT JOIN report_enrichment e ON e.report_id = r.id
LEFT JOIN structured_scope s ON s.id = r.scope_id
WHERE (r.state IN ('new', 'pending-program-review') OR r.triaged_at IS NULL)
  AND (:since IS NULL OR julianday(COALESCE(r.first_seen_at, r.submitted_at, r.created_at)) >= julianday(:since))
ORDER BY julianday(COALESCE(r.first_seen_at, r.submitted_at, r.created_at)), r.id
"""

BEST_DUPLICATE_QUERY = """
SELECT d.candidate_id, d.judge_verdict, d.judge_confidence, r.state AS candidate_state
FROM duplicate_candidate d
JOIN report r ON r.id = d.candidate_id
WHERE d.report_id = ? AND d.judge_verdict = 'duplicate' AND COALESCE(d.decided, '') NOT IN ('rejected', 'superseded')
ORDER BY d.judge_confidence DESC, d.fused_rank, d.candidate_id
LIMIT 1
"""

NEEDS_OPERATOR_QUERY = """
SELECT DISTINCT r.id FROM job j JOIN report r ON r.id = j.key WHERE j.state = 'needs_operator' ORDER BY r.id LIMIT ?
"""


@dataclass
class BriefResult:
    brief_id: int | None
    markdown: str
    summary: dict[str, Any]
    since_watermark: str | None
    until_watermark: str


def _sanitize(text: str | None) -> str:
    """Flatten untrusted report text to one printable field without column separators, links or HTML."""
    printable = "".join(character if character.isprintable() else " " for character in text or "")
    flattened = " ".join(printable.split()).replace("|", "/").replace("](", "] (")
    return MARKUP_OPENING.sub("< ", flattened)


def _truncate(text: str, maximum_length: int) -> str:
    if len(text) <= maximum_length:
        return text
    head = text[: maximum_length - len(ELLIPSIS) + 1]
    boundary = head.rfind(" ")
    return head[: boundary if boundary > 0 else -1].rstrip() + ELLIPSIS


def _extract_first_sentence(text: str | None) -> str:
    return SENTENCE_BOUNDARY.split(_sanitize(text), maxsplit=1)[0] or NO_SUMMARY


def _severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else SEVERITY_ORDER.index(UNRATED_SEVERITY)


def _classify(row: sqlite3.Row) -> dict[str, str]:
    return {
        "component": row["component"] or UNMAPPED_COMPONENT,
        "scope": row["asset_identifier"] or UNSCOPED,
        "severity": row["severity_rating"] or UNRATED_SEVERITY,
        "kind": row["kind"] or UNKNOWN_KIND,
    }


def _count_values(dimension: str, values: list[str]) -> dict[str, int]:
    def order(item: tuple[str, int]) -> tuple[int, str]:
        value, count = item
        return (_severity_rank(value) if dimension == "severity" else -count, value)

    return dict(sorted(Counter(values).items(), key=order))


def _format_line(row: sqlite3.Row, categories: dict[str, str], duplicate: sqlite3.Row | None) -> str:
    title = _truncate(_sanitize(row["title"]) or NO_TITLE, MAXIMUM_TITLE_LENGTH)
    fields = [str(row["id"]), title]
    fields += [
        _truncate(_sanitize(categories[name]), MAXIMUM_LABEL_LENGTH) for name in ("component", "scope", "severity")
    ]
    markers: list[str] = []
    if duplicate is not None:
        confidence = duplicate["judge_confidence"]
        shown_confidence = "?" if confidence is None else f"{confidence:.2f}"
        markers.append(f"dup: {duplicate['candidate_id']} {duplicate['judge_verdict']} {shown_confidence}")
        if duplicate["candidate_state"] in REGRESSION_STATES:
            markers.append("regression: yes")
    used_length = len(" | ".join([*fields, "", *markers]))
    summary_length = max(MINIMUM_SUMMARY_LENGTH, MAXIMUM_LINE_LENGTH - used_length)
    summary = _truncate(_extract_first_sentence(row["summary_short"]), summary_length)
    return " | ".join([*fields, summary, *markers])


def _render_markdown(summary: dict[str, Any], lines: list[str], since: str | None, until: str) -> str:
    output = [f"# Triage brief {until}", "", "## Counts", "", "| Dimension | New reports |", "| --- | --- |"]
    for dimension in COUNT_DIMENSIONS:
        counts = summary["counts"][dimension]
        cell = ", ".join(f"{_sanitize(value)} {count}" for value, count in counts.items())
        output.append(f"| {dimension} | {cell or 'None.'} |")
    output += ["", f"## New reports ({summary['report_count']})", ""]
    output += [f"{rank}. {line}" for rank, line in enumerate(lines, start=1)] or ["None."]
    if summary["omitted_count"]:
        output += ["", f"{summary['omitted_count']} further reports of lower severity are not listed."]
    for heading, key in (("Possible regressions", "regressions"), ("Needs operator", "needs_operator")):
        output += ["", f"## {heading}", ""]
        output += [f"- {report_id}" for report_id in summary[key]] or ["None."]
    output += ["", f"Since: {since or 'the beginning'}", ""]
    return "\n".join(output)


def build_brief(
    conn: sqlite3.Connection, *, since: str | None = None, now: Callable[[], str] = repository.utc_now
) -> BriefResult:
    """Build and persist the brief of the new reports submitted at or after ``since`` (all of them when None).

    Raises ValueError when ``since`` is not an ISO 8601 timestamp.
    """
    if since is not None:
        datetime.fromisoformat(since)
    until = now()
    rows = conn.execute(NEW_REPORTS_QUERY, {"since": since}).fetchall()
    entries = [(row, _classify(row), conn.execute(BEST_DUPLICATE_QUERY, (row["id"],)).fetchone()) for row in rows]
    entries.sort(key=lambda entry: _severity_rank(entry[1]["severity"]))
    listed = entries[:MAXIMUM_LISTED_REPORTS]
    lines = [_format_line(row, categories, duplicate) for row, categories, duplicate in listed]
    summary: dict[str, Any] = {
        "counts": {
            dimension: _count_values(dimension, [categories[dimension] for _, categories, _ in entries])
            for dimension in COUNT_DIMENSIONS
        },
        "report_count": len(entries),
        "omitted_count": len(entries) - len(listed),
        "regressions": [
            str(row["id"])
            for row, _, duplicate in entries
            if duplicate is not None and duplicate["candidate_state"] in REGRESSION_STATES
        ],
        "needs_operator": [str(row["id"]) for row in conn.execute(NEEDS_OPERATOR_QUERY, (MAXIMUM_LISTED_JOBS,))],
    }
    with repository.transaction(conn):
        cursor = conn.execute(
            "INSERT INTO triage_brief(since_watermark, until_watermark, created_at, summary_json) VALUES (?, ?, ?, ?)",
            (since, until, until, orjson.dumps(summary).decode()),
        )
        brief_id = cursor.lastrowid
        conn.executemany(
            "INSERT INTO triage_brief_item(brief_id, report_id, line, rank) VALUES (?, ?, ?, ?)",
            [
                (brief_id, row["id"], line, rank)
                for rank, ((row, _, _), line) in enumerate(zip(listed, lines, strict=True), start=1)
            ],
        )
    markdown = _render_markdown(summary, lines, since, until)
    return BriefResult(brief_id, markdown, summary, since, until)


def latest_watermark(conn: sqlite3.Connection) -> str | None:
    """The until_watermark of the newest persisted brief."""
    row = conn.execute(
        "SELECT until_watermark FROM triage_brief WHERE until_watermark IS NOT NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return None if row is None else str(row["until_watermark"])


def brief_last(conn: sqlite3.Connection, *, now: Callable[[], str] = repository.utc_now) -> BriefResult:
    """Build the brief of the reports submitted since the previous brief."""
    return build_brief(conn, since=latest_watermark(conn), now=now)


def brief_to_json(result: BriefResult) -> str:
    return orjson.dumps(asdict(result), option=orjson.OPT_INDENT_2).decode()
