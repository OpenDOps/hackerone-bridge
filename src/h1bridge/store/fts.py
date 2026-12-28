"""The FTS5 report index (docs/design.md §6.3): rebuild a report's lexical rows and answer BM25 queries.

``report_fts`` holds the searchable text (title, summary, body plus attachment text); ``report_token`` holds the
exact identifier tokens (CVE, GHSA and CWE ids, file paths, endpoints, message types) so they can be matched whole.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass

SEARCH_LIMIT = 20

_WORD_PATTERN = re.compile(r"[A-Za-z0-9_]+")
_IDENTIFIER_CHARS = "/.:-"


@dataclass
class FtsHit:
    report_id: str
    score: float
    title: str
    summary: str


def _identifier_tokens(text: str) -> set[str]:
    """The lowercase tokens of ``text``: every word, plus whitespace-delimited runs containing a path or id char."""
    tokens: set[str] = set()
    for match in _WORD_PATTERN.findall(text):
        tokens.add(match.lower())
    for word in text.split():
        if any(character in word for character in _IDENTIFIER_CHARS):
            tokens.add(word.lower())
    return tokens


def index_report(conn: sqlite3.Connection, report_id: str) -> bool:
    """Rebuild the report's FTS and token rows; return False when the report id has no report row."""
    report = conn.execute("SELECT title FROM report WHERE id = ?", (report_id,)).fetchone()
    if report is None:
        return False
    title = str(report["title"] or "")

    summary_parts: list[str] = []
    enrichment = conn.execute(
        "SELECT summary_short, impact_summary FROM report_enrichment WHERE report_id = ?", (report_id,)
    ).fetchone()
    if enrichment is not None:
        if enrichment["summary_short"]:
            summary_parts.append(str(enrichment["summary_short"]))
        if enrichment["impact_summary"]:
            summary_parts.append(str(enrichment["impact_summary"]))
    summary = " — ".join(summary_parts)

    body_parts: list[str] = []
    body = conn.execute("SELECT text_plain FROM report_body WHERE report_id = ?", (report_id,)).fetchone()
    if body is not None and body["text_plain"]:
        body_parts.append(str(body["text_plain"]))
    for row in conn.execute(
        "SELECT text_extracted FROM attachment WHERE report_id = ? AND text_extracted IS NOT NULL ORDER BY id",
        (report_id,),
    ):
        body_parts.append(str(row["text_extracted"]))
    body_text = "\n".join(body_parts)

    conn.execute("DELETE FROM report_fts WHERE report_id = ?", (report_id,))
    conn.execute("DELETE FROM report_token WHERE report_id = ?", (report_id,))
    conn.execute(
        "INSERT INTO report_fts(report_id, title, summary, body) VALUES (?, ?, ?, ?)",
        (report_id, title, summary, body_text),
    )
    for token in _identifier_tokens(f"{title}\n{summary}\n{body_text}"):
        conn.execute("INSERT OR IGNORE INTO report_token(report_id, token) VALUES (?, ?)", (report_id, token))
    return True


def reindex_all(conn: sqlite3.Connection) -> int:
    """Index every report; returns the number indexed."""
    report_ids = [str(row["id"]) for row in conn.execute("SELECT id FROM report")]
    indexed = 0
    for report_id in report_ids:
        if index_report(conn, report_id):
            indexed += 1
    return indexed


def _query_terms(query: str) -> list[str]:
    terms: list[str] = []
    for word in query.split():
        if not any(character.isalnum() or character == "_" for character in word):
            continue
        terms.append(word.replace('"', '""'))
    return terms


def search_fts(conn: sqlite3.Connection, query: str, *, limit: int = SEARCH_LIMIT) -> list[FtsHit]:
    """BM25 search over the indexed reports; each term is a quoted phrase (implicit AND), best first."""
    terms = _query_terms(query)
    if not terms:
        return []
    match = " ".join(f'"{term}"' for term in terms)
    rows = conn.execute(
        "SELECT report_id, bm25(report_fts) AS rank, title, summary FROM report_fts"
        " WHERE report_fts MATCH ? ORDER BY rank LIMIT ?",
        (match, limit),
    )
    return [
        FtsHit(
            report_id=str(row["report_id"]),
            score=-float(row["rank"]),
            title=str(row["title"]),
            summary=str(row["summary"]),
        )
        for row in rows
    ]
