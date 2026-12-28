"""The report filter grammar (docs/design.md §6.2, §6.3): parse an expression and turn it into SQL.

An expression is a set of AND-separated terms, e.g. ``state in (resolved, triaged) and rewarded and
component = devshard and submitted after 2026-11-01``. ``parse_filters`` reads the terms into a ``Filters``;
``to_where`` renders them as a ``WHERE`` fragment over ``report r LEFT JOIN report_enrichment e``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_AND_SPLIT = re.compile(r"\band\b", re.IGNORECASE)
_TRUE_WORDS = {"true", "1", "yes"}
_FALSE_WORDS = {"false", "0", "no"}
_DATE_PATTERN = r"\d{4}-\d{2}-\d{2}"


@dataclass
class Filters:
    states: list[str] = field(default_factory=list)
    rewarded: bool | None = None
    component: str | None = None
    kind: str | None = None
    scope_id: str | None = None
    severity: str | None = None
    submitted_after: str | None = None


@dataclass
class FilterError(ValueError):
    """A filter term the grammar does not recognize; ``term`` names it."""

    term: str

    def __str__(self) -> str:
        return f"unknown filter term: {self.term}"


def _assigned(term: str, keyword: str) -> str | None:
    pattern = re.compile(rf"^{re.escape(keyword)}\s*=\s*(.+)$", re.IGNORECASE)
    match = pattern.fullmatch(term)
    return match.group(1).strip() if match else None


def _parse_term(term: str, filters: Filters) -> None:
    state_value = _assigned(term, "state")
    if state_value is not None:
        filters.states = [state_value]
        return
    match = re.fullmatch(r"state\s+in\s*(.+)", term, flags=re.IGNORECASE)
    if match:
        values = match.group(1).strip()
        if values.startswith("(") and values.endswith(")"):
            values = values[1:-1]
        filters.states = [value.strip() for value in values.split(",") if value.strip()]
        return
    rewarded_value = _assigned(term, "rewarded")
    if rewarded_value is not None:
        lowered = rewarded_value.lower()
        if lowered in _TRUE_WORDS:
            filters.rewarded = True
            return
        if lowered in _FALSE_WORDS:
            filters.rewarded = False
            return
        raise FilterError(term=term)
    if re.fullmatch(r"rewarded", term, flags=re.IGNORECASE):
        filters.rewarded = True
        return
    component = _assigned(term, "component")
    if component is not None:
        filters.component = component
        return
    kind = _assigned(term, "kind")
    if kind is not None:
        filters.kind = kind
        return
    scope = _assigned(term, "scope")
    if scope is not None:
        filters.scope_id = scope
        return
    severity = _assigned(term, "severity")
    if severity is not None:
        filters.severity = severity
        return
    match = re.fullmatch(rf"submitted\s+after\s+({_DATE_PATTERN})", term, flags=re.IGNORECASE)
    if match:
        filters.submitted_after = match.group(1)
        return
    raise FilterError(term=term)


def parse_filters(expression: str) -> Filters:
    """Parse an AND-separated filter expression; an empty expression yields an empty ``Filters``."""
    filters = Filters()
    for raw_term in _AND_SPLIT.split(expression):
        term = raw_term.strip()
        if term:
            _parse_term(term, filters)
    return filters


def to_where(filters: Filters) -> tuple[str, list[Any]]:
    """The ``WHERE`` fragment (always ``1=1 AND ...``) and its parameters over the report/enrichment join."""
    clauses = ["1=1"]
    parameters: list[Any] = []
    if filters.states:
        placeholders = ", ".join("?" for _ in filters.states)
        clauses.append(f"r.state IN ({placeholders})")
        parameters.extend(filters.states)
    if filters.rewarded is True:
        clauses.append("(r.bounty_awarded_at IS NOT NULL OR r.swag_awarded_at IS NOT NULL)")
    elif filters.rewarded is False:
        clauses.append("NOT (r.bounty_awarded_at IS NOT NULL OR r.swag_awarded_at IS NOT NULL)")
    if filters.component is not None:
        clauses.append("e.component = ?")
        parameters.append(filters.component)
    if filters.kind is not None:
        clauses.append("e.kind = ?")
        parameters.append(filters.kind)
    if filters.scope_id is not None:
        clauses.append("r.scope_id = ?")
        parameters.append(filters.scope_id)
    if filters.severity is not None:
        clauses.append("r.severity_rating = ?")
        parameters.append(filters.severity)
    if filters.submitted_after is not None:
        clauses.append("substr(r.submitted_at, 1, 10) >= ?")
        parameters.append(filters.submitted_after)
    return " AND ".join(clauses), parameters
