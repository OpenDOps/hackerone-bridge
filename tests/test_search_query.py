"""Tests for the report filter grammar: parsing the design's example and rendering each term to SQL."""

from __future__ import annotations

import pytest

from h1bridge.search import query


def test_parses_the_designs_example() -> None:
    """Test flow:
    1. Parse the design's example expression.
    2. Assert every field lands on the Filters.
    """
    filters = query.parse_filters(
        "state in (resolved, triaged) and rewarded and component = devshard and submitted after 2026-11-01"
    )
    assert filters.states == ["resolved", "triaged"]
    assert filters.rewarded is True
    assert filters.component == "devshard"
    assert filters.submitted_after == "2026-11-01"


def test_each_term_type_renders_the_right_fragment() -> None:
    """Test flow:
    1. Build a Filters with one value in each field.
    2. Render it with to_where.
    3. Assert the SQL fragment and parameters carry every clause.
    """
    filters = query.Filters(
        states=["resolved", "triaged"],
        rewarded=True,
        component="devshard",
        kind="privilege-escalation",
        scope_id="s1",
        severity="high",
        submitted_after="2026-11-01",
    )
    where, parameters = query.to_where(filters)
    assert "r.state IN (?, ?)" in where
    assert "(r.bounty_awarded_at IS NOT NULL OR r.swag_awarded_at IS NOT NULL)" in where
    assert "e.component = ?" in where
    assert "e.kind = ?" in where
    assert "r.scope_id = ?" in where
    assert "r.severity_rating = ?" in where
    assert "substr(r.submitted_at, 1, 10) >= ?" in where
    assert parameters == ["resolved", "triaged", "devshard", "privilege-escalation", "s1", "high", "2026-11-01"]


def test_rewarded_false_negates_the_predicate() -> None:
    """Test flow:
    1. Parse ``rewarded = false``.
    2. Render it.
    3. Assert the SQL negates the award predicate.
    """
    filters = query.parse_filters("rewarded = false")
    where, parameters = query.to_where(filters)
    assert "NOT (r.bounty_awarded_at IS NOT NULL OR r.swag_awarded_at IS NOT NULL)" in where
    assert parameters == []


def test_state_equals_and_bare_rewarded() -> None:
    """Test flow:
    1. Parse ``state = new and rewarded``.
    2. Assert a single-state list and rewarded true.
    """
    filters = query.parse_filters("state = new and rewarded")
    assert filters.states == ["new"]
    assert filters.rewarded is True


def test_unknown_term_raises_filter_error() -> None:
    """Test flow:
    1. Parse an expression with a term the grammar does not know.
    2. Assert a FilterError names it.
    """
    with pytest.raises(query.FilterError) as error:
        query.parse_filters("component = devshard and author = alice")
    assert "author = alice" in str(error.value)


def test_empty_expression_yields_1_equals_1() -> None:
    """Test flow:
    1. Parse an empty expression.
    2. Render it.
    3. Assert the where is the bare 1=1 prefix with no parameters.
    """
    filters = query.parse_filters("")
    where, parameters = query.to_where(filters)
    assert where == "1=1"
    assert parameters == []
