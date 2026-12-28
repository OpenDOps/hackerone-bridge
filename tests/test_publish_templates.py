"""Tests for the advisory and HackerOne comment templates and the sanitizer."""

from __future__ import annotations

from typing import Any

from h1bridge.publish.templates import (
    PublicationFields,
    advisory_description,
    advisory_summary,
    h1_comment,
    import_report_body,
    sanitise,
)


def make_fields(**overrides: Any) -> PublicationFields:
    base: dict[str, Any] = {
        "report_id": "42",
        "title": "Unbounded settlement counts",
        "component": "inference-chain",
        "kind": "validation",
        "cwe": "CWE-190",
        "severity": "medium",
        "summary_short": "A per-slot bound is missing.",
        "impact_summary": "A host can block later settlements.",
        "attack_path": "Send many settlements in one epoch.",
        "affected_range": "< v0.2.19",
        "patched_versions": "0.2.19",
        "release_tag": "v0.2.19",
        "fix_url": "https://github.com/gonka-ai/gonka/pull/123",
        "report_url": "https://hackerone.com/reports/42",
        "reporter_handle": "alice",
        "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
        "cve_id": "CVE-2026-0001",
    }
    base.update(overrides)
    return PublicationFields(**base)


def test_advisory_summary_prefix_and_truncation() -> None:
    """Test flow:
    1. Summarize a short title and assert the prefix and title are joined unchanged.
    2. Summarize a long title and assert it is cut at a word boundary under 1024 characters with an ellipsis.
    """
    assert advisory_summary(make_fields(title="Short title")) == "[H1 #42] Short title"
    summary = advisory_summary(make_fields(title="shard " * 400))
    assert summary.startswith("[H1 #42] ")
    assert len(summary) <= 1024
    assert summary.endswith("...")
    assert summary[:-3].split()[-1] == "shard"


def test_advisory_description_section_order_and_report_url() -> None:
    """Test flow:
    1. Render the description for a complete set of fields.
    2. Assert the six section headings appear in the runbook order.
    3. Assert the report URL and the reporter handle appear.
    """
    description = advisory_description(make_fields())
    headings = [
        "## Impact",
        "## Attack path",
        "## Affected versions",
        "## Fix",
        "## References",
        "## Reported through HackerOne",
    ]
    positions = [description.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert "https://hackerone.com/reports/42" in description
    assert "Reported by alice" in description
    assert "(report 42)" in description


def test_advisory_description_omits_empty_sections() -> None:
    """Test flow:
    1. Render the description with empty impact, attack path, affected range and fix fields.
    2. Assert those four section headings are absent.
    3. Assert the references and reporter sections remain.
    """
    fields = make_fields(
        impact_summary="",
        attack_path="",
        affected_range=None,
        release_tag=None,
        fix_url=None,
    )
    description = advisory_description(fields)
    for heading in ("## Impact", "## Attack path", "## Affected versions", "## Fix"):
        assert heading not in description
    assert "## References" in description
    assert "## Reported through HackerOne" in description


def test_h1_comment_marker_url_and_cve_pending() -> None:
    """Test flow:
    1. Render the comment without a CVE and assert the marker, advisory URL and pending note.
    2. Render with a CVE and assert the id replaces the pending note and the thanks is present.
    """
    comment = h1_comment(make_fields(cve_id=None))
    assert comment.startswith("<!-- hackerone-bridge:advisory:GHSA-xxxx-xxxx-xxxx -->")
    assert "https://github.com/gonka-ai/gonka/security/advisories/GHSA-xxxx-xxxx-xxxx" in comment
    assert "(CVE pending)" in comment
    assert "Thank you for the report, alice" in comment

    with_cve = h1_comment(make_fields())
    assert "CVE-2026-0001" in with_cve
    assert "(CVE pending)" not in with_cve


def test_h1_comment_internal_drops_the_reporter_thanks() -> None:
    """Test flow:
    1. Render an internal comment.
    2. Assert the marker is present but the reporter-facing thanks is not.
    """
    comment = h1_comment(make_fields(), internal=True)
    assert comment.startswith("<!-- hackerone-bridge:advisory:")
    assert "Thank you for the report" not in comment


def test_sanitise_drops_secrets_and_collapses_blank_lines() -> None:
    """Test flow:
    1. Sanitize text with secret-bearing lines and a run of four blank lines.
    2. Assert the secret lines are gone and the blank run collapsed to a single blank line.
    """
    text = "Step one\nBearer ghp_xyz\nAKIA123 secret\n-----BEGIN PRIVATE KEY-----\n\n\n\n\nStep four"
    assert sanitise(text) == "Step one\n\nStep four"


def test_sanitise_drops_foreign_h1_markers_and_keeps_two_blank_lines() -> None:
    """Test flow:
    1. Sanitize text with a foreign H1 marker line and a run of two blank lines.
    2. Assert the marker line is gone and the two blank lines are preserved.
    """
    text = "Before\nSee [H1 #999] for the other report\n\n\nAfter"
    assert sanitise(text) == "Before\n\n\nAfter"


def test_import_report_body_has_the_five_sections() -> None:
    """Test flow:
    1. Render the import body with the four explicit sections.
    2. Assert the five headings appear in order and carry their content.
    """
    body = import_report_body(
        make_fields(),
        where="rules and paths",
        flow="the flow",
        evidence="the oracle test",
        fix="the fix",
    )
    headings = ["## Summary", "## Where", "## Flow", "## Evidence", "## Fix"]
    positions = [body.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert "rules and paths" in body
    assert "the oracle test" in body
