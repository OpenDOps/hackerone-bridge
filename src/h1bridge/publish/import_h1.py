"""Import one review finding as a HackerOne report (docs/publishing.md §6.3, §7).

The import creates the report on HackerOne only; the local ``finding_link`` row needs a ``report`` row
that a later sync creates, so a missing one raises ``FindingLinkError``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from h1bridge.h1.attachments import upload_path
from h1bridge.h1.client import H1Client
from h1bridge.h1.scopes import weaknesses
from h1bridge.publish.actions import PlannedAction, PublishExecutor
from h1bridge.publish.templates import PublicationFields, import_report_body
from h1bridge.store.repository import transaction, utc_now

IMPORT_STEP = "import-h1"
REPORTS_ENDPOINT = "/reports"
LINK_TYPE_IMPORTED = "imported"
SOURCE_PREFIX = "hackerone-bridge/review:"
PLACEHOLDER_GHSA = "GHSA-xxxx-xxxx-xxxx"


class FindingLinkError(Exception):
    """The ``finding_link`` row could not be written because its report row does not exist locally yet."""


@dataclass
class ImportFinding:
    review_run_id: str
    review_issue_id: str
    title: str
    summary: str
    impact: str
    severity_rating: str
    cwe: str | None
    where: str
    flow: str
    evidence: str
    fix: str
    attachment_paths: list[Path] = field(default_factory=list)


@dataclass
class ImportResult:
    executed: bool
    skipped_reason: str | None
    report_id: str | None
    attachment_ids: list[str]
    request_hash: str
    preview: str | None


def resolve_weakness_id(client: H1Client, handle: str, cwe: str | None) -> str | None:
    """The weakness id whose ``external_id`` equals the CWE case-insensitively, or ``None`` when absent."""
    if cwe is None:
        return None
    wanted = cwe.lower()
    for item in weaknesses(client, handle):
        external_id = (item.get("attributes") or {}).get("external_id")
        if external_id is not None and str(external_id).lower() == wanted:
            return str(item["id"])
    return None


def import_finding(
    client: H1Client,
    handle: str,
    finding: ImportFinding,
    conn: sqlite3.Connection,
    executor: PublishExecutor,
    *,
    structured_scope_id: str | None,
    yes: bool,
    source_prefix: str = SOURCE_PREFIX,
    now: Callable[[], str] = utc_now,
) -> ImportResult:
    """Import ``finding`` as a report: upload its proofs, POST /reports, then link it once a local report row exists."""
    fields = PublicationFields(
        report_id="",
        title=finding.title,
        component="",
        kind="",
        cwe=finding.cwe,
        severity=finding.severity_rating,
        summary_short=finding.summary,
        impact_summary=finding.impact,
        attack_path="",
        affected_range=None,
        patched_versions=None,
        release_tag=None,
        fix_url=None,
        report_url="",
        reporter_handle=None,
        ghsa_id=PLACEHOLDER_GHSA,
        cve_id=None,
    )
    markdown_body = import_report_body(
        fields,
        where=finding.where,
        flow=finding.flow,
        evidence=finding.evidence,
        fix=finding.fix,
    )

    attachment_ids: list[str] = []
    if yes:
        attachment_ids = [upload_path(client, path) for path in finding.attachment_paths]

    attributes: dict[str, Any] = {
        "team_handle": handle,
        "title": finding.title,
        "vulnerability_information": markdown_body,
        "impact": finding.impact,
        "severity_rating": finding.severity_rating,
        "source": source_prefix + finding.review_run_id,
        "attachment_ids": attachment_ids,
    }
    weakness_id = resolve_weakness_id(client, handle, finding.cwe)
    if weakness_id is not None:
        attributes["weakness_id"] = weakness_id
    if structured_scope_id is not None:
        attributes["structured_scope_id"] = structured_scope_id

    action = PlannedAction(
        step=IMPORT_STEP,
        target="h1",
        method="POST",
        endpoint=REPORTS_ENDPOINT,
        body={"data": {"type": "report", "attributes": attributes}},
        response_id_path="data.id",
    )
    result = executor.execute(action, yes=yes)
    if result.executed and result.response_id is not None:
        _insert_finding_link(conn, finding, result.response_id, now=now)
    return ImportResult(
        executed=result.executed,
        skipped_reason=result.skipped_reason,
        report_id=result.response_id,
        attachment_ids=attachment_ids,
        request_hash=result.request_hash,
        preview=result.preview,
    )


def _insert_finding_link(
    conn: sqlite3.Connection,
    finding: ImportFinding,
    report_id: str,
    *,
    now: Callable[[], str],
) -> None:
    exists = conn.execute("SELECT 1 FROM report WHERE id = ?", (report_id,)).fetchone()
    if exists is None:
        raise FindingLinkError(
            f"cannot link review {finding.review_run_id}/{finding.review_issue_id} to HackerOne report {report_id}:"
            " no local report row yet; run h1b sync so the imported report exists before linking"
        )
    with transaction(conn):
        conn.execute(
            "INSERT INTO finding_link(review_run_id, review_issue_id, h1_report_id, link_type, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (finding.review_run_id, finding.review_issue_id, report_id, LINK_TYPE_IMPORTED, now()),
        )
