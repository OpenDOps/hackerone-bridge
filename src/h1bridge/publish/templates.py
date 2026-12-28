"""Advisory and HackerOne comment templates (docs/publishing.md §6).

Pure, total functions over ``PublicationFields``: no I/O, deterministic output, so they are trivially
testable and safe to call on untrusted report text.
"""

from __future__ import annotations

from dataclasses import dataclass

SUMMARY_LIMIT = 1024
ADVISORY_URL = "https://github.com/gonka-ai/gonka/security/advisories/{ghsa_id}"
_SECRET_MARKERS = ("bearer ", "ghp_", "github_pat_", "akia", "-----begin", "password", "[h1 #")


@dataclass
class PublicationFields:
    report_id: str
    title: str
    component: str
    kind: str
    cwe: str | None
    severity: str | None
    summary_short: str
    impact_summary: str
    attack_path: str
    affected_range: str | None
    patched_versions: str | None
    release_tag: str | None
    fix_url: str | None
    report_url: str
    reporter_handle: str | None
    ghsa_id: str
    cve_id: str | None


def advisory_summary(fields: PublicationFields, title_prefix: str = "[H1 #{report_id}] ") -> str:
    """The advisory summary: the prefix with the report id substituted, then the title, capped at 1024 characters."""
    prefix = title_prefix.replace("{report_id}", fields.report_id)
    return _truncate(prefix + fields.title, SUMMARY_LIMIT)


def advisory_description(fields: PublicationFields) -> str:
    """The advisory description, the sections of docs/publishing.md §6.1 in order, empty sections omitted."""
    sections: list[str] = []
    if fields.impact_summary:
        sections.append(f"## Impact\n{fields.impact_summary}")
    if fields.attack_path:
        sections.append(f"## Attack path\n{fields.attack_path}")
    if fields.affected_range:
        sections.append(f"## Affected versions\n{fields.affected_range}")
    fix_paragraph = _fix_paragraph(fields)
    if fix_paragraph is not None:
        sections.append(f"## Fix\n{fix_paragraph}")
    if fields.report_url:
        sections.append(f"## References\n- {fields.report_url}")
    if fields.reporter_handle:
        sections.append(
            "## Reported through HackerOne\n"
            f"Reported by {fields.reporter_handle} through the Gonka HackerOne program (report {fields.report_id})."
        )
    else:
        sections.append(
            f"## Reported through HackerOne\nReported through the Gonka HackerOne program (report {fields.report_id})."
        )
    return "\n\n".join(sections)


def h1_comment(fields: PublicationFields, *, internal: bool = False) -> str:
    """The HackerOne comment of docs/publishing.md §6.2: the marker, advisory URL, CVE and thanks."""
    marker = f"<!-- hackerone-bridge:advisory:{fields.ghsa_id} -->"
    cve_text = fields.cve_id if fields.cve_id is not None else "(CVE pending)"
    lines = [
        marker,
        f"Advisory published: [{fields.ghsa_id}]({ADVISORY_URL.format(ghsa_id=fields.ghsa_id)}) ({cve_text}).",
    ]
    fix_sentence = _fix_sentence(fields)
    if fix_sentence is not None:
        if not internal and fields.reporter_handle:
            fix_sentence += f" Thank you for the report, {fields.reporter_handle}."
        lines.append(fix_sentence)
    elif not internal and fields.reporter_handle:
        lines.append(f"Thank you for the report, {fields.reporter_handle}.")
    return "\n".join(lines)


def sanitise(text: str) -> str:
    """Drop lines that carry a secret or a foreign H1 marker, and collapse runs of 3+ blank lines to one."""
    lowered_lines = [(line, line.lower()) for line in text.splitlines()]
    kept = [line for line, lowered in lowered_lines if not any(marker in lowered for marker in _SECRET_MARKERS)]
    return _collapse_blank_runs(kept)


def import_report_body(
    fields: PublicationFields,
    *,
    where: str,
    flow: str,
    evidence: str,
    fix: str,
) -> str:
    """The markdown body of POST /v1/reports (docs/publishing.md §6.3): Summary, Where, Flow, Evidence, Fix."""
    return "\n\n".join(
        [
            f"## Summary\n{fields.summary_short}",
            f"## Where\n{where}",
            f"## Flow\n{flow}",
            f"## Evidence\n{evidence}",
            f"## Fix\n{fix}",
        ]
    )


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = text[: limit - 3]
    boundary = head.rfind(" ")
    if boundary <= 0:
        boundary = len(head)
    return head[:boundary].rstrip() + "..."


def _fix_paragraph(fields: PublicationFields) -> str | None:
    if fields.release_tag and fields.fix_url:
        return f"Fixed in {fields.release_tag} by {fields.fix_url}."
    if fields.release_tag:
        return f"Fixed in {fields.release_tag}."
    if fields.fix_url:
        return f"Fix in {fields.fix_url}."
    return None


def _fix_sentence(fields: PublicationFields) -> str | None:
    if fields.release_tag and fields.fix_url:
        return f"Fixed in {fields.release_tag}; fix in {fields.fix_url}."
    if fields.release_tag:
        return f"Fixed in {fields.release_tag}."
    if fields.fix_url:
        return f"Fix in {fields.fix_url}."
    return None


def _collapse_blank_runs(lines: list[str]) -> str:
    collapsed: list[str] = []
    index = 0
    while index < len(lines):
        if lines[index].strip():
            collapsed.append(lines[index])
            index += 1
            continue
        run = 1
        while index + run < len(lines) and not lines[index + run].strip():
            run += 1
        if run >= 3:
            collapsed.append("")
        else:
            collapsed.extend([""] * run)
        index += run
    return "\n".join(collapsed)
