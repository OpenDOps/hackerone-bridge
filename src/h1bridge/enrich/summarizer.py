"""The ``summary`` task and the orchestrator of one report's enrichment (docs/design.md §6.2).

``enrich_report`` runs the steps of one report in order: the component rules, the ``classify`` task when no rule
matches, the ``summary`` task always, then one ``report_enrichment`` row carrying the provenance of every field.
The row is keyed by ``input_hash`` over the taxonomy version, the template versions, the models and the report
text: an unchanged hash skips the report, so a model or prompt change re-enriches everything and a re-sync enriches
nothing twice. The budget is checked once, before the first call, so a report is never left half-enriched.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from h1bridge.enrich.classify import (
    CLASSIFY_TASK,
    DEFAULT_MAX_CHARS,
    MAX_EVIDENCE_CHARS,
    classify_report,
    complete_validated,
    normalize_cwe,
)
from h1bridge.enrich.component import apply_rules
from h1bridge.enrich.injection import wrap_untrusted
from h1bridge.enrich.promptloader import EnrichError, load_prompt
from h1bridge.enrich.schemas import SummaryOutput
from h1bridge.llm.cost import TokenBudget
from h1bridge.llm.provider import LlmClient
from h1bridge.store import repository
from h1bridge.store.repository import transaction
from h1bridge.taxonomy import Taxonomy

SUMMARY_TASK = "summary"
RULE_SOURCE_PREFIX = "rule:"
KIND_SEED_SOURCE = "taxonomy:cwe_to_kind"
BUDGET_SKIP_SOURCE = "budget"
MAX_ENTITIES = 64
MAX_KEYWORDS = 16

SELECT_REPORT = "SELECT title, scope_id, cwe, weakness_id FROM report WHERE id = ?"
SELECT_BODY = "SELECT vulnerability_information_md, body_head_text FROM report_body WHERE report_id = ?"
SELECT_SCOPE_ASSET = (
    "SELECT asset_identifier FROM structured_scope WHERE id = (SELECT scope_id FROM report WHERE id = ?)"
)
SELECT_WEAKNESS = "SELECT external_id FROM weakness WHERE id = ?"
SELECT_ENRICHMENT_SOURCE = "SELECT component_source FROM report_enrichment WHERE report_id = ? AND input_hash = ?"
UPSERT_ENRICHMENT = (
    "INSERT INTO report_enrichment(report_id, component, component_source, component_evidence, scope_id, kind,"
    " kind_source, cwe_suggested, summary_short, impact_summary, entities_json, keywords_json, model,"
    " prompt_version, taxonomy_version, input_hash, created_at)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT(report_id) DO UPDATE SET"
    " component = excluded.component, component_source = excluded.component_source,"
    " component_evidence = excluded.component_evidence, scope_id = excluded.scope_id,"
    " kind = excluded.kind, kind_source = excluded.kind_source, cwe_suggested = excluded.cwe_suggested,"
    " summary_short = excluded.summary_short, impact_summary = excluded.impact_summary,"
    " entities_json = excluded.entities_json, keywords_json = excluded.keywords_json,"
    " model = excluded.model, prompt_version = excluded.prompt_version,"
    " taxonomy_version = excluded.taxonomy_version, input_hash = excluded.input_hash,"
    " created_at = excluded.created_at"
)


@dataclass
class SummaryResult:
    summary_short: str
    impact_summary: str
    entities: list[str]
    keywords: list[str]
    model: str
    template_version: str
    flagged: str | None


@dataclass
class EnrichStats:
    component_source: str
    flagged: str | None = None
    skipped: bool = False


@dataclass
class _ReportText:
    text: str
    scope_id: str | None
    scope_asset: str | None
    cwe: str | None


def summarize_report(
    llm: LlmClient,
    report_text: str,
    *,
    temperature: float = 0.0,
    max_chars: int = DEFAULT_MAX_CHARS,
    budget: TokenBudget | None = None,
    task: str = SUMMARY_TASK,
) -> SummaryResult:
    """Summarize one report; ``model`` and ``template_version`` are the provenance of the summary."""
    system, template_version = load_prompt(task)
    user, _truncated = wrap_untrusted(report_text, max_chars=max_chars)
    output, response = complete_validated(
        llm,
        task=task,
        system=system,
        user=user,
        schema=SummaryOutput.model_json_schema(),
        output_class=SummaryOutput,
        temperature=temperature,
        prompt_version=template_version,
        budget=budget,
    )
    return SummaryResult(
        summary_short=output.summary_short,
        impact_summary=output.impact_summary,
        entities=output.entities[:MAX_ENTITIES],
        keywords=output.keywords[:MAX_KEYWORDS],
        model=response.model,
        template_version=template_version,
        flagged=None,
    )


def _load_report(conn: sqlite3.Connection, report_id: str, scope_asset: str | None) -> _ReportText:
    """The text the tasks see, the scope asset the glob rules see and the CWE HackerOne recorded."""
    report_row = conn.execute(SELECT_REPORT, (report_id,)).fetchone()
    if report_row is None:
        raise EnrichError(f"report {report_id} not found")
    body_row = conn.execute(SELECT_BODY, (report_id,)).fetchone()
    head_text = body_row["body_head_text"] if body_row is not None else None
    markdown = body_row["vulnerability_information_md"] if body_row is not None else None
    title = str(report_row["title"])
    body = str(head_text or markdown or "")
    text = f"{title}\n{body}" if body else title
    if scope_asset is None and report_row["scope_id"] is not None:
        scope_row = conn.execute(SELECT_SCOPE_ASSET, (report_id,)).fetchone()
        scope_asset = (
            str(scope_row["asset_identifier"]) if scope_row is not None and scope_row["asset_identifier"] else None
        )
    weakness_cwe = None
    if report_row["weakness_id"] is not None:
        weakness_row = conn.execute(SELECT_WEAKNESS, (report_row["weakness_id"],)).fetchone()
        weakness_cwe = weakness_row["external_id"] if weakness_row is not None else None
    scope_id = str(report_row["scope_id"]) if report_row["scope_id"] is not None else None
    return _ReportText(
        text=text,
        scope_id=scope_id,
        scope_asset=scope_asset,
        cwe=normalize_cwe(report_row["cwe"]) or normalize_cwe(weakness_cwe),
    )


def _input_hash(
    taxonomy: Taxonomy,
    *,
    classify_model: str,
    summary_model: str,
    classify_version: str,
    summary_version: str,
    text: str,
) -> str:
    """The SHA-256 over everything an enrichment depends on; the text comes last so its newlines cannot blur a part."""
    parts = (
        str(taxonomy.version),
        f"{CLASSIFY_TASK}:{classify_model}@{classify_version}",
        f"{SUMMARY_TASK}:{summary_model}@{summary_version}",
        text,
    )
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _kind_from_cwe_seed(cwe: str | None, taxonomy: Taxonomy) -> tuple[str | None, str | None]:
    """The kind the taxonomy seeds from the HackerOne CWE, used when the classify task does not run."""
    kind = taxonomy.cwe_to_kind.get(cwe) if cwe else None
    if kind is None or kind not in taxonomy.kinds:
        return None, None
    return kind, KIND_SEED_SOURCE


def enrich_report(
    conn: sqlite3.Connection,
    llm_for_task: Callable[[str], LlmClient],
    taxonomy: Taxonomy,
    budget: TokenBudget,
    report_id: str,
    *,
    scope_asset: str | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    now: Callable[[], str] = repository.utc_now,
) -> EnrichStats:
    """Enrich one report into its ``report_enrichment`` row; returns what happened, or raises.

    ``skipped`` is set when the row already carries the same ``input_hash`` (``component_source`` is then the stored
    one) or when the budget is spent (``component_source = "budget"``). A flagged output raises ``EnrichFlagged``
    and a ``ValidationError`` propagates; nothing is written in either case, and the caller marks the job
    ``needs_operator``.
    """
    record = _load_report(conn, report_id, scope_asset)
    classify_client = llm_for_task(CLASSIFY_TASK)
    summary_client = llm_for_task(SUMMARY_TASK)
    classify_version = load_prompt(CLASSIFY_TASK)[1]
    summary_version = load_prompt(SUMMARY_TASK)[1]
    input_hash = _input_hash(
        taxonomy,
        classify_model=classify_client.model,
        summary_model=summary_client.model,
        classify_version=classify_version,
        summary_version=summary_version,
        text=record.text,
    )
    existing = conn.execute(SELECT_ENRICHMENT_SOURCE, (report_id, input_hash)).fetchone()
    if existing is not None:
        return EnrichStats(component_source=str(existing["component_source"]), skipped=True)
    if budget.exhausted():
        return EnrichStats(component_source=BUDGET_SKIP_SOURCE, skipped=True)
    rule_match = apply_rules(record.text, record.scope_asset, taxonomy)
    if rule_match is not None:
        component = rule_match.component
        component_source = f"{RULE_SOURCE_PREFIX}{rule_match.rule_id}"
        component_evidence = rule_match.evidence[:MAX_EVIDENCE_CHARS]
        kind, kind_source = _kind_from_cwe_seed(record.cwe, taxonomy)
        cwe_suggested = None
    else:
        classification = classify_report(classify_client, taxonomy, record.text, max_chars=max_chars, budget=budget)
        component = classification.component
        component_source = classification.component_source
        component_evidence = classification.component_evidence
        kind = classification.kind
        kind_source = classification.kind_source
        cwe_suggested = classification.cwe_suggested
    summary = summarize_report(summary_client, record.text, max_chars=max_chars, budget=budget)
    with transaction(conn):
        conn.execute(
            UPSERT_ENRICHMENT,
            (
                report_id,
                component,
                component_source,
                component_evidence,
                record.scope_id,
                kind,
                kind_source,
                cwe_suggested,
                summary.summary_short,
                summary.impact_summary,
                json.dumps(summary.entities, ensure_ascii=False),
                json.dumps(summary.keywords, ensure_ascii=False),
                summary.model,
                summary.template_version,
                taxonomy.version,
                input_hash,
                now(),
            ),
        )
    return EnrichStats(component_source=component_source)
