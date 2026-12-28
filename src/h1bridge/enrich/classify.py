"""The ``classify`` task: the LLM fallback for the component and the proposal of kind and CWE (docs/design.md §6.2).

The system prompt carries the trusted closed lists of the taxonomy and the report travels only inside the untrusted
block of the user message; the two never share a string. The answer must pass ``ClassifyOutput`` and the post-filter
before anything is stored, and its component and kind are then coerced to the closed lists, so a drifted answer can
only become ``unmapped`` or ``unknown``, never a new category. This module also holds ``complete_validated``, the
call path every enrichment task shares.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from h1bridge.enrich import injection
from h1bridge.enrich.promptloader import load_prompt, render_template
from h1bridge.enrich.schemas import ClassifyOutput
from h1bridge.llm.cost import TokenBudget
from h1bridge.llm.provider import LlmClient, LlmResponse
from h1bridge.taxonomy import Taxonomy

CLASSIFY_TASK = "classify"
DEFAULT_MAX_CHARS = 60_000
LIST_SEPARATOR = ", "
UNMAPPED_COMPONENT = "unmapped"
UNKNOWN_KIND = "unknown"
MAX_EVIDENCE_CHARS = 500
CWE_PATTERN = re.compile(r"CWE-0*([1-9][0-9]*)", re.IGNORECASE)


class EnrichFlagged(Exception):
    """The model's output carries an instruction-like sentence; the job goes to the operator instead of the store."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"flagged output: {reason}")
        self.reason = reason


@dataclass
class ClassifyResult:
    component: str
    component_source: str
    component_evidence: str
    kind: str
    kind_source: str
    cwe_suggested: str | None
    flagged: str | None


def normalize_cwe(value: str | None) -> str | None:
    """The ``CWE-<number>`` id the value names, or ``None`` when it names none."""
    if not value:
        return None
    match = CWE_PATTERN.search(value)
    return f"CWE-{int(match.group(1))}" if match is not None else None


def prompt_hash(system: str, user: str) -> str:
    """The SHA-256 of the exact strings sent to the model, recorded with the call's token usage."""
    return hashlib.sha256(f"{system}\n{user}".encode()).hexdigest()


def _joined_output(output: BaseModel) -> str:
    """Every value of the validated output as one text, what the post-filter reads."""
    lines: list[str] = []
    for value in output.model_dump().values():
        if isinstance(value, list):
            lines.extend(str(item) for item in value)
        elif value is not None:
            lines.append(str(value))
    return "\n".join(lines)


def _record_call(
    budget: TokenBudget | None,
    *,
    task: str,
    response: LlmResponse,
    prompt_version: str,
    input_hash: str,
    ok: bool,
) -> None:
    if budget is not None:
        budget.record(
            task=task,
            model=response.model,
            ok=ok,
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            latency_ms=response.latency_ms,
            prompt_version=prompt_version,
            input_hash=input_hash,
        )


def complete_validated[OutputT: BaseModel](
    llm: LlmClient,
    *,
    task: str,
    system: str,
    user: str,
    schema: dict[str, Any],
    output_class: type[OutputT],
    temperature: float,
    prompt_version: str,
    budget: TokenBudget | None,
) -> tuple[OutputT, LlmResponse]:
    """Call the model, validate the answer against ``output_class`` and pass it through the post-filter.

    The call's usage is recorded whether or not the answer is accepted; a ``ValidationError`` propagates and a
    flagged answer raises ``EnrichFlagged``.
    """
    response = llm.complete(system=system, user=user, schema=schema, temperature=temperature)
    input_hash = prompt_hash(system, user)
    succeeded = False
    try:
        output = output_class.model_validate(response.content)
        reason = injection.flag_output(_joined_output(output))
        if reason is not None:
            raise EnrichFlagged(reason)
        succeeded = True
    finally:
        _record_call(
            budget, task=task, response=response, prompt_version=prompt_version, input_hash=input_hash, ok=succeeded
        )
    return output, response


def classify_report(
    llm: LlmClient,
    taxonomy: Taxonomy,
    report_text: str,
    *,
    temperature: float = 0.0,
    max_chars: int = DEFAULT_MAX_CHARS,
    budget: TokenBudget | None = None,
    task: str = CLASSIFY_TASK,
) -> ClassifyResult:
    """Classify one report; the component and the kind outside the closed lists become ``unmapped`` and ``unknown``."""
    template, template_version = load_prompt(task)
    system = render_template(
        task,
        template,
        {
            "components_list": LIST_SEPARATOR.join(taxonomy.component_ids()),
            "kinds_list": LIST_SEPARATOR.join(taxonomy.kinds),
        },
    )
    user, _truncated = injection.wrap_untrusted(report_text, max_chars=max_chars)
    output, response = complete_validated(
        llm,
        task=task,
        system=system,
        user=user,
        schema=ClassifyOutput.model_json_schema(),
        output_class=ClassifyOutput,
        temperature=temperature,
        prompt_version=template_version,
        budget=budget,
    )
    source = f"llm:{response.model}@{template_version}"
    component_ids = taxonomy.component_ids()
    return ClassifyResult(
        component=output.component if output.component in component_ids else UNMAPPED_COMPONENT,
        component_source=source,
        component_evidence=output.evidence[:MAX_EVIDENCE_CHARS],
        kind=output.kind if output.kind in taxonomy.kinds else UNKNOWN_KIND,
        kind_source=source,
        cwe_suggested=normalize_cwe(output.cwe),
        flagged=None,
    )
