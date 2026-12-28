"""The pydantic models every LLM output must pass before anything is stored (docs/design.md §6.2).

Extra fields are forbidden: the provider's strict JSON schema and this model agree, so a drifting
answer fails validation and the job ends at ``needs_operator`` instead of storing half-trust data.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SummaryOutput(_Strict):
    summary_short: str = Field(min_length=1)
    impact_summary: str = ""
    entities: list[str] = []
    keywords: list[str] = []


class ClassifyOutput(_Strict):
    component: str = Field(min_length=1)
    kind: str = "unknown"
    cwe: str | None = None
    evidence: str = ""


class DuplicateJudgeOutput(_Strict):
    verdict: Literal["duplicate", "related", "distinct"]
    confidence: float = Field(ge=0, le=1)
    shared_root_cause: str = ""
    differences: str = ""
    evidence: list[str] = []


class CompareJudgeOutput(_Strict):
    verdict: Literal["caught", "partial", "missed", "not_reviewable"]
    confidence: float = Field(ge=0, le=1)
    why_code: str = "unknown"
    why: str = ""
    evidence: list[str] = []
    severity_gap: Literal["none", "review_lower", "review_higher"] | None = None
    matched_issue: str | None = None


class AdvisoryOutput(_Strict):
    summary: str = Field(min_length=1, max_length=1024)
    description: str = ""
    comment: str = ""
