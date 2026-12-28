"""Tests for the LLM output schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from h1bridge.enrich.schemas import (
    AdvisoryOutput,
    ClassifyOutput,
    CompareJudgeOutput,
    DuplicateJudgeOutput,
    SummaryOutput,
)


def test_duplicate_judge_accepts_a_valid_answer() -> None:
    parsed = DuplicateJudgeOutput.model_validate(
        {
            "verdict": "duplicate",
            "confidence": 0.91,
            "shared_root_cause": "Both overflow the epoch aggregate",
            "differences": "Different entry points",
            "evidence": ["validated = MaxUint32"],
        }
    )
    assert parsed.verdict == "duplicate"


def test_duplicate_judge_rejects_an_unknown_verdict() -> None:
    with pytest.raises(ValidationError):
        DuplicateJudgeOutput.model_validate({"verdict": "same", "confidence": 0.5})


def test_duplicate_judge_rejects_an_out_of_range_confidence() -> None:
    with pytest.raises(ValidationError):
        DuplicateJudgeOutput.model_validate({"verdict": "related", "confidence": 1.5})


def test_extra_fields_are_forbidden() -> None:
    with pytest.raises(ValidationError):
        SummaryOutput.model_validate({"summary_short": "s", "next_step": "close the report"})


def test_compare_judge_accepts_the_why_code_of_a_miss() -> None:
    parsed = CompareJudgeOutput.model_validate(
        {"verdict": "missed", "confidence": 0.8, "why_code": "question_missing", "why": "no hunter question covered it"}
    )
    assert parsed.why_code == "question_missing"


def test_classify_and_summary_and_advisory_minimums() -> None:
    assert ClassifyOutput.model_validate({"component": "devshard"}).kind == "unknown"
    assert SummaryOutput.model_validate({"summary_short": "s"}).entities == []
    assert AdvisoryOutput.model_validate({"summary": "s"}).description == ""
    with pytest.raises(ValidationError):
        AdvisoryOutput.model_validate({"summary": ""})
