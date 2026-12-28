"""The taxonomy loader: components, vulnerability kinds, CWE seeds and the why-not list."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError


class TaxonomyError(Exception):
    """The taxonomy is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


RuleKind = Literal["asset_glob", "path_prefix", "regex"]


class ComponentRule(_Strict):
    kind: RuleKind
    value: str


class Component(_Strict):
    id: str
    title: str
    rules: list[ComponentRule] = []


class WhyCode(_Strict):
    code: str
    target: str


class TaxonomyProgram(_Strict):
    repository_scope_asset: str = ""


class Taxonomy(_Strict):
    version: int
    program: TaxonomyProgram = TaxonomyProgram()
    components: list[Component] = []
    kinds: list[str] = []
    cwe_to_kind: dict[str, str] = {}
    why_codes: list[WhyCode] = []

    def component_ids(self) -> list[str]:
        return [component.id for component in self.components]


def load_taxonomy(path: Path) -> Taxonomy:
    if not path.is_file():
        raise TaxonomyError(f"taxonomy file not found: {path}")
    data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    try:
        return Taxonomy.model_validate(data)
    except ValidationError as error:
        raise TaxonomyError(f"{path} failed validation: {error}") from error
