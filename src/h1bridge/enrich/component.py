"""The deterministic component rules of ``taxonomy.toml`` (docs/design.md §6.2, step 2).

The rules are trusted operator data and the report text is untrusted; a rule only searches the text, the two are
never joined into one string. The first matching rule in taxonomy order wins: ``asset_glob`` is tested against the
scope's asset identifier, ``path_prefix`` and ``regex`` against the report text.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import lru_cache

from h1bridge.taxonomy import ComponentRule, Taxonomy

COMPILED_PATTERN_CACHE_SIZE = 256


class RuleError(Exception):
    """A rule of the taxonomy cannot be applied."""


@dataclass
class RuleMatch:
    component: str
    rule_id: str
    evidence: str


@lru_cache(maxsize=COMPILED_PATTERN_CACHE_SIZE)
def _compiled_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _rule_evidence(rule: ComponentRule, text: str, scope_asset: str | None) -> str | None:
    """The matched text when the rule matches, else ``None``."""
    if not rule.value:
        raise RuleError(f"{rule.kind} rule with an empty value matches every report")
    if rule.kind == "asset_glob":
        return rule.value if scope_asset is not None and fnmatch.fnmatchcase(scope_asset, rule.value) else None
    if rule.kind == "path_prefix":
        return rule.value if rule.value in text else None
    if rule.kind == "regex":
        match = _compiled_pattern(rule.value).search(text)
        return match.group(0) if match is not None else None
    raise RuleError(f"unknown rule kind {rule.kind}")


def apply_rules(text: str, scope_asset: str | None, taxonomy: Taxonomy) -> RuleMatch | None:
    """The first rule of the taxonomy that matches, in taxonomy order; ``None`` when no rule matches.

    ``rule_id`` is ``<component id>:<rule index>``; the evidence is the matched text for a regex and the rule's own
    value for a glob or a path prefix.
    """
    for component in taxonomy.components:
        for rule_index, rule in enumerate(component.rules):
            try:
                evidence = _rule_evidence(rule, text, scope_asset)
            except re.error as error:
                raise RuleError(
                    f"component {component.id} rule {rule_index}: invalid regex {rule.value!r}: {error}"
                ) from None
            if evidence is not None:
                return RuleMatch(component=component.id, rule_id=f"{component.id}:{rule_index}", evidence=evidence)
    return None
