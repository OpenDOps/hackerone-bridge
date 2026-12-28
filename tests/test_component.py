"""Tests for the taxonomy component rules."""

from __future__ import annotations

import pytest

from h1bridge.enrich.component import RuleError, apply_rules
from h1bridge.taxonomy import Component, ComponentRule, Taxonomy

SCOPE_GLOB = "github.com/gonka-ai/gonka/inference-chain/*"
SCOPE_ASSET = "github.com/gonka-ai/gonka/inference-chain/x/keeper.go"


def make_taxonomy() -> Taxonomy:
    return Taxonomy(
        version=3,
        kinds=["validation", "authorization"],
        components=[
            Component(
                id="chain",
                title="Chain",
                rules=[
                    ComponentRule(kind="asset_glob", value=SCOPE_GLOB),
                    ComponentRule(kind="path_prefix", value="inference-chain/"),
                    ComponentRule(kind="regex", value=r"(?i)\bcometbft\b"),
                ],
            ),
            Component(
                id="devshard",
                title="Devshard",
                rules=[
                    ComponentRule(kind="path_prefix", value="devshard/"),
                    ComponentRule(kind="regex", value=r"(?i)\bescrow\b"),
                ],
            ),
            Component(id="unmapped", title="No component matched", rules=[]),
        ],
        cwe_to_kind={"CWE-190": "validation"},
    )


def test_asset_glob_matches_the_scope_asset() -> None:
    """Test flow:
    1. Apply the rules to a text no path or regex rule matches, with a scope asset under the glob.
    2. Assert the match names the component, the rule id ``chain:0`` and the glob as evidence.
    """
    match = apply_rules("A signed message is accepted without checking its length", SCOPE_ASSET, make_taxonomy())
    assert match is not None
    assert (match.component, match.rule_id, match.evidence) == ("chain", "chain:0", SCOPE_GLOB)


def test_an_asset_glob_only_looks_at_the_scope_asset() -> None:
    """Test flow:
    1. Build a taxonomy whose only rule is the scope glob.
    2. Apply it to a text that quotes the scope asset, without a scope asset.
    3. Assert no rule matches: the glob never reads the report text.
    """
    taxonomy = Taxonomy(
        version=1,
        components=[Component(id="chain", title="Chain", rules=[ComponentRule(kind="asset_glob", value=SCOPE_GLOB)])],
    )
    assert apply_rules(f"The asset {SCOPE_ASSET} is in scope", None, taxonomy) is None


def test_an_asset_glob_is_case_sensitive() -> None:
    """Test flow:
    1. Build a taxonomy whose only rule is the scope glob.
    2. Apply it to a scope asset that differs from the glob only in letter case.
    3. Assert no rule matches.
    """
    taxonomy = Taxonomy(
        version=1,
        components=[Component(id="chain", title="Chain", rules=[ComponentRule(kind="asset_glob", value=SCOPE_GLOB)])],
    )
    assert apply_rules("anything", SCOPE_ASSET.replace("github.com", "GitHub.com"), taxonomy) is None


def test_path_prefix_matches_the_text() -> None:
    """Test flow:
    1. Apply the rules to a body that names a file under ``devshard/``.
    2. Assert the match names ``devshard``, the rule id ``devshard:0`` and the prefix as evidence.
    """
    match = apply_rules("See devshard/session/sign.go for the overflow", None, make_taxonomy())
    assert match is not None
    assert (match.component, match.rule_id, match.evidence) == ("devshard", "devshard:0", "devshard/")


def test_regex_records_the_matched_text() -> None:
    """Test flow:
    1. Apply the rules to a body that names CometBFT in mixed case and no path.
    2. Assert the match names ``chain``, the rule id ``chain:2`` and the matched spelling as evidence.
    """
    match = apply_rules("CometBFT halts on the vote extension", None, make_taxonomy())
    assert match is not None
    assert (match.component, match.rule_id, match.evidence) == ("chain", "chain:2", "CometBFT")


def test_the_first_matching_component_wins() -> None:
    """Test flow:
    1. Apply the rules to a body that matches a rule of ``chain`` and a rule of ``devshard``.
    2. Assert the match is the one of ``chain``, the first component of the taxonomy.
    """
    match = apply_rules("inference-chain/x/keeper.go and devshard/escrow.go", None, make_taxonomy())
    assert match is not None
    assert (match.component, match.rule_id) == ("chain", "chain:1")


def test_the_first_matching_rule_of_a_component_wins() -> None:
    """Test flow:
    1. Apply the rules to a body that matches the path rule and the regex rule of ``chain``.
    2. Assert the match is the path rule, the earlier one.
    """
    match = apply_rules("inference-chain/x and CometBFT", None, make_taxonomy())
    assert match is not None
    assert match.rule_id == "chain:1"


def test_no_match_returns_none() -> None:
    """Test flow:
    1. Apply the rules to a body none of the rules matches, without a scope asset.
    2. Assert the result is ``None``.
    """
    assert apply_rules("A typo in the README", None, make_taxonomy()) is None


def test_an_empty_rule_value_is_an_error() -> None:
    """Test flow:
    1. Build a taxonomy with an empty path prefix, which would match every report.
    2. Assert applying it raises ``RuleError`` instead of matching.
    """
    taxonomy = Taxonomy(
        version=1, components=[Component(id="x", title="X", rules=[ComponentRule(kind="path_prefix", value="")])]
    )
    with pytest.raises(RuleError, match="empty value"):
        apply_rules("anything", None, taxonomy)


def test_an_invalid_regex_names_its_rule() -> None:
    """Test flow:
    1. Build a taxonomy whose first rule is a regex that does not compile.
    2. Assert applying it raises ``RuleError`` naming the component and the rule index.
    """
    taxonomy = Taxonomy(
        version=1, components=[Component(id="broken", title="Broken", rules=[ComponentRule(kind="regex", value="(")])]
    )
    with pytest.raises(RuleError, match="component broken rule 0"):
        apply_rules("anything", None, taxonomy)
