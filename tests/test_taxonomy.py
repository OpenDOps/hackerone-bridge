"""Tests for the taxonomy loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from h1bridge.taxonomy import TaxonomyError, load_taxonomy


def test_example_taxonomy_loads(taxonomy_file: Path) -> None:
    taxonomy = load_taxonomy(taxonomy_file)
    assert taxonomy.version == 1
    assert "inference-chain" in taxonomy.component_ids()
    assert "validation" in taxonomy.kinds
    assert taxonomy.cwe_to_kind["CWE-190"] == "validation"
    assert len(taxonomy.why_codes) == 12


def test_unknown_rule_kind_fails(tmp_path: Path) -> None:
    path = tmp_path / "taxonomy.toml"
    path.write_text(
        'version = 1\n[[components]]\nid = "x"\ntitle = "X"\nrules = [{ kind = "bogus", value = "y" }]\n',
        encoding="utf-8",
    )
    with pytest.raises(TaxonomyError, match="failed validation"):
        load_taxonomy(path)
