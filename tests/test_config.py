"""Tests for the strict configuration loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from h1bridge.config import ConfigError, load_config


def test_example_config_loads_with_every_section(config_file: Path) -> None:
    config = load_config(config_file)
    assert config.version == 1
    assert config.program.handle == "gonka"
    assert config.h1.read_requests_per_minute == 240
    assert config.h1.write_requests_per_20_seconds == 20
    assert config.embeddings.model == "BAAI/bge-m3"
    assert config.models[0].name == "deepseek-flash"
    assert config.routing.tasks[0].task == "summary"
    assert config.routing.tasks[0].models[0] == "deepseek-flash"


def test_unknown_key_fails_validation(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('[program]\nhandle = "gonka"\nnot_a_key = true\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="failed validation"):
        load_config(path)


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "absent.toml")


def test_documented_defaults_hold(config_file: Path) -> None:
    config = load_config(config_file)
    assert config.dedupe.confirm_threshold == 0.85
    assert config.dedupe.judged == 8
    assert config.publish.dry_run_default is True
    assert config.search.rrf_k == 60
    assert config.embeddings.dimensions == 1024
