"""Tests for the h1b CLI: version, config validate and the offline doctor."""

from __future__ import annotations

from pathlib import Path

import orjson
from typer.testing import CliRunner

from h1bridge.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "h1b 0.1.0" in result.output


def test_config_validate_prints_resolved_values(config_file: Path) -> None:
    result = runner.invoke(app, ["config", "validate", "--config", str(config_file)])
    assert result.exit_code == 0
    assert "gonka" in result.output


def test_config_validate_rejects_unknown_keys(tmp_path: Path) -> None:
    bad = tmp_path / "config.toml"
    bad.write_text('[program]\nhandle = "gonka"\nnot_a_key = true\n', encoding="utf-8")
    result = runner.invoke(app, ["config", "validate", "--config", str(bad)])
    assert result.exit_code == 2
    assert "failed validation" in result.output


def test_doctor_offline_passes_with_local_credentials(config_file: Path, taxonomy_file: Path, monkeypatch) -> None:
    monkeypatch.setenv("H1BRIDGE_H1_API_IDENTIFIER", "id")
    monkeypatch.setenv("H1BRIDGE_H1_API_TOKEN", "tok")
    monkeypatch.delenv("GH_TOKEN", raising=False)
    result = runner.invoke(app, ["doctor", "--config", str(config_file), "--offline", "--json"])
    assert result.exit_code == 0, result.output
    checks = orjson.loads(result.output)
    failed = [check for check in checks if check["status"] == "fail"]
    assert failed == [], failed
    names = {check["name"] for check in checks}
    assert {"config", "taxonomy", "storage", "vectors", "h1 credentials"} <= names


def test_doctor_fails_without_credentials(config_file: Path, taxonomy_file: Path, monkeypatch) -> None:
    monkeypatch.delenv("H1BRIDGE_H1_API_IDENTIFIER", raising=False)
    monkeypatch.delenv("H1BRIDGE_H1_API_TOKEN", raising=False)
    result = runner.invoke(app, ["doctor", "--config", str(config_file), "--offline"])
    assert result.exit_code == 3
    assert "h1 credentials" in result.output
