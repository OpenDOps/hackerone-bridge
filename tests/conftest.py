"""Shared fixtures: a deterministic clock, and configuration/taxonomy files pointed at a temporary data directory."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


class FakeClock:
    """A deterministic monotonic clock and sleeper for the rate limiter and backoff."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    """The example configuration with data_dir redirected into the temporary directory."""
    example = (REPO_ROOT / "config.example.toml").read_text(encoding="utf-8")
    local = example.replace('data_dir = "~/.local/share/hackerone-bridge"', f'data_dir = "{tmp_path / "data"}"')
    path = tmp_path / "config.toml"
    path.write_text(local, encoding="utf-8")
    return path


@pytest.fixture
def taxonomy_file(tmp_path: Path) -> Path:
    target = tmp_path / "taxonomy.toml"
    target.write_text((REPO_ROOT / "taxonomy.example.toml").read_text(encoding="utf-8"), encoding="utf-8")
    return target
