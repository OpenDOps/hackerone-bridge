"""Tests for the GitHub token resolution order: GH_TOKEN, then the gh CLI, then the Keychain."""

from __future__ import annotations

import platform
import shutil
import subprocess

import pytest

from h1bridge.github import auth as github_auth


def test_environment_token_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GH_TOKEN", "gho_env")

    def runner(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise AssertionError("no other source may run when the environment token is set")

    credentials = github_auth.load_credentials(token_env="GH_TOKEN", runner=runner)
    assert credentials is not None and credentials.source == "env" and credentials.token == "gho_env"


@pytest.mark.skipif(shutil.which("gh") is None, reason="the gh CLI is not on PATH")
def test_gh_cli_is_the_second_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, stdout="gho_cli\n", stderr="")

    credentials = github_auth.load_credentials(token_env="GH_TOKEN", env={}, runner=runner)
    assert credentials is not None and credentials.source == "gh" and credentials.token == "gho_cli"


@pytest.mark.skipif(platform.system() != "darwin", reason="the Keychain path is macOS-only")
def test_keychain_is_the_last_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if "auth" in argv and "token" in argv:
            raise subprocess.CalledProcessError(1, argv)
        return subprocess.CompletedProcess(argv, 0, stdout="gho_keychain\n", stderr="")

    credentials = github_auth.load_credentials(token_env="GH_TOKEN", env={}, runner=runner)
    assert credentials is not None and credentials.source == "keychain" and credentials.token == "gho_keychain"


def test_headers_carry_the_api_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GH_TOKEN", "gho_env")
    credentials = github_auth.load_credentials(token_env="GH_TOKEN")
    assert credentials is not None
    headers = github_auth.headers(credentials.token, "2026-03-10")
    assert headers["Authorization"] == "Bearer gho_env"
    assert headers["X-GitHub-Api-Version"] == "2026-03-10"
