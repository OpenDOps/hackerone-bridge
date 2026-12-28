"""Tests for the HackerOne credential resolution: environment first, Keychain JSON second."""

from __future__ import annotations

import json
import platform
import subprocess

import pytest

from h1bridge.h1 import auth as h1_auth


def test_environment_wins_and_skips_the_keychain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("H1_ID", "id-env")
    monkeypatch.setenv("H1_TOK", "tok-env")

    def runner(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise AssertionError("the keychain must not be consulted when environment credentials are set")

    credentials = h1_auth.load_credentials(
        identifier_env="H1_ID", token_env="H1_TOK", keychain_service="svc", runner=runner
    )
    assert credentials is not None and credentials.source == "env"


@pytest.mark.skipif(platform.system() != "darwin", reason="the Keychain path is macOS-only")
def test_keychain_secret_is_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("H1_ID", raising=False)
    monkeypatch.delenv("H1_TOK", raising=False)
    secret = json.dumps({"identifier": "id-kc", "token": "tok-kc"})

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, stdout=secret + "\n", stderr="")

    credentials = h1_auth.load_credentials(
        identifier_env="H1_ID", token_env="H1_TOK", keychain_service="svc", runner=runner
    )
    assert credentials is not None
    assert credentials.identifier == "id-kc" and credentials.source == "keychain"


def test_missing_credentials_return_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("H1_ID", raising=False)
    monkeypatch.delenv("H1_TOK", raising=False)

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.CalledProcessError(1, argv)

    assert (
        h1_auth.load_credentials(identifier_env="H1_ID", token_env="H1_TOK", keychain_service="svc", runner=runner)
        is None
    )
