"""The HackerOne credential resolution: environment first, then the macOS Keychain.

The Keychain holds one generic-password item per service (account ``h1-api``) whose secret is
``{"identifier": ..., "token": ...}``, because the API authenticates with both values.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

KEYCHAIN_ACCOUNT = "h1-api"
Runner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass
class H1Credentials:
    identifier: str
    token: str
    source: str  # "env" | "keychain"


def load_credentials(
    *,
    identifier_env: str,
    token_env: str,
    keychain_service: str,
    runner: Runner = subprocess.run,
) -> H1Credentials | None:
    identifier = os.environ.get(identifier_env, "")
    token = os.environ.get(token_env, "")
    if identifier and token:
        return H1Credentials(identifier=identifier, token=token, source="env")
    if platform.system() != "darwin":
        return None
    try:
        completed = runner(
            [
                "security",
                "find-generic-password",
                "-s",
                keychain_service,
                "-a",
                KEYCHAIN_ACCOUNT,
                "-w",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        payload: dict[str, str] = json.loads(completed.stdout.strip())
        return H1Credentials(identifier=str(payload["identifier"]), token=str(payload["token"]), source="keychain")
    except (subprocess.CalledProcessError, FileNotFoundError, json.JSONDecodeError, KeyError):
        return None


def store_keychain(service: str, identifier: str, token: str, *, runner: Runner = subprocess.run) -> None:
    secret = json.dumps({"identifier": identifier, "token": token})
    runner(
        [
            "security",
            "add-generic-password",
            "-U",
            "-s",
            service,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
            secret,
        ],
        capture_output=True,
        text=True,
        check=True,
    )


def delete_keychain(service: str, *, runner: Runner = subprocess.run) -> bool:
    try:
        runner(
            ["security", "delete-generic-password", "-s", service, "-a", KEYCHAIN_ACCOUNT],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False
    return True
