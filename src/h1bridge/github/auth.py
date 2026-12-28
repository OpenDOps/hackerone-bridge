"""GitHub token resolution: ``GH_TOKEN``, then ``gh auth token``, then the Keychain."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass

KEYCHAIN_ACCOUNT = "github"
Runner = Callable[..., subprocess.CompletedProcess[str]]


@dataclass
class GithubCredentials:
    token: str
    source: str  # "env" | "gh" | "keychain"


def load_credentials(
    *,
    token_env: str = "GH_TOKEN",
    keychain_service: str = "hackerone-bridge",
    env: Mapping[str, str] = os.environ,
    runner: Runner = subprocess.run,
) -> GithubCredentials | None:
    token = env.get(token_env, "")
    if token:
        return GithubCredentials(token=token, source="env")
    gh = shutil.which("gh")
    if gh:
        try:
            completed = runner([gh, "auth", "token"], capture_output=True, text=True, check=True)
            gh_token = completed.stdout.strip()
            if gh_token:
                return GithubCredentials(token=gh_token, source="gh")
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass
    if platform.system() == "darwin":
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
            keychain_token = completed.stdout.strip()
            if keychain_token:
                return GithubCredentials(token=keychain_token, source="keychain")
        except (subprocess.CalledProcessError, FileNotFoundError):
            return None
    return None


def headers(token: str, api_version: str) -> dict[str, str]:
    """The headers every GitHub request of the bridge sends."""
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": api_version,
        "User-Agent": "hackerone-bridge",
    }
