"""Read-only program resources: programs, structured scopes, weaknesses."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from h1bridge.h1.client import H1Client


def my_programs(client: H1Client) -> Iterator[dict[str, Any]]:
    """The programs the token's user is a member of (``GET /me/programs``)."""
    return client.paginate("/me/programs")


def program(client: H1Client, handle: str) -> dict[str, Any]:
    """One program with its custom field attributes and policy (``GET /programs/{handle}``)."""
    return client.get(f"/programs/{handle}")


def structured_scopes(client: H1Client, handle: str) -> Iterator[dict[str, Any]]:
    """The program's structured scopes (``GET /programs/{handle}/structured_scopes``)."""
    return client.paginate(f"/programs/{handle}/structured_scopes")


def weaknesses(client: H1Client, handle: str) -> Iterator[dict[str, Any]]:
    """The program's weaknesses with their CWE external ids (``GET /programs/{handle}/weaknesses``)."""
    return client.paginate(f"/programs/{handle}/weaknesses")
