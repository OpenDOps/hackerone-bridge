"""GitHub PR, tag and release lookups for the publication gates (docs/publishing.md §5).

The containment check compares the release tag (base) against the fix commit (head): when the tag
contains the commit, the head is behind the base, so a status of ``behind`` or ``identical`` means
contained — ``ahead`` means the tag lacks the fix.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx


class GithubError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"GitHub API {status}: {detail}")
        self.status = status
        self.detail = detail


class GithubClient:
    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        api_version: str,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        version: str = "0",
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.max_retries = max_retries
        self._sleeper = sleeper
        if http_client is not None:
            http_client.headers.update(
                {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": api_version,
                    "User-Agent": f"hackerone-bridge/{version}",
                }
            )
            self._http = http_client
        else:
            self._http = httpx.Client(
                base_url=base_url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": api_version,
                    "User-Agent": f"hackerone-bridge/{version}",
                },
                timeout=timeout_seconds,
            )

    def close(self) -> None:
        self._http.close()

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        last_error: GithubError | None = None
        for attempt in range(self.max_retries + 1):
            response = self._http.get(path, params=params)
            if response.status_code == 429:
                self._sleeper(float(response.headers.get("Retry-After", "1")))
                last_error = GithubError(429, "rate limited")
                continue
            if response.status_code >= 500:
                self._sleeper(min(30.0, 0.5 * 2**attempt))
                last_error = GithubError(response.status_code, "server error")
                continue
            if response.status_code >= 400:
                raise GithubError(response.status_code, response.text[:200])
            return response.json()
        raise last_error if last_error else GithubError(0, "request failed")

    def repository(self, owner: str, repo: str) -> dict[str, Any]:
        payload: dict[str, Any] = self.get(f"/repos/{owner}/{repo}")
        return payload

    def pull(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        payload: dict[str, Any] = self.get(f"/repos/{owner}/{repo}/pulls/{number}")
        return payload

    def commit(self, owner: str, repo: str, sha: str) -> dict[str, Any]:
        payload: dict[str, Any] = self.get(f"/repos/{owner}/{repo}/commits/{sha}")
        return payload

    def tags(self, owner: str, repo: str, *, limit: int = 300) -> list[str]:
        """The tag names, newest first as the API returns them."""
        names: list[str] = []
        page = 1
        while len(names) < limit:
            payload = self.get(f"/repos/{owner}/{repo}/tags", params={"per_page": 100, "page": page})
            batch = [str(item["name"]) for item in payload]
            names.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return names[:limit]

    def compare_status(self, owner: str, repo: str, base: str, head: str) -> str:
        payload = self.get(f"/repos/{owner}/{repo}/compare/{base}...{head}")
        status: str = payload.get("status", "divergent")
        return status

    def contains(self, owner: str, repo: str, base: str, head: str) -> bool:
        return self.compare_status(owner, repo, base, head) in ("behind", "identical")


def first_tag_containing(client: GithubClient, owner: str, repo: str, *, sha: str, tags: list[str]) -> str | None:
    """The oldest tag that contains the fix commit; ``tags`` arrive newest first from the API."""
    for tag in reversed(tags):
        if client.contains(owner, repo, tag, sha):
            return tag
    return None
