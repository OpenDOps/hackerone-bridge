"""Tests for the GitHub releases client and the publication gates."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx

from h1bridge.github.releases import GithubClient, first_tag_containing
from h1bridge.publish import gates

BASE = "https://api.github.com"


def make_client(clock: Any, handler: Callable[[httpx.Request], httpx.Response]) -> GithubClient:
    transport = httpx.MockTransport(handler)
    return GithubClient(
        base_url=BASE,
        token="gho_test",
        api_version="2026-03-10",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=BASE),
    )


def test_pull_returns_merge_state(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-GitHub-Api-Version"] == "2026-03-10"
        return httpx.Response(
            200, json={"number": 7, "merged_at": "2026-12-20T00:00:00Z", "merge_commit_sha": "abc123def"}
        )

    client = make_client(fake_clock, handler)
    pull = client.pull("gonka-ai", "gonka", 7)
    assert pull["merged_at"] is not None and pull["merge_commit_sha"].startswith("abc123")


def test_containment_uses_behind_or_identical(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "v0.2.18..." in str(request.url):
            return httpx.Response(200, json={"status": "behind", "ahead_by": 0, "behind_by": 3})
        if "v0.2.17..." in str(request.url):
            return httpx.Response(200, json={"status": "ahead", "ahead_by": 5, "behind_by": 0})
        return httpx.Response(200, json={"status": "identical", "ahead_by": 0, "behind_by": 0})

    client = make_client(fake_clock, handler)
    assert client.contains("o", "r", "v0.2.18", "abc") is True
    assert client.contains("o", "r", "v0.2.17", "abc") is False
    assert client.contains("o", "r", "v0.2.18", "v0.2.18") is True


def test_first_tag_containing_walks_oldest_first(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "v0.2.19..." in str(request.url):
            return httpx.Response(200, json={"status": "ahead"})
        return httpx.Response(200, json={"status": "behind"})

    client = make_client(fake_clock, handler)
    tag = first_tag_containing(client, "o", "r", sha="abc", tags=["v0.2.19", "v0.2.18"])
    assert tag == "v0.2.18"


def test_fix_merged_gate_by_pr(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/pulls/7"):
            return httpx.Response(200, json={"merged_at": None, "merge_commit_sha": None})
        return httpx.Response(200, json={"merged_at": "2026-12-20T00:00:00Z", "merge_commit_sha": "abc123def456"})

    client = make_client(fake_clock, handler)
    assert gates.fix_merged(client, "o", "r", fix_pr=7).passed is False
    result = gates.fix_merged(client, "o", "r", fix_pr=8)
    assert result.passed is True and "abc123def456"[:10] in result.detail


def test_fix_merged_gate_by_sha_uses_the_default_branch(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/repos/o/r"):
            return httpx.Response(200, json={"default_branch": "main"})
        if url.endswith("/commits/abc123"):
            return httpx.Response(200, json={"sha": "abc123"})
        if "main...abc123" in url:
            return httpx.Response(200, json={"status": "behind"})
        return httpx.Response(200, json={"status": "divergent"})

    client = make_client(fake_clock, handler)
    assert gates.fix_merged(client, "o", "r", fix_sha="abc123").passed is True
    assert gates.fix_merged(client, "o", "r", fix_sha="abc123").detail.startswith("abc123")


def test_release_tagged_gate(fake_clock: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "tags" in str(request.url):
            return httpx.Response(200, json=[{"name": "v0.2.19"}, {"name": "v0.2.18"}])
        if "v0.2.19..." in str(request.url):
            return httpx.Response(200, json={"status": "ahead"})
        return httpx.Response(200, json={"status": "behind"})

    client = make_client(fake_clock, handler)
    result = gates.release_tagged(client, "o", "r", fix_sha="abc123", tag_prefix="v")
    assert result.passed is True and "v0.2.18" in result.detail


def test_text_reviewed_gate() -> None:
    assert gates.text_reviewed(recorded_hash=None, current_hash="h").passed is False
    assert gates.text_reviewed(recorded_hash="h", current_hash=None).passed is False
    assert gates.text_reviewed(recorded_hash="h", current_hash="g").passed is False
    assert gates.text_reviewed(recorded_hash="h", current_hash="h").passed is True
