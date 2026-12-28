"""The publication gates: fix merged, release tagged, text reviewed (docs/publishing.md §5).

Every gate answers as a ``GateResult``; ``publish advisory`` refuses while one is open unless the
operator passes ``--override-gate`` with a reason, which goes to the audit log.
"""

from __future__ import annotations

from dataclasses import dataclass

from h1bridge.github.releases import GithubClient, first_tag_containing


@dataclass
class GateResult:
    name: str
    passed: bool
    detail: str


def fix_merged(
    client: GithubClient,
    owner: str,
    repo: str,
    *,
    fix_pr: int | None = None,
    fix_sha: str | None = None,
) -> GateResult:
    """Is the fix on the default branch? A merged PR passes; a bare sha must be reachable from the default branch."""
    if fix_pr is None and fix_sha is None:
        return GateResult("fix_merged", False, "no fix given; pass --fix-pr or --fix-sha")
    if fix_pr is not None:
        pull = client.pull(owner, repo, fix_pr)
        merged_at = pull.get("merged_at")
        if not merged_at:
            return GateResult("fix_merged", False, f"PR #{fix_pr} is not merged")
        sha = str(pull.get("merge_commit_sha") or "")
        return GateResult("fix_merged", True, f"PR #{fix_pr} merged as {sha[:10] or '?'}")
    assert fix_sha is not None
    client.commit(owner, repo, fix_sha)
    repo_payload = client.repository(owner, repo)
    default_branch = str(repo_payload.get("default_branch", "main"))
    status = client.compare_status(owner, repo, default_branch, fix_sha)
    if status in ("behind", "identical"):
        return GateResult("fix_merged", True, f"{fix_sha[:10]} is contained in the default branch {default_branch}")
    return GateResult("fix_merged", False, f"{fix_sha[:10]} is not reachable from {default_branch} (status {status})")


def release_tagged(
    client: GithubClient,
    owner: str,
    repo: str,
    *,
    fix_sha: str,
    tag_prefix: str = "v",
) -> GateResult:
    """Does a release tag contain the fix? Returns the oldest containing tag in the detail."""
    tags = [tag for tag in client.tags(owner, repo) if tag.startswith(tag_prefix)]
    if not tags:
        return GateResult("release_tagged", False, f"no release tag with prefix {tag_prefix}")
    tag = first_tag_containing(client, owner, repo, sha=fix_sha, tags=tags)
    if tag is None:
        return GateResult("release_tagged", False, f"none of the {len(tags)} tags contains {fix_sha[:10]}")
    return GateResult("release_tagged", True, f"first release containing the fix: {tag}")


def text_reviewed(*, recorded_hash: str | None, current_hash: str | None) -> GateResult:
    """Did a person review the rendered advisory text? The hashes must both exist and match."""
    if recorded_hash is None:
        return GateResult("text_reviewed", False, "the rendered text was not reviewed yet")
    if current_hash is None:
        return GateResult("text_reviewed", False, "no rendered text to compare against")
    if recorded_hash != current_hash:
        return GateResult("text_reviewed", False, "the text changed after the review; review again")
    return GateResult("text_reviewed", True, "reviewed by the operator; the text is unchanged since")
