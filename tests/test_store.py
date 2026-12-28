"""Tests for migrations, FTS5, the job queue and the raw archive."""

from __future__ import annotations

from pathlib import Path

from h1bridge.store import jobs, rawstore, repository

MIGRATIONS = Path(__file__).resolve().parents[1] / "src" / "h1bridge" / "store" / "migrations"

EXPECTED_TABLES = {
    "program",
    "structured_scope",
    "weakness",
    "report",
    "report_body",
    "activity",
    "bounty",
    "swag",
    "summary",
    "attachment",
    "report_enrichment",
    "report_token",
    "review_run",
    "review_issue",
    "review_decision",
    "job",
    "sync_state",
    "duplicate_candidate",
    "triage_brief",
    "triage_brief_item",
    "triage_decision",
    "comparison",
    "comparison_item",
    "lesson",
    "publication",
    "publish_action",
    "finding_link",
    "llm_call",
    "audit_log",
    "embedding_cache",
    "schema_migrations",
}


def test_migrations_apply_once_on_an_empty_database(tmp_path: Path) -> None:
    conn = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    tables = {str(row["name"]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    missing = EXPECTED_TABLES - tables
    assert not missing, f"missing tables: {sorted(missing)}"
    assert repository.apply_migrations(conn, MIGRATIONS) == []
    conn.close()


def test_fts5_search(tmp_path: Path) -> None:
    conn = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    conn.execute(
        "INSERT INTO report_fts(report_id, title, summary, body)"
        " VALUES ('4242', 'Settlement overflow', 'per-slot bound', 'uint32 aggregate')"
    )
    row = conn.execute("SELECT report_id FROM report_fts WHERE report_fts MATCH 'overflow'").fetchone()
    assert row is not None and row["report_id"] == "4242"
    conn.close()


def test_job_queue_lifecycle(tmp_path: Path) -> None:
    conn = repository.connect(tmp_path / "bridge.sqlite", migrations_dir=MIGRATIONS)
    queue = jobs.JobQueue(conn, now=lambda: "2026-12-28T00:00:00+00:00")
    queue.enqueue("enrich", "4242")
    queue.enqueue("enrich", "4242")
    assert queue.counts() == {"pending": 1}
    job = queue.claim(["enrich"])
    assert job is not None and job.key == "4242" and job.attempts == 1
    assert queue.claim(["enrich"]) is None
    queue.complete(job.id)
    assert queue.counts() == {"done": 1}
    queue.enqueue("index", "4242")
    for expected_state in ("pending", "pending", "needs_operator"):
        failing = queue.claim(["index"])
        assert failing is not None
        assert queue.fail(failing.id, "boom") == expected_state
    assert queue.counts() == {"done": 1, "needs_operator": 1}
    conn.close()


def test_rawstore_keeps_first_last_and_distinct_hashes(tmp_path: Path) -> None:
    store = rawstore.RawStore(tmp_path)
    first = store.write_report("4242", b'{"a": 1}', timestamp="2026-12-28T000000Z")
    duplicate = store.write_report("4242", b'{"a": 1}', timestamp="2026-12-28T000100Z")
    changed = store.write_report("4242", b'{"a": 2}', timestamp="2026-12-28T000200Z")
    assert duplicate.path != first.path
    assert store.read(first) == b'{"a": 1}'
    assert len(store.versions("4242")) == 3
    assert store.prune_report("4242") == 1
    remaining = store.versions("4242")
    assert {version.sha256 for version in remaining} == {first.sha256, changed.sha256}
    assert remaining[-1].timestamp == "2026-12-28T000200Z"
