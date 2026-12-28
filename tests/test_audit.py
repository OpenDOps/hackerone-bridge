"""Tests for the JSONL audit trail."""

from __future__ import annotations

import json
from pathlib import Path

from h1bridge.audit.log import AuditLog


def test_audit_log_appends_jsonl(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "log" / "audit.jsonl", now=lambda: "2026-12-28T00:00:00+00:00")
    log.log("operator", "auth login", target="keychain")
    log.log("operator", "doctor", detail="offline")
    lines = (tmp_path / "log" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["action"] == "auth login" and first["target"] == "keychain"
    assert log.tail(1)[0]["detail"] == "offline"
    assert log.tail(0) == []
