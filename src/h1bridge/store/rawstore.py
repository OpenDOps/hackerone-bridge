"""The immutable raw archive: one zstd JSON file per fetched report version, content-addressed."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import zstandard

FILE_PATTERN = re.compile(r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{6}Z)-(?P<sha256>[0-9a-f]{16})\.json\.zst$")


@dataclass
class RawVersion:
    path: Path
    timestamp: str
    sha256: str


class RawStore:
    def __init__(self, root: Path) -> None:
        self._root = root

    def write_report(self, report_id: str, payload: bytes, *, timestamp: str) -> RawVersion:
        """Store one fetched payload; the file name carries the content hash, so an identical refetch is a no-op."""
        digest = hashlib.sha256(payload).hexdigest()
        directory = self._root / "report" / report_id
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{timestamp}-{digest[:16]}.json.zst"
        if not path.exists():
            compressor = zstandard.ZstdCompressor(level=9)
            path.write_bytes(compressor.compress(payload))
        return RawVersion(path=path, timestamp=timestamp, sha256=digest)

    def versions(self, report_id: str) -> list[RawVersion]:
        """List the versions; the full content digest comes from the payload, the file name carries only its prefix."""
        directory = self._root / "report" / report_id
        versions: list[RawVersion] = []
        for path in sorted(directory.glob("*.json.zst")):
            match = FILE_PATTERN.match(path.name)
            if not match:
                continue
            payload = self.read(RawVersion(path=path, timestamp=match.group("timestamp"), sha256=match.group("sha256")))
            digest = hashlib.sha256(payload).hexdigest()
            if not digest.startswith(match.group("sha256")):
                continue
            versions.append(RawVersion(path=path, timestamp=match.group("timestamp"), sha256=digest))
        return versions

    def read(self, version: RawVersion) -> bytes:
        decompressor = zstandard.ZstdDecompressor()
        return decompressor.decompress(version.path.read_bytes(), max_output_size=512 * 1024 * 1024)

    def prune_report(self, report_id: str) -> int:
        """Keep the first version, the last version and the first of every distinct content hash."""
        versions = self.versions(report_id)
        seen_hashes: set[str] = set()
        keep: set[Path] = set()
        for version in versions:
            if version.sha256 not in seen_hashes:
                seen_hashes.add(version.sha256)
                keep.add(version.path)
        if versions:
            keep.add(versions[-1].path)
        removed = 0
        for version in versions:
            if version.path not in keep:
                version.path.unlink(missing_ok=True)
                removed += 1
        return removed
