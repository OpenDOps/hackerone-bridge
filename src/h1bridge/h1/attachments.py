"""Attachment uploads for the import flow (docs/api-notes.md §1.4, docs/publishing.md §6.3).

Uploads are writes to HackerOne: the caller MUST call these only behind the operator's yes flag, so a
dry run never sends a file.
"""

from __future__ import annotations

import mimetypes
from pathlib import Path

from h1bridge.h1.client import H1Client

ATTACHMENTS_ENDPOINT = "/reports/attachments"
FILE_FIELD_NAME = "file"
DEFAULT_CONTENT_TYPE = "application/octet-stream"


def upload_bytes(client: H1Client, *, filename: str, content: bytes, content_type: str) -> str:
    """Upload one file to ``POST /reports/attachments`` and return its id; an ``H1Error`` from the client propagates.

    A write: the caller runs it only behind the yes flag.
    """
    payload = client.post_multipart(ATTACHMENTS_ENDPOINT, {FILE_FIELD_NAME: (filename, content, content_type)})
    return str(payload["data"]["id"])


def upload_path(client: H1Client, path: Path) -> str:
    """Read one file from disk and upload it; the content type comes from its extension or the octet-stream default.

    A write: the caller runs it only behind the yes flag. A missing file raises ``FileNotFoundError``.
    """
    content_type = mimetypes.guess_type(path.name)[0] or DEFAULT_CONTENT_TYPE
    return upload_bytes(client, filename=path.name, content=path.read_bytes(), content_type=content_type)
