"""Tests for the attachment upload helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from h1bridge.h1.attachments import upload_bytes, upload_path
from h1bridge.h1.client import H1Client, H1Error

BASE = "https://api.hackerone.com/v1"


def make_client(clock: Any, handler: Any) -> H1Client:
    transport = httpx.MockTransport(handler)
    return H1Client(
        base_url=BASE,
        identifier="id",
        token="tok",
        read_per_minute=600,
        write_per_20_seconds=25,
        version="0.1.0",
        clock=clock.monotonic,
        sleeper=clock.sleep,
        http_client=httpx.Client(transport=transport, base_url=BASE),
    )


def test_upload_bytes_posts_multipart_and_returns_id(fake_clock: Any) -> None:
    """Test flow:
    1. Capture the multipart request.
    2. Upload a byte payload with a filename and a content type.
    3. Assert the request hit the attachments endpoint and returned the data id.
    """
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["content_type_header"] = request.headers.get("content-type", "")
        captured["body"] = request.content
        return httpx.Response(201, json={"data": {"id": "att-1"}})

    client = make_client(fake_clock, handler)
    result = upload_bytes(client, filename="proof.txt", content=b"hello", content_type="text/plain")
    assert result == "att-1"
    assert captured["method"] == "POST"
    assert captured["url"].endswith("/reports/attachments")
    assert "multipart/form-data" in captured["content_type_header"]
    assert b'name="file"' in captured["body"]
    assert b'filename="proof.txt"' in captured["body"]
    assert b"text/plain" in captured["body"]
    assert b"hello" in captured["body"]


def test_upload_path_reads_bytes_and_guesses_content_type(fake_clock: Any, tmp_path: Path) -> None:
    """Test flow:
    1. Write a text file to disk.
    2. Upload it by path.
    3. Assert the id is returned and the multipart body carried the filename and the text/plain type.
    """
    path = tmp_path / "proof.txt"
    path.write_bytes(b"oracle scratch proof")

    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.content
        return httpx.Response(201, json={"data": {"id": "att-2"}})

    client = make_client(fake_clock, handler)
    result = upload_path(client, path)
    assert result == "att-2"
    assert b'filename="proof.txt"' in captured["body"]
    assert b"text/plain" in captured["body"]
    assert b"oracle scratch proof" in captured["body"]


def test_upload_bytes_propagates_http_errors(fake_clock: Any) -> None:
    """Test flow:
    1. Answer the upload with a 403.
    2. Upload and assert the client's H1Error propagates with its status.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"errors": [{"detail": "no report management"}]})

    client = make_client(fake_clock, handler)
    with pytest.raises(H1Error) as raised:
        upload_bytes(client, filename="proof.txt", content=b"hello", content_type="text/plain")
    assert raised.value.status == 403
