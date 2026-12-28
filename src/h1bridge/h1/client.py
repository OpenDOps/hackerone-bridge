"""The HackerOne API v1 client: Basic auth, token buckets, Retry-After handling, JSON:API errors, pagination.

Rate limits follow docs/api-notes.md §1.1: reads 600 requests per minute (report pages 300), writes
25 per 20 seconds; the buckets run at 80 percent. A 429 waits for ``Retry-After`` and retries the
same request; a 5xx backs off exponentially. Pagination follows ``links.next`` until it is absent and
never trusts ``links.last``, which the activities endpoint caches for up to 60 seconds.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx


class H1Error(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"H1 API {status}: {detail}")
        self.status = status
        self.detail = detail


class RateLimiter:
    """A token bucket; the clock and sleeper are injectable so tests never sleep."""

    def __init__(
        self,
        max_events: int,
        per_seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_events <= 0:
            raise ValueError("max_events must be positive")
        self._capacity = float(max_events)
        self._per_seconds = per_seconds
        self._tokens = float(max_events)
        self._updated = clock()
        self._clock = clock
        self._sleeper = sleeper

    def acquire(self) -> None:
        while True:
            now = self._clock()
            refill_rate = self._capacity / self._per_seconds
            self._tokens = min(self._capacity, self._tokens + (now - self._updated) * refill_rate)
            self._updated = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return
            self._sleeper((1.0 - self._tokens) / refill_rate)


class H1Client:
    def __init__(
        self,
        *,
        base_url: str,
        identifier: str,
        token: str,
        read_per_minute: int = 240,
        write_per_20_seconds: int = 20,
        page_size: int = 100,
        max_retries: int = 3,
        timeout_seconds: float = 60.0,
        version: str = "0",
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.page_size = page_size
        self.max_retries = max_retries
        self._sleeper = sleeper
        self._read_limiter = RateLimiter(read_per_minute, 60.0, clock=clock, sleeper=sleeper)
        self._write_limiter = RateLimiter(write_per_20_seconds, 20.0, clock=clock, sleeper=sleeper)
        if http_client is not None:
            http_client.auth = (identifier, token)
            self._http = http_client
        else:
            self._http = httpx.Client(
                base_url=base_url,
                auth=(identifier, token),
                timeout=timeout_seconds,
                headers={"User-Agent": f"hackerone-bridge/{version}", "Accept": "application/json"},
            )

    def close(self) -> None:
        self._http.close()

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("GET", path, params=params)

    def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", path, json_body=body)

    def put(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", path, json_body=body)

    def delete(self, path: str) -> dict[str, Any]:
        return self._request("DELETE", path)

    def post_multipart(self, path: str, files: dict[str, tuple[str, bytes, str]]) -> dict[str, Any]:
        """Upload one multipart file (filename, content, content type); the write bucket guards the call."""
        self._write_limiter.acquire()
        response = self._http.post(path, files=files)
        if response.status_code >= 400:
            raise self._api_error(response)
        payload: dict[str, Any] = response.json()
        return payload

    def paginate(
        self, path: str, params: dict[str, Any] | None = None, *, page_cap: int = 2000
    ) -> Iterator[dict[str, Any]]:
        query = dict(params or {})
        query.setdefault("page[size]", self.page_size)
        url: str | None = path
        first = True
        seen: set[str] = set()
        pages = 0
        while url:
            pages += 1
            if pages > page_cap:
                raise H1Error(0, f"pagination exceeded {page_cap} pages")
            payload = self.get(url, params=query if first else None)
            first = False
            yield from payload.get("data", [])
            url = payload.get("links", {}).get("next")
            if url and url in seen:
                raise H1Error(0, "pagination loop detected")
            if url:
                seen.add(url)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        limiter = self._read_limiter if method == "GET" else self._write_limiter
        last_error: H1Error | None = None
        for attempt in range(self.max_retries + 1):
            limiter.acquire()
            response = self._http.request(method, path, params=params, json=json_body)
            if response.status_code == httpx.codes.TOO_MANY_REQUESTS:
                wait = float(response.headers.get("Retry-After", "1"))
                self._sleeper(wait)
                last_error = H1Error(429, f"rate limited; waited {wait}s")
                continue
            if response.status_code >= 500:
                self._sleeper(min(30.0, 0.5 * 2**attempt))
                last_error = H1Error(response.status_code, "server error")
                continue
            if response.status_code >= 400:
                raise self._api_error(response)
            payload: dict[str, Any] = response.json()
            return payload
        raise last_error if last_error else H1Error(0, "request failed")

    @staticmethod
    def _api_error(response: httpx.Response) -> H1Error:
        detail = response.text[:200]
        try:
            errors = response.json().get("errors", [])
            if errors:
                first = errors[0]
                detail = str(first.get("detail") or first.get("title") or detail)
        except (ValueError, AttributeError):
            pass
        return H1Error(response.status_code, detail)
