"""
Async HTTP Fetcher with SSRF-safe redirect resolution, TLS verification, and size caps.
"""

import asyncio
import logging
from urllib.parse import urljoin

import httpx

from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, validate_url_safety

logger = logging.getLogger("crawlmind.fetcher")

ALLOWED_TEXT_TYPES = (
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/markdown",
    "application/xml",
    "text/xml",
    "application/json",
)


class FetchResult:
    def __init__(
        self,
        url: str,
        status_code: int,
        content_type: str = "",
        html: str = "",
        headers: dict[str, str] | None = None,
        error: str | None = None,
    ):
        self.url = url
        self.status_code = status_code
        self.content_type = content_type
        self.html = html
        self.headers = headers or {}
        self.error = error
        self.is_success = 200 <= status_code < 300 and error is None


class AsyncHTTPFetcher:
    """Async HTTP Fetcher with strict SSRF redirect validation, TLS verification, and retries."""

    def __init__(
        self,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        max_redirects: int = 5,
    ):
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.max_redirects = max_redirects

    async def fetch(self, url: str) -> FetchResult:
        try:
            current_url = validate_url_safety(url)
        except SSRFValidationError as e:
            return FetchResult(url=url, status_code=403, error=f"SSRF Block: {e!s}")

        headers = {
            "User-Agent": settings.DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
            "Accept-Language": "en-US,en;q=0.9",
        }

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            verify=settings.VERIFY_SSL,
        ) as client:
            for attempt in range(self.max_retries + 1):
                try:
                    target = current_url
                    response: httpx.Response | None = None

                    for _hop in range(self.max_redirects + 1):
                        response = await client.get(target, headers=headers)
                        if response.is_redirect and "location" in response.headers:
                            next_url = urljoin(target, response.headers["location"])
                            try:
                                target = validate_url_safety(next_url)
                            except SSRFValidationError as e:
                                return FetchResult(
                                    url=next_url,
                                    status_code=403,
                                    error=f"SSRF Redirect Block: {e!s}",
                                )
                            continue
                        break

                    if response is None:
                        return FetchResult(url=url, status_code=500, error="Empty HTTP response")

                    if response.is_redirect:
                        return FetchResult(
                            url=target,
                            status_code=310,
                            error=f"Exceeded maximum redirects ({self.max_redirects})",
                        )

                    content_type = response.headers.get("content-type", "").lower()
                    if content_type and not any(t in content_type for t in ALLOWED_TEXT_TYPES):
                        return FetchResult(
                            url=str(response.url),
                            status_code=415,
                            content_type=content_type,
                            headers=dict(response.headers),
                            error=f"Unsupported non-text content-type: {content_type}",
                        )

                    raw_bytes = response.content
                    if len(raw_bytes) > settings.MAX_RESPONSE_BYTES:
                        raw_bytes = raw_bytes[: settings.MAX_RESPONSE_BYTES]
                        text_body = raw_bytes.decode(response.encoding or "utf-8", errors="replace")
                    else:
                        text_body = response.text

                    # Retry transient 5xx responses
                    if response.status_code >= 500 and attempt < self.max_retries:
                        await asyncio.sleep(0.3 * (attempt + 1))
                        continue

                    return FetchResult(
                        url=str(response.url),
                        status_code=response.status_code,
                        content_type=content_type,
                        html=text_body,
                        headers=dict(response.headers),
                    )
                except httpx.HTTPError as exc:
                    if attempt == self.max_retries:
                        return FetchResult(
                            url=current_url,
                            status_code=504,
                            error=f"Fetch failed after {attempt + 1} attempts: {exc!s}",
                        )
                    await asyncio.sleep(0.3 * (attempt + 1))

        return FetchResult(url=url, status_code=500, error="Unknown fetch failure")
