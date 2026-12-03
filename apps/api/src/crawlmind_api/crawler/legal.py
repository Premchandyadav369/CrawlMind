"""
Legal Compliance & Robot Ethics Engine.
Handles async robots.txt parsing, X-Robots-Tag inspection, PII data minimization, and adaptive politeness.
"""

import logging
import re
import time
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import httpx

from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, validate_url_safety

logger = logging.getLogger("crawlmind.legal")


class ComplianceCheckResult:
    def __init__(
        self,
        allowed: bool,
        reason: str,
        crawl_delay: float | None = None,
        sitemaps: list[str] | None = None,
    ):
        self.allowed = allowed
        self.reason = reason
        self.crawl_delay = crawl_delay
        self.sitemaps = sitemaps or []


class RobotsTxtCache:
    """Caches and evaluates robots.txt rules per host domain to ensure 100% legal compliance."""

    def __init__(self, ttl_seconds: float = 3600.0):
        self._parsers: dict[str, RobotFileParser] = {}
        self._last_fetched: dict[str, float] = {}
        self.ttl_seconds = ttl_seconds

    def _build_result(
        self, parser: RobotFileParser, url: str, user_agent: str
    ) -> ComplianceCheckResult:
        can_fetch = parser.can_fetch(user_agent, url)
        raw_delay = parser.crawl_delay(user_agent)
        delay: float | None = None
        if raw_delay is not None:
            try:
                delay = float(raw_delay)
            except (ValueError, TypeError):
                delay = None

        sitemaps = parser.site_maps() or []

        if not can_fetch:
            return ComplianceCheckResult(
                allowed=False,
                reason=f"Restricted by robots.txt Disallow rule for user-agent '{user_agent}'",
                crawl_delay=delay,
                sitemaps=sitemaps,
            )

        return ComplianceCheckResult(
            allowed=True,
            reason="Permitted by robots.txt policy",
            crawl_delay=delay,
            sitemaps=sitemaps,
        )

    async def is_allowed_async(
        self, url: str, user_agent: str = settings.DEFAULT_USER_AGENT
    ) -> ComplianceCheckResult:
        """Non-blocking async robots.txt verification with SSRF protection."""
        try:
            safe_url = validate_url_safety(url)
        except SSRFValidationError as exc:
            return ComplianceCheckResult(allowed=False, reason=f"SSRF Blocked: {exc!s}")

        parsed = urlparse(safe_url)
        domain = f"{parsed.scheme}://{parsed.netloc}"
        now = time.time()
        parser = self._parsers.get(domain)

        if not parser or (now - self._last_fetched.get(domain, 0.0)) > self.ttl_seconds:
            parser = RobotFileParser()
            robots_url = f"{domain}/robots.txt"
            parser.set_url(robots_url)
            try:
                validate_url_safety(robots_url)
                async with httpx.AsyncClient(
                    timeout=5.0, follow_redirects=False, verify=settings.VERIFY_SSL
                ) as client:
                    resp = await client.get(
                        robots_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT}
                    )
                if resp.status_code == 200:
                    parser.parse(resp.text.splitlines())
                elif 400 <= resp.status_code < 500:
                    # RFC 9309: 4xx robots.txt means no crawl restrictions
                    parser.parse(["User-agent: *", "Allow: /"])
                else:
                    # RFC 9309: 5xx robots.txt -> temporary disallow / conservative backoff
                    return ComplianceCheckResult(
                        allowed=False,
                        reason=f"robots.txt returned HTTP {resp.status_code}; conservative disallow applied",
                    )
            except (httpx.HTTPError, SSRFValidationError, ValueError) as e:
                logger.warning(f"Could not fetch robots.txt for {domain}: {e}")
                parser.parse(["User-agent: *", "Allow: /"])

            self._parsers[domain] = parser
            self._last_fetched[domain] = now

        return self._build_result(parser, safe_url, user_agent)

    def is_allowed(
        self, url: str, user_agent: str = settings.DEFAULT_USER_AGENT
    ) -> ComplianceCheckResult:
        """Synchronous robots.txt verification (for sync callers/tests)."""
        try:
            safe_url = validate_url_safety(url)
        except SSRFValidationError as exc:
            return ComplianceCheckResult(allowed=False, reason=f"SSRF Blocked: {exc!s}")

        parsed = urlparse(safe_url)
        domain = f"{parsed.scheme}://{parsed.netloc}"

        now = time.time()
        parser = self._parsers.get(domain)

        if not parser or (now - self._last_fetched.get(domain, 0.0)) > self.ttl_seconds:
            parser = RobotFileParser()
            robots_url = f"{domain}/robots.txt"
            parser.set_url(robots_url)
            try:
                with httpx.Client(
                    timeout=5.0, follow_redirects=False, verify=settings.VERIFY_SSL
                ) as client:
                    resp = client.get(
                        robots_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT}
                    )
                if resp.status_code == 200:
                    parser.parse(resp.text.splitlines())
                elif 400 <= resp.status_code < 500:
                    parser.parse(["User-agent: *", "Allow: /"])
                else:
                    return ComplianceCheckResult(
                        allowed=False,
                        reason=f"robots.txt returned HTTP {resp.status_code}; conservative disallow applied",
                    )
            except (httpx.HTTPError, OSError, ValueError) as e:
                logger.warning(f"Could not fetch robots.txt for {domain}: {e}")
                parser.parse(["User-agent: *", "Allow: /"])

            self._parsers[domain] = parser
            self._last_fetched[domain] = now

        return self._build_result(parser, safe_url, user_agent)


robots_cache = RobotsTxtCache()


class RobotsMetaInspector:
    """Inspects HTML <meta name="robots"> and X-Robots-Tag HTTP headers."""

    @staticmethod
    def inspect(headers: dict[str, str], html_meta_content: str | None = None) -> dict[str, bool]:
        directives = {
            "noindex": False,
            "nofollow": False,
            "noarchive": False,
            "nosnippet": False,
        }

        # Normalize header keys case-insensitively
        lower_headers = {k.lower(): v for k, v in headers.items()}
        x_robots = lower_headers.get("x-robots-tag", "").lower()
        if x_robots:
            for directive in directives:
                if directive in x_robots:
                    directives[directive] = True

        # Check HTML Meta Tag
        if html_meta_content:
            content_lower = html_meta_content.lower()
            for directive in directives:
                if directive in content_lower:
                    directives[directive] = True

        return directives


class PIIDataMinimizer:
    """Sanitizes text content to strip PII and sensitive identifiers before indexing (GDPR/CCPA compliant)."""

    SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    CREDIT_CARD_PATTERN = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")
    BEARER_TOKEN_PATTERN = re.compile(r"bearer\s+[a-zA-Z0-9_\-\.]{16,}", re.IGNORECASE)
    NAMED_SECRET_PATTERN = re.compile(
        r"\b(api[_-]?key|secret|token|password|passwd)([\s=:\"]+)[a-zA-Z0-9_\-\.]{12,}",
        re.IGNORECASE,
    )
    AWS_ACCESS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
    PREFIXED_KEY_PATTERN = re.compile(r"\b(?:sk-|ghp_|cm_live_)[a-zA-Z0-9_\-]{12,}\b")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    @classmethod
    def sanitize(cls, text: str, redact_emails: bool = False) -> str:
        sanitized = cls.SSN_PATTERN.sub("[REDACTED-SSN]", text)
        sanitized = cls.CREDIT_CARD_PATTERN.sub("[REDACTED-CARD]", sanitized)
        sanitized = cls.BEARER_TOKEN_PATTERN.sub("bearer [REDACTED-TOKEN]", sanitized)
        sanitized = cls.NAMED_SECRET_PATTERN.sub(r"\1\2[REDACTED-KEY]", sanitized)
        sanitized = cls.AWS_ACCESS_KEY_PATTERN.sub("[REDACTED-AWS-KEY]", sanitized)
        sanitized = cls.PREFIXED_KEY_PATTERN.sub("[REDACTED-SECRET]", sanitized)
        if redact_emails:
            sanitized = cls.EMAIL_PATTERN.sub("[REDACTED-EMAIL]", sanitized)
        return sanitized


class AdaptiveTokenBucketLimiter:
    """Domain-level Token Bucket rate limiter ensuring adaptive politeness."""

    def __init__(self, default_rate: float = 2.0, capacity: float = 5.0):
        self.default_rate = default_rate  # tokens per second
        self.capacity = capacity
        self._domain_tokens: dict[str, float] = {}
        self._domain_last_update: dict[str, float] = {}

    def acquire(self, domain: str, custom_delay: float | None = None) -> float:
        now = time.time()
        last = self._domain_last_update.get(domain, now)
        rate = (1.0 / custom_delay) if custom_delay and custom_delay > 0 else self.default_rate

        tokens = self._domain_tokens.get(domain, self.capacity)
        tokens += (now - last) * rate
        tokens = min(self.capacity, tokens)

        if tokens >= 1.0:
            self._domain_tokens[domain] = tokens - 1.0
            self._domain_last_update[domain] = now
            return 0.0

        wait_time = (1.0 - tokens) / rate
        self._domain_tokens[domain] = 0.0
        self._domain_last_update[domain] = now + wait_time
        return wait_time


rate_limiter = AdaptiveTokenBucketLimiter()
