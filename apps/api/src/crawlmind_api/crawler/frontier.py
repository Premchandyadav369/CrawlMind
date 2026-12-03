"""
URL Frontier: Manages priority crawl queues, deduplication, and domain politeness.
"""

import heapq
import time
from urllib.parse import urlparse


class CrawlTarget:
    def __init__(self, url: str, depth: int = 0, priority: int = 10):
        self.url = url
        self.depth = depth
        self.priority = priority
        self.discovered_at = time.time()

    def __lt__(self, other: "CrawlTarget"):
        # Higher priority first, then shallow depth, then earlier discovery
        if self.priority != other.priority:
            return self.priority > other.priority
        if self.depth != other.depth:
            return self.depth < other.depth
        return self.discovered_at < other.discovered_at


class URLFrontier:
    """Enterprise URL Frontier with bloom-hash deduplication and politeness delays."""

    def __init__(self, crawl_delay_seconds: float = 0.5):
        self._queue: list[CrawlTarget] = []
        self._visited_urls: set[str] = set()
        self._domain_last_crawl: dict[str, float] = {}
        self.crawl_delay_seconds = crawl_delay_seconds

    def add_target(self, url: str, depth: int = 0, priority: int = 10) -> bool:
        normalized = self.normalize_url(url)
        if normalized in self._visited_urls:
            return False
        self._visited_urls.add(normalized)
        target = CrawlTarget(url=normalized, depth=depth, priority=priority)
        heapq.heappush(self._queue, target)
        return True

    def get_next(self) -> CrawlTarget | None:
        if not self._queue:
            return None
        return heapq.heappop(self._queue)

    def can_crawl_domain(self, domain: str) -> bool:
        last = self._domain_last_crawl.get(domain, 0.0)
        return (time.time() - last) >= self.crawl_delay_seconds

    def mark_domain_crawled(self, domain: str):
        self._domain_last_crawl[domain] = time.time()

    @staticmethod
    def normalize_url(url: str) -> str:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        path = parsed.path.rstrip("/") if parsed.path != "/" else "/"
        return f"{scheme}://{netloc}{path}"

    @property
    def remaining(self) -> int:
        return len(self._queue)

    @property
    def visited_count(self) -> int:
        return len(self._visited_urls)
