"""
Crawl Engine: Asynchronous crawler coordinator supporting COMPLIANCE and DETECTIVE
(cross-domain investigative demonstration) modes, RAG indexing, Graph extraction, and persistence.
"""

import asyncio
import logging
import os
import time
import uuid
from typing import Any
from urllib.parse import urlparse

from crawlmind_api.agent.osint_tools import grade_security_headers, scan_ioc_and_secrets
from crawlmind_api.core.config import settings
from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import metrics, telemetry_bus
from crawlmind_api.crawler.fetcher import AsyncHTTPFetcher
from crawlmind_api.crawler.frontier import URLFrontier
from crawlmind_api.crawler.legal import (
    PIIDataMinimizer,
    RobotsMetaInspector,
    rate_limiter,
    robots_cache,
)
from crawlmind_api.crawler.parser import DocumentParser
from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.chunker import SemanticChunker
from crawlmind_api.rag.vector_store import vector_store

logger = logging.getLogger("crawlmind.engine")


class CrawlJob:
    def __init__(
        self,
        job_id: str,
        seed_urls: list[str],
        max_depth: int,
        max_pages: int,
        mode: str = "COMPLIANCE",
        follow_external_links: bool = False,
        ignore_robots: bool = False,
        skip_pii_redaction: bool = False,
        max_domains: int = 10,
        namespace: str | None = None,
        case_id: str = "",
    ):
        normalized_mode = mode.upper() if mode else "COMPLIANCE"
        is_unrestricted = normalized_mode in ("UNRESTRICTED", "NON_COMPLIANCE", "DETECTIVE")
        self.job_id = job_id
        self.seed_urls = seed_urls
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.mode = normalized_mode
        self.follow_external_links = follow_external_links or normalized_mode == "UNRESTRICTED"
        self.ignore_robots = ignore_robots or is_unrestricted
        self.skip_pii_redaction = skip_pii_redaction
        self.max_domains = max_domains
        self.namespace = namespace
        self.case_id = case_id
        self.status = "PENDING"
        self.pages_crawled = 0
        self.pages_failed = 0
        self.pages_skipped_legal = 0
        self.chunks_indexed = 0
        self.triples_extracted = 0
        self.discovered_domains: list[str] = []
        self.crawled_documents: list[dict[str, Any]] = []
        self.created_at = time.time()
        self.completed_at: float | None = None
        self.cancelled = False

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "mode": self.mode,
            "follow_external_links": self.follow_external_links,
            "ignore_robots": self.ignore_robots,
            "skip_pii_redaction": self.skip_pii_redaction,
            "namespace": self.namespace,
            "case_id": self.case_id,
            "seed_urls": self.seed_urls,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "pages_crawled": self.pages_crawled,
            "pages_failed": self.pages_failed,
            "pages_skipped_legal": self.pages_skipped_legal,
            "chunks_indexed": self.chunks_indexed,
            "triples_extracted": self.triples_extracted,
            "discovered_domains_count": len(self.discovered_domains),
            "created_at": self.created_at,
            "completed_at": self.completed_at,
        }

    def to_persist_dict(self) -> dict[str, Any]:
        data = self.to_summary_dict()
        data["crawled_documents"] = self.crawled_documents[:50]
        return data


class CrawlEngine:
    """Enterprise Async Crawl Pipeline Manager with Compliance & Detective OSINT Modes."""

    def __init__(self) -> None:
        self.jobs: dict[str, CrawlJob] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self.fetcher = AsyncHTTPFetcher()
        self.chunker = SemanticChunker()

    def load_from_storage(self) -> int:
        saved_jobs = storage.load_jobs()
        for row in saved_jobs:
            jid = row["job_id"]
            if jid not in self.jobs:
                job = CrawlJob(
                    job_id=jid,
                    seed_urls=row["seed_urls"],
                    max_depth=row["max_depth"],
                    max_pages=row["max_pages"],
                )
                job.status = row["status"]
                job.pages_crawled = row["pages_crawled"]
                job.pages_failed = row["pages_failed"]
                job.pages_skipped_legal = row["pages_skipped_legal"]
                job.created_at = row["created_at"]
                job.crawled_documents = row.get("crawled_documents", [])
                self.jobs[jid] = job
        return len(saved_jobs)

    async def start_job(
        self,
        seed_urls: list[str],
        max_depth: int = 3,
        max_pages: int = 100,
        run_sync: bool = False,
        mode: str = "COMPLIANCE",
        follow_external_links: bool = False,
        ignore_robots: bool = False,
        skip_pii_redaction: bool = False,
        max_domains: int = 10,
        namespace: str | None = None,
        case_id: str = "",
    ) -> str:
        normalized_mode = (mode or "COMPLIANCE").upper()
        max_depth_cap = 10 if normalized_mode in ("DETECTIVE", "UNRESTRICTED", "NON_COMPLIANCE") else settings.MAX_CRAWL_DEPTH
        bounded_depth = max(0, min(max_depth, max_depth_cap))
        bounded_pages = max(1, min(max_pages, settings.MAX_PAGES_PER_JOB))
        bounded_domains = max(1, min(max_domains, 50))

        is_serverless = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
        execute_inline = run_sync or is_serverless
        if is_serverless:
            bounded_pages = min(bounded_pages, 10)

        job_id = f"job_{uuid.uuid4().hex[:10]}"
        job = CrawlJob(
            job_id=job_id,
            seed_urls=seed_urls,
            max_depth=bounded_depth,
            max_pages=bounded_pages,
            mode=normalized_mode,
            follow_external_links=follow_external_links,
            ignore_robots=ignore_robots,
            skip_pii_redaction=skip_pii_redaction,
            max_domains=bounded_domains,
            namespace=namespace,
            case_id=case_id,
        )
        self.jobs[job_id] = job
        metrics.active_jobs_count += 1

        if execute_inline:
            await self._run_job(job)
        else:
            task = asyncio.create_task(self._run_job(job))
            self._tasks[job_id] = task
        return job_id

    async def cancel_job(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if not job:
            return False
        job.cancelled = True
        task = self._tasks.get(job_id)
        if task and not task.done():
            task.cancel()
        if job.status in ("PENDING", "RUNNING"):
            job.status = "CANCELLED"
            job.completed_at = time.time()
            metrics.active_jobs_count = max(0, metrics.active_jobs_count - 1)
            storage.save_job(job.to_persist_dict())
            await telemetry_bus.publish(job.job_id, "JOB_CANCELLED", {"job_id": job.job_id})
        return True

    async def _run_job(self, job: CrawlJob) -> None:
        job.status = "RUNNING"
        await telemetry_bus.publish(
            job.job_id,
            "JOB_STARTED",
            {
                "job_id": job.job_id,
                "mode": job.mode,
                "follow_external_links": job.follow_external_links,
                "ignore_robots": job.ignore_robots,
                "seeds": job.seed_urls,
            },
        )

        delay = (
            0.0
            if job.mode in ("UNRESTRICTED", "NON_COMPLIANCE")
            else 0.1
            if job.mode == "DETECTIVE"
            else settings.CRAWL_DELAY_SECONDS
        )
        frontier = URLFrontier(crawl_delay_seconds=delay)
        for url in job.seed_urls:
            frontier.add_target(url, depth=0, priority=10)

        seed_domains = {urlparse(u).netloc.lower() for u in job.seed_urls if urlparse(u).netloc}
        seen_domains: set[str] = set(seed_domains)
        job.discovered_domains = sorted(seen_domains)

        try:
            while (
                frontier.remaining > 0 and job.pages_crawled < job.max_pages and not job.cancelled
            ):
                target = frontier.get_next()
                if not target or target.depth > job.max_depth:
                    continue

                domain = urlparse(target.url).netloc.lower()
                if not domain:
                    continue

                if domain not in seed_domains:
                    if not job.follow_external_links:
                        continue
                    if domain not in seen_domains:
                        if len(seen_domains) >= job.max_domains:
                            continue
                        seen_domains.add(domain)
                        job.discovered_domains = sorted(seen_domains)

                # --- LEGAL COMPLIANCE CHECK 1: Async robots.txt (unless demo override enabled) ---
                crawl_delay: float | None = None
                robots_allowed = True
                if not job.ignore_robots:
                    compliance = await robots_cache.is_allowed_async(target.url)
                    robots_allowed = compliance.allowed
                    crawl_delay = compliance.crawl_delay
                    if not compliance.allowed:
                        job.pages_skipped_legal += 1
                        await telemetry_bus.publish(
                            job.job_id,
                            "LEGAL_SKIPPED",
                            {"url": target.url, "reason": compliance.reason},
                        )
                        continue

                # Apply adaptive token bucket delay (bypassed in unrestricted / detective demo modes)
                wait_sec = rate_limiter.acquire(domain, custom_delay=crawl_delay)
                if wait_sec > 0 and job.mode == "COMPLIANCE":
                    await asyncio.sleep(min(wait_sec, 2.0))

                await telemetry_bus.publish(
                    job.job_id,
                    "FETCHING_URL",
                    {"url": target.url, "depth": target.depth, "pages_crawled": job.pages_crawled},
                )

                started_ms = time.perf_counter()
                result = await self.fetcher.fetch(target.url)
                duration_ms = round((time.perf_counter() - started_ms) * 1000, 1)
                metrics.crawled_urls_total += 1

                if not result.is_success:
                    job.pages_failed += 1
                    await telemetry_bus.publish(
                        job.job_id,
                        "FETCH_ERROR",
                        {"url": target.url, "status": result.status_code, "error": result.error},
                    )
                    continue

                parsed = DocumentParser.parse_content(result.url, result.html, result.content_type)

                # --- LEGAL COMPLIANCE CHECK 2: X-Robots-Tag / HTML Meta directives ---
                directives = RobotsMetaInspector.inspect(result.headers, parsed.robots_meta)
                if directives["noindex"] and not job.ignore_robots:
                    job.pages_skipped_legal += 1
                    await telemetry_bus.publish(
                        job.job_id,
                        "NOINDEX_SKIPPED",
                        {"url": target.url, "reason": "Restricted by X-Robots-Tag or meta noindex"},
                    )
                    continue

                # --- LEGAL COMPLIANCE CHECK 3: PII Data Minimization (bypassed only in explicit unrestricted demo override) ---
                raw_iocs = scan_ioc_and_secrets(parsed.clean_text)
                sanitized_text = (
                    parsed.clean_text
                    if job.skip_pii_redaction
                    else PIIDataMinimizer.sanitize(parsed.clean_text)
                )

                # --- INDEX INTO HYBRID RAG VECTOR STORE ---
                chunks = self.chunker.chunk_document(
                    url=parsed.url,
                    title=parsed.title,
                    text=sanitized_text,
                )
                if chunks:
                    vector_store.add_chunks(chunks)
                    job.chunks_indexed += len(chunks)

                # --- EXTRACT KNOWLEDGE GRAPH TRIPLES (with provenance + optional HydraDB scope) ---
                extracted_count = knowledge_graph_store.ingest_text(
                    sanitized_text,
                    source_url=parsed.url,
                    namespace=job.namespace,
                    case_id=job.case_id,
                )
                clean_domain = domain.split(":")[0]
                graph_triples: list[EntityTriple] = []
                if parsed.title and parsed.title != "Untitled Document":
                    short_title = parsed.title[:60].strip()
                    graph_triples.append(
                        EntityTriple(
                            clean_domain,
                            "publishes",
                            short_title,
                            confidence=0.95,
                            source_url=parsed.url,
                            case_id=job.case_id,
                        )
                    )
                if job.follow_external_links:
                    for ext_host in parsed.investigative_data.get("external_domains", [])[:15]:
                        clean_ext = ext_host.split(":")[0]
                        if clean_ext and clean_ext != clean_domain:
                            graph_triples.append(
                                EntityTriple(
                                    clean_domain,
                                    "links_to",
                                    clean_ext,
                                    confidence=0.9,
                                    source_url=parsed.url,
                                    case_id=job.case_id,
                                )
                            )
                if graph_triples:
                    knowledge_graph_store.add_triples(
                        graph_triples,
                        namespace=job.namespace,
                        case_id=job.case_id,
                    )
                    extracted_count += len(graph_triples)
                job.triples_extracted += extracted_count

                job.pages_crawled += 1
                metrics.extracted_documents_total += 1

                lower_headers = {k.lower(): v for k, v in result.headers.items()}
                header_grade = grade_security_headers(
                    lower_headers, https=parsed.url.startswith("https://")
                )
                headers_snapshot = {
                    k: lower_headers[k]
                    for k in (
                        "server",
                        "x-powered-by",
                        "content-type",
                        "x-robots-tag",
                        "strict-transport-security",
                        "content-security-policy",
                    )
                    if k in lower_headers
                }

                doc_record = {
                    "url": parsed.url,
                    "domain": clean_domain,
                    "title": parsed.title,
                    "depth": target.depth,
                    "status_code": result.status_code,
                    "duration_ms": duration_ms,
                    "word_count": parsed.word_count,
                    "chunks_created": len(chunks),
                    "clean_text": sanitized_text[:4000],
                    "metadata": parsed.metadata,
                    "structured_data": parsed.structured_data,
                    "investigative_data": parsed.investigative_data,
                    "headers_snapshot": headers_snapshot,
                    "osint_signals": {
                        "security_grade": header_grade["grade"],
                        "security_score": header_grade["score"],
                        "missing_headers": header_grade["missing"],
                        "tech_stack": header_grade["tech_stack"],
                        "ioc_findings": raw_iocs,
                    },
                    "robots_allowed": robots_allowed,
                    "links_count": len(parsed.links),
                    "crawled_at": time.time(),
                }
                job.crawled_documents.append(doc_record)

                await telemetry_bus.publish(
                    job.job_id,
                    "PAGE_PARSED",
                    {
                        "url": parsed.url,
                        "title": parsed.title,
                        "status_code": result.status_code,
                        "duration_ms": duration_ms,
                        "word_count": parsed.word_count,
                        "chunks_created": len(chunks),
                        "discovered_links": (
                            len(parsed.links)
                            if (not directives["nofollow"] or job.ignore_robots)
                            else 0
                        ),
                    },
                )

                # Queue internal and (if permitted) external public links
                can_follow = (not directives["nofollow"]) or job.ignore_robots
                if can_follow and target.depth + 1 <= job.max_depth:
                    for link in parsed.links:
                        link_domain = urlparse(link).netloc.lower()
                        if link_domain in seed_domains:
                            frontier.add_target(link, depth=target.depth + 1, priority=6)
                        elif job.follow_external_links and link_domain:
                            frontier.add_target(link, depth=target.depth + 1, priority=4)

                if delay > 0:
                    await asyncio.sleep(delay)

            if not job.cancelled:
                job.status = "COMPLETED"
        except asyncio.CancelledError:
            job.status = "CANCELLED"
        except (OSError, RuntimeError, ValueError) as exc:
            logger.exception(f"Unexpected crawl failure in job {job.job_id}")
            job.status = "FAILED"
            await telemetry_bus.publish(job.job_id, "JOB_FAILED", {"error": str(exc)})
        finally:
            job.completed_at = time.time()
            metrics.active_jobs_count = max(0, metrics.active_jobs_count - 1)
            self._tasks.pop(job.job_id, None)
            storage.save_job(job.to_persist_dict())
            await telemetry_bus.publish(
                job.job_id,
                "JOB_FINISHED",
                {
                    "job_id": job.job_id,
                    "status": job.status,
                    "mode": job.mode,
                    "total_crawled": job.pages_crawled,
                    "total_failed": job.pages_failed,
                    "skipped_legal": job.pages_skipped_legal,
                    "chunks_indexed": job.chunks_indexed,
                    "triples_extracted": job.triples_extracted,
                },
            )

    def get_job(self, job_id: str) -> CrawlJob | None:
        return self.jobs.get(job_id)

    def clear_all(self, persist: bool = True) -> int:
        cleared = len(self.jobs)
        for task in list(self._tasks.values()):
            if not task.done():
                task.cancel()
        self._tasks.clear()
        self.jobs.clear()
        metrics.crawled_urls_total = 0
        metrics.extracted_documents_total = 0
        metrics.active_jobs_count = 0
        if persist:
            storage.clear_jobs()
        return cleared


crawl_engine = CrawlEngine()
