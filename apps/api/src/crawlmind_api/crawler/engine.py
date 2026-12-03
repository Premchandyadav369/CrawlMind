"""
Crawl Engine: Asynchronous crawler coordinator wiring legal compliance, RAG indexing,
Knowledge Graph extraction, SQLite persistence, and live telemetry.
"""

import asyncio
import logging
import os
import time
import uuid
from typing import Any
from urllib.parse import urlparse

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
    def __init__(self, job_id: str, seed_urls: list[str], max_depth: int, max_pages: int):
        self.job_id = job_id
        self.seed_urls = seed_urls
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.status = "PENDING"
        self.pages_crawled = 0
        self.pages_failed = 0
        self.pages_skipped_legal = 0
        self.chunks_indexed = 0
        self.triples_extracted = 0
        self.crawled_documents: list[dict[str, Any]] = []
        self.created_at = time.time()
        self.completed_at: float | None = None
        self.cancelled = False

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "seed_urls": self.seed_urls,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "pages_crawled": self.pages_crawled,
            "pages_failed": self.pages_failed,
            "pages_skipped_legal": self.pages_skipped_legal,
            "chunks_indexed": self.chunks_indexed,
            "triples_extracted": self.triples_extracted,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
        }

    def to_persist_dict(self) -> dict[str, Any]:
        data = self.to_summary_dict()
        data["crawled_documents"] = self.crawled_documents[:50]
        return data


class CrawlEngine:
    """Enterprise Async Crawl Pipeline Manager with Legal Compliance, RAG & Graph Indexing."""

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
    ) -> str:
        bounded_depth = max(0, min(max_depth, settings.MAX_CRAWL_DEPTH))
        bounded_pages = max(1, min(max_pages, settings.MAX_PAGES_PER_JOB))

        # Serverless platforms (Vercel/AWS Lambda) freeze background tasks after returning HTTP response.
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
            job.job_id, "JOB_STARTED", {"job_id": job.job_id, "seeds": job.seed_urls}
        )

        frontier = URLFrontier(crawl_delay_seconds=settings.CRAWL_DELAY_SECONDS)
        for url in job.seed_urls:
            frontier.add_target(url, depth=0, priority=10)

        allowed_domains = {urlparse(u).netloc.lower() for u in job.seed_urls if urlparse(u).netloc}

        try:
            while (
                frontier.remaining > 0 and job.pages_crawled < job.max_pages and not job.cancelled
            ):
                target = frontier.get_next()
                if not target or target.depth > job.max_depth:
                    continue

                domain = urlparse(target.url).netloc.lower()
                if domain not in allowed_domains:
                    continue

                # --- LEGAL COMPLIANCE CHECK 1: Async robots.txt ---
                compliance = await robots_cache.is_allowed_async(target.url)
                if not compliance.allowed:
                    job.pages_skipped_legal += 1
                    await telemetry_bus.publish(
                        job.job_id,
                        "LEGAL_SKIPPED",
                        {"url": target.url, "reason": compliance.reason},
                    )
                    continue

                # Apply adaptive token bucket delay
                wait_sec = rate_limiter.acquire(domain, custom_delay=compliance.crawl_delay)
                if wait_sec > 0:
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
                if directives["noindex"]:
                    job.pages_skipped_legal += 1
                    await telemetry_bus.publish(
                        job.job_id,
                        "NOINDEX_SKIPPED",
                        {"url": target.url, "reason": "Restricted by X-Robots-Tag or meta noindex"},
                    )
                    continue

                # --- LEGAL COMPLIANCE CHECK 3: PII Data Minimization (GDPR/CCPA) ---
                sanitized_text = PIIDataMinimizer.sanitize(parsed.clean_text)

                # --- INDEX INTO HYBRID RAG VECTOR STORE ---
                chunks = self.chunker.chunk_document(
                    url=parsed.url,
                    title=parsed.title,
                    text=sanitized_text,
                )
                if chunks:
                    vector_store.add_chunks(chunks)
                    job.chunks_indexed += len(chunks)

                # --- EXTRACT KNOWLEDGE GRAPH TRIPLES ---
                extracted_count = knowledge_graph_store.ingest_text(sanitized_text)
                clean_domain = domain.split(":")[0]
                if parsed.title and parsed.title != "Untitled Document":
                    short_title = parsed.title[:60].strip()
                    knowledge_graph_store.add_triples(
                        [EntityTriple(clean_domain, "publishes", short_title, confidence=0.95)]
                    )
                    extracted_count += 1
                job.triples_extracted += extracted_count

                job.pages_crawled += 1
                metrics.extracted_documents_total += 1

                doc_record = {
                    "url": parsed.url,
                    "title": parsed.title,
                    "status_code": result.status_code,
                    "duration_ms": duration_ms,
                    "word_count": parsed.word_count,
                    "chunks_created": len(chunks),
                    "clean_text": sanitized_text[:4000],
                    "metadata": parsed.metadata,
                    "structured_data": parsed.structured_data,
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
                        "discovered_links": len(parsed.links) if not directives["nofollow"] else 0,
                    },
                )

                # Discover and queue internal links
                if not directives["nofollow"] and target.depth + 1 <= job.max_depth:
                    for link in parsed.links:
                        link_domain = urlparse(link).netloc.lower()
                        if link_domain in allowed_domains:
                            frontier.add_target(link, depth=target.depth + 1, priority=5)

                await asyncio.sleep(settings.CRAWL_DELAY_SECONDS)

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
                    "total_crawled": job.pages_crawled,
                    "total_failed": job.pages_failed,
                    "skipped_legal": job.pages_skipped_legal,
                    "chunks_indexed": job.chunks_indexed,
                    "triples_extracted": job.triples_extracted,
                },
            )

    def get_job(self, job_id: str) -> CrawlJob | None:
        return self.jobs.get(job_id)


crawl_engine = CrawlEngine()
