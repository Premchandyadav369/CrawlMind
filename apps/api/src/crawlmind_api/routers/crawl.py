"""
Crawl Management, Document Inspection & Legal Compliance REST Endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from crawlmind_api.core.security import SSRFValidationError, validate_url_safety, verify_api_key
from crawlmind_api.core.telemetry import telemetry_bus
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.crawler.legal import robots_cache

router = APIRouter(prefix="/api/v1/crawl", tags=["Crawler & Legal Ethics"])


class StartCrawlRequest(BaseModel):
    urls: list[str]
    max_depth: int | None = 2
    max_pages: int | None = 25
    run_sync: bool = False
    mode: str = "COMPLIANCE"
    follow_external_links: bool = False
    ignore_robots: bool = False
    skip_pii_redaction: bool = False
    max_domains: int = 10
    namespace: str | None = None


class CrawlJobResponse(BaseModel):
    job_id: str
    status: str
    mode: str = "COMPLIANCE"
    follow_external_links: bool = False
    ignore_robots: bool = False
    skip_pii_redaction: bool = False
    namespace: str | None = None
    seed_urls: list[str]
    max_depth: int
    max_pages: int
    pages_crawled: int
    pages_failed: int
    pages_skipped_legal: int = 0
    chunks_indexed: int = 0
    triples_extracted: int = 0


class ComplianceCheckRequest(BaseModel):
    url: str


@router.post("/start", response_model=CrawlJobResponse)
async def start_crawl(payload: StartCrawlRequest, api_key: str = Depends(verify_api_key)):
    if not payload.urls:
        raise HTTPException(status_code=400, detail="At least one seed URL must be provided.")

    validated_urls: list[str] = []
    for raw_url in payload.urls:
        try:
            validated_urls.append(validate_url_safety(raw_url))
        except SSRFValidationError as exc:
            raise HTTPException(status_code=400, detail=f"SSRF Guard blocked URL: {exc!s}") from exc

    job_id = await crawl_engine.start_job(
        seed_urls=validated_urls,
        max_depth=payload.max_depth if payload.max_depth is not None else 2,
        max_pages=payload.max_pages if payload.max_pages is not None else 25,
        run_sync=payload.run_sync,
        mode=payload.mode,
        follow_external_links=payload.follow_external_links,
        ignore_robots=payload.ignore_robots,
        skip_pii_redaction=payload.skip_pii_redaction,
        max_domains=payload.max_domains,
        namespace=payload.namespace,
    )
    job = crawl_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=500, detail="Failed to initialize crawl job.")

    return CrawlJobResponse(
        job_id=job.job_id,
        status=job.status,
        mode=job.mode,
        follow_external_links=job.follow_external_links,
        ignore_robots=job.ignore_robots,
        skip_pii_redaction=job.skip_pii_redaction,
        namespace=job.namespace,
        seed_urls=job.seed_urls,
        max_depth=job.max_depth,
        max_pages=job.max_pages,
        pages_crawled=job.pages_crawled,
        pages_failed=job.pages_failed,
        pages_skipped_legal=job.pages_skipped_legal,
        chunks_indexed=job.chunks_indexed,
        triples_extracted=job.triples_extracted,
    )


@router.post("/cancel/{job_id}")
async def cancel_crawl(job_id: str, api_key: str = Depends(verify_api_key)):
    if not await crawl_engine.cancel_job(job_id):
        raise HTTPException(status_code=404, detail=f"Crawl job '{job_id}' not found.")
    return {"message": f"Crawl job '{job_id}' cancelled.", "job_id": job_id}


@router.get("/status/{job_id}", response_model=CrawlJobResponse)
async def get_crawl_status(job_id: str):
    job = crawl_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Crawl job '{job_id}' not found.")

    return CrawlJobResponse(
        job_id=job.job_id,
        status=job.status,
        mode=job.mode,
        follow_external_links=job.follow_external_links,
        ignore_robots=job.ignore_robots,
        skip_pii_redaction=job.skip_pii_redaction,
        namespace=job.namespace,
        seed_urls=job.seed_urls,
        max_depth=job.max_depth,
        max_pages=job.max_pages,
        pages_crawled=job.pages_crawled,
        pages_failed=job.pages_failed,
        pages_skipped_legal=job.pages_skipped_legal,
        chunks_indexed=job.chunks_indexed,
        triples_extracted=job.triples_extracted,
    )


@router.get("/jobs")
async def list_jobs():
    jobs_sorted = sorted(
        crawl_engine.jobs.values(),
        key=lambda j: j.created_at,
        reverse=True,
    )
    return [job.to_summary_dict() for job in jobs_sorted]


@router.get("/jobs/{job_id}/documents")
async def get_job_documents(job_id: str):
    job = crawl_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Crawl job '{job_id}' not found.")
    return {
        "job_id": job.job_id,
        "status": job.status,
        "total_documents": len(job.crawled_documents),
        "documents": job.crawled_documents,
    }


@router.get("/events")
async def get_recent_events(
    job_id: str = Query(default="all"),
    limit: int = Query(default=50, ge=1, le=200),
):
    """HTTP polling fallback returning buffered telemetry events (used in serverless deployments)."""
    return {
        "job_id": job_id,
        "events": telemetry_bus.get_recent(job_id=job_id, limit=limit),
    }


@router.post("/compliance-check")
async def check_url_compliance(payload: ComplianceCheckRequest):
    """Checks SSRF clearance, async robots.txt disallow rules, crawl delays, and sitemaps."""
    ssrf_status = "PASSED"
    ssrf_reason = "Public host permitted"

    try:
        validate_url_safety(payload.url)
    except SSRFValidationError as e:
        ssrf_status = "BLOCKED"
        ssrf_reason = str(e)

    robots_check = await robots_cache.is_allowed_async(payload.url)

    return {
        "url": payload.url,
        "ssrf_guard": {
            "status": ssrf_status,
            "reason": ssrf_reason,
        },
        "robots_txt": {
            "allowed": robots_check.allowed,
            "reason": robots_check.reason,
            "crawl_delay": robots_check.crawl_delay,
            "sitemaps": robots_check.sitemaps,
        },
        "pii_sanitization": "Enabled (GDPR/CCPA compliant auto-redaction)",
    }
