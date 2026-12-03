"""
Healthcheck, System Status, HydraDB Reachability, and Operational Metrics Endpoints.
"""

from fastapi import APIRouter

from crawlmind_api.core.config import settings
from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import metrics
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.graph.hydradb import hydradb_client
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.vector_store import vector_store

router = APIRouter(tags=["System & Observability"])


@router.get("/health")
async def health_check():
    hydradb_status = await hydradb_client.check_health_async()
    return {
        "status": "healthy",
        "project": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "environment": settings.ENVIRONMENT,
        "ssrf_guard": not settings.ALLOW_PRIVATE_IPS,
        "ssl_verification": settings.VERIFY_SSL,
        "storage_backend": storage.db_path,
        "hydradb": hydradb_status,
    }


@router.get("/metrics")
async def get_metrics():
    return {
        "system": metrics.to_dict(),
        "vector_store_count": vector_store.count,
        "graph_node_count": knowledge_graph_store.graph.number_of_nodes(),
        "graph_edge_count": knowledge_graph_store.graph.number_of_edges(),
        "total_jobs": len(crawl_engine.jobs),
        "ssrf_guard_enabled": not settings.ALLOW_PRIVATE_IPS,
        "crawl_delay_seconds": settings.CRAWL_DELAY_SECONDS,
        "hydradb_enabled": hydradb_client.enabled,
    }
