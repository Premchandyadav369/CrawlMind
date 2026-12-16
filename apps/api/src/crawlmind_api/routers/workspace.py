"""
Multi-Tenant Workspace REST Router.
"""

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crawlmind_api.agent.detective import detective_engine
from crawlmind_api.agent.jarvis import jarvis_orchestrator
from crawlmind_api.agent.scheduler import research_scheduler
from crawlmind_api.core.security import verify_api_key
from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import telemetry_bus
from crawlmind_api.core.workspace import WorkspaceTier, workspace_manager
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.vector_store import vector_store

router = APIRouter(prefix="/api/v1/workspace", tags=["Multi-Tenant Workspaces"])


class CreateTenantRequest(BaseModel):
    name: str
    tier: str | None = WorkspaceTier.PRO


@router.get("/tenants")
async def list_tenants():
    return [tenant.to_dict() for tenant in workspace_manager.tenants.values()]


@router.post("/create")
async def create_tenant(payload: CreateTenantRequest):
    if not payload.name:
        raise HTTPException(status_code=400, detail="Tenant name must be provided.")

    tenant = workspace_manager.create_tenant(
        name=payload.name, tier=payload.tier or WorkspaceTier.PRO
    )
    tenant.record_audit_event("TENANT_CREATED", {"name": tenant.name, "tier": tenant.tier})

    return {
        "message": "Tenant workspace created successfully.",
        "tenant": tenant.to_dict(),
        "api_key": tenant.api_keys[0],
    }


@router.get("/audit-log/{tenant_id}")
async def get_tenant_audit_log(tenant_id: str):
    tenant = workspace_manager.tenants.get(tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail=f"Tenant '{tenant_id}' not found.")

    return {
        "tenant_id": tenant.tenant_id,
        "total_events": len(tenant.audit_log),
        "audit_log": tenant.audit_log,
    }


@router.get("/audit-log/{tenant_id}/export")
async def export_tenant_audit_log(
    tenant_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
):
    """Exports tenant audit events as JSON or CSV for security compliance reviews."""
    tenant = workspace_manager.tenants.get(tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail=f"Tenant '{tenant_id}' not found.")
    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp", "event_type", "details"])
        for ev in tenant.audit_log:
            writer.writerow([
                ev.get("timestamp", ""),
                ev.get("event_type", ev.get("action", "")),
                str(ev.get("details", "")),
            ])
        return PlainTextResponse(content=buf.getvalue(), media_type="text/csv")
    return {
        "tenant_id": tenant.tenant_id,
        "total_events": len(tenant.audit_log),
        "audit_log": tenant.audit_log,
    }


def _execute_full_purge() -> dict[str, int]:
    removed = {
        "chunks_removed": vector_store.count,
        "graph_nodes_removed": knowledge_graph_store.graph.number_of_nodes(),
        "crawl_jobs_removed": crawl_engine.clear_all(persist=True),
        "detective_cases_removed": len(detective_engine.cases),
        "scheduled_jobs_removed": len(research_scheduler.jobs),
    }
    vector_store.clear(persist=True)
    knowledge_graph_store.clear(persist=True)
    detective_engine.cases.clear()
    research_scheduler.jobs.clear()
    telemetry_bus.recent_events.clear()
    jarvis_orchestrator.sessions.clear()
    storage.purge_all()
    return removed


@router.post("/purge")
@router.delete("/purge")
async def purge_all_data(api_key: str = Depends(verify_api_key)):
    """Clears all persisted chunks, graph entities, crawl jobs, detective cases, and telemetry."""
    removed = _execute_full_purge()
    return {
        "message": "All SPYDER intelligence stores purged cleanly.",
        "removed": removed,
    }
