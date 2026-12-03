"""
Multi-Tenant Workspace REST Router.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from crawlmind_api.core.workspace import WorkspaceTier, workspace_manager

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
