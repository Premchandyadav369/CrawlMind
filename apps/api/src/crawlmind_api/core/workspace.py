"""
Multi-Tenant Workspace, API Key Tiering, and Usage Quota Engine.
"""

import time
import uuid
from typing import Any


class WorkspaceTier:
    FREE = "FREE"
    PRO = "PRO"
    ENTERPRISE = "ENTERPRISE"


class WorkspaceQuota:
    def __init__(
        self,
        max_crawled_pages_per_month: int = 10000,
        max_indexed_chunks: int = 50000,
        rate_limit_per_min: int = 120,
    ):
        self.max_crawled_pages_per_month = max_crawled_pages_per_month
        self.max_indexed_chunks = max_indexed_chunks
        self.rate_limit_per_min = rate_limit_per_min


class WorkspaceTenant:
    def __init__(
        self,
        tenant_id: str,
        name: str,
        tier: str = WorkspaceTier.ENTERPRISE,
        api_keys: list[str] | None = None,
    ):
        self.tenant_id = tenant_id
        self.name = name
        self.tier = tier
        self.api_keys = api_keys or [f"cm_live_{uuid.uuid4().hex[:16]}"]
        self.created_at = time.time()
        self.pages_crawled_this_month = 0
        self.chunks_indexed = 0
        self.audit_log: list[dict[str, Any]] = []

    def record_audit_event(self, event_type: str, details: dict[str, Any]):
        self.audit_log.append(
            {
                "timestamp": time.time(),
                "event_type": event_type,
                "details": details,
            }
        )
        # Keep last 500 audit entries
        if len(self.audit_log) > 500:
            self.audit_log = self.audit_log[-500:]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "name": self.name,
            "tier": self.tier,
            "api_keys_count": len(self.api_keys),
            "pages_crawled_this_month": self.pages_crawled_this_month,
            "chunks_indexed": self.chunks_indexed,
            "audit_events_count": len(self.audit_log),
        }


class WorkspaceManager:
    """Enterprise Multi-Tenant Workspace Manager."""

    def __init__(self):
        self.tenants: dict[str, WorkspaceTenant] = {}
        # Default enterprise tenant
        default_tenant = WorkspaceTenant(
            tenant_id="tenant_default",
            name="Default Enterprise Workspace",
            tier=WorkspaceTier.ENTERPRISE,
            api_keys=["cm_live_enterprise_secret_key_2026"],
        )
        self.tenants[default_tenant.tenant_id] = default_tenant

    def get_tenant_by_api_key(self, api_key: str) -> WorkspaceTenant | None:
        for tenant in self.tenants.values():
            if api_key in tenant.api_keys:
                return tenant
        return self.tenants.get("tenant_default")

    def create_tenant(self, name: str, tier: str = WorkspaceTier.PRO) -> WorkspaceTenant:
        tenant_id = f"tenant_{uuid.uuid4().hex[:8]}"
        tenant = WorkspaceTenant(tenant_id=tenant_id, name=name, tier=tier)
        self.tenants[tenant_id] = tenant
        return tenant


workspace_manager = WorkspaceManager()
