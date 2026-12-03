from crawlmind_api.core.workspace import WorkspaceTier, workspace_manager


def test_create_workspace_tenant():
    tenant = workspace_manager.create_tenant("Acme AI Corp", tier=WorkspaceTier.PRO)
    assert tenant.name == "Acme AI Corp"
    assert tenant.tier == WorkspaceTier.PRO
    assert len(tenant.api_keys) == 1


def test_tenant_audit_event_recording():
    tenant = workspace_manager.create_tenant("Beta Labs")
    tenant.record_audit_event("CRAWL_STARTED", {"target": "https://example.com"})
    assert len(tenant.audit_log) == 1
    assert tenant.audit_log[0]["event_type"] == "CRAWL_STARTED"
