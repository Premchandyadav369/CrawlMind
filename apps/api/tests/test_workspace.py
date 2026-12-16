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


def test_tenant_audit_export_csv():
    from fastapi.testclient import TestClient

    from crawlmind_api.main import app

    tenant = workspace_manager.create_tenant("Audit Export Tenant")
    tenant.record_audit_event("OSINT_SWEEP", {"target": "example.org"})
    with TestClient(app) as client:
        resp = client.get(
            f"/api/v1/workspace/audit-log/{tenant.tenant_id}/export",
            params={"format": "csv"},
        )
        assert resp.status_code == 200
        assert "OSINT_SWEEP" in resp.text
