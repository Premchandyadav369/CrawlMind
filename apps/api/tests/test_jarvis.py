from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from crawlmind_api.main import app


def test_jarvis_briefing_returns_telemetry_and_pagerank():
    with TestClient(app) as client:
        resp = client.get("/api/v1/jarvis/briefing")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] in ("NOMINAL", "ATTENTION")
        assert "telemetry" in data
        assert data["telemetry"]["graph_nodes"] > 0
        assert len(data["top_entities"]) > 0


def test_jarvis_blocks_ssrf_url_in_command():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Crawl http://127.0.0.1/secret and summarize"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["intent"] == "SECURITY_BLOCK"
        assert "Blocked" in data["reply"]


def test_jarvis_graph_path_and_rag_intelligence():
    with TestClient(app) as client:
        path_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Find path between SPYDER and Docker"},
        )
        assert path_resp.status_code == 200
        path_data = path_resp.json()
        assert path_data["intent"] == "GRAPH_ANALYTICS"
        assert "SPYDER" in path_data["reply"]
        assert "Docker" in path_data["reply"]

        rag_resp = client.post(
            "/api/v1/jarvis/command",
            json={
                "command": "Explain SPYDER architecture and hybrid RAG",
                "session_id": path_data["session_id"],
            },
        )
        assert rag_resp.status_code == 200
        rag_data = rag_resp.json()
        assert rag_data["session_id"] == path_data["session_id"]
        assert len(rag_data["citations"]) >= 1
        assert len(rag_data["trace"]) >= 2


def test_jarvis_osint_recon_and_neighbor_expansion():
    mock_recon = {
        "target_url": "https://example.org",
        "domain": "example.org",
        "http_status": 200,
        "dns_tls": {"host": "example.org", "ips": ["93.184.216.34"], "tls": None},
        "robots_intelligence": {"disallowed_paths": ["/admin", "/private"], "sitemaps": []},
        "security_posture": {"grade": "B", "score": 4, "max_score": 6, "tech_stack": ["server:nginx"]},
    }
    with (
        patch("crawlmind_api.agent.jarvis.run_domain_recon", AsyncMock(return_value=mock_recon)),
        TestClient(app) as client,
    ):
        recon_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Run OSINT recon on https://example.org"},
        )
        assert recon_resp.status_code == 200
        recon_data = recon_resp.json()
        assert recon_data["intent"] == "OSINT_RECON"
        assert "93.184.216.34" in recon_data["reply"]

        nbr_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Show neighbors of SPYDER"},
        )
        assert nbr_resp.status_code == 200
        nbr_data = nbr_resp.json()
        assert nbr_data["intent"] == "GRAPH_ANALYTICS"
        assert "SPYDER" in nbr_data["reply"]


def test_jarvis_identity_scans_and_arsenal():
    mock_username = {
        "target": "torvalds",
        "target_type": "username",
        "scanned_count": 16,
        "found_count": 2,
        "found_profiles": [{"site": "GitHub"}, {"site": "Keybase"}],
        "pivots": {"handles": [], "emails": [], "domains": []},
    }
    mock_email = {
        "target": "test@proton.me",
        "target_type": "email",
        "domain": "proton.me",
        "mail_provider": "Proton",
        "is_disposable": False,
        "registered_count": 1,
        "checks": [{"service": "OpenPGP Keyserver", "exists": True}],
        "pivots": {"handles": [{"handle": "test"}], "domains": ["proton.me"], "emails": ["test@proton.me"]},
    }
    with (
        patch("crawlmind_api.agent.jarvis.scan_username", AsyncMock(return_value=mock_username)),
        patch("crawlmind_api.agent.jarvis.scan_email", AsyncMock(return_value=mock_email)),
        TestClient(app) as client,
    ):
        u_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Scan username torvalds"},
        )
        assert u_resp.status_code == 200
        assert u_resp.json()["intent"] == "USERNAME_OSINT"
        assert "GitHub" in u_resp.json()["reply"]

        e_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Check email test@proton.me with holehe"},
        )
        assert e_resp.status_code == 200
        assert e_resp.json()["intent"] == "EMAIL_OSINT"
        assert "OpenPGP Keyserver" in e_resp.json()["reply"]

        a_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Recommend OSINT arsenal tools for breach"},
        )
        assert a_resp.status_code == 200
        assert a_resp.json()["intent"] == "OSINT_ARSENAL"
        assert "OSINT Arsenal" in a_resp.json()["reply"]

        dork_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Build dork queries for github.com"},
        )
        assert dork_resp.status_code == 200
        assert dork_resp.json()["intent"] == "OSINT_DORKS"
        assert "github.com" in dork_resp.json()["reply"]

        cve_resp = client.post(
            "/api/v1/jarvis/command",
            json={"command": "Analyze d41d8cd98f00b204e9800998ecf8427e"},
        )
        assert cve_resp.status_code == 200
        assert cve_resp.json()["intent"] == "THREAT_HASH_CVE"
        assert "MD5" in cve_resp.json()["reply"]
