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
            json={"command": "Find path between CrawlMind and Docker"},
        )
        assert path_resp.status_code == 200
        path_data = path_resp.json()
        assert path_data["intent"] == "GRAPH_ANALYTICS"
        assert "CrawlMind" in path_data["reply"]
        assert "Docker" in path_data["reply"]

        rag_resp = client.post(
            "/api/v1/jarvis/command",
            json={
                "command": "Explain CrawlMind architecture and hybrid RAG",
                "session_id": path_data["session_id"],
            },
        )
        assert rag_resp.status_code == 200
        rag_data = rag_resp.json()
        assert rag_data["session_id"] == path_data["session_id"]
        assert len(rag_data["citations"]) >= 1
        assert len(rag_data["trace"]) >= 2
