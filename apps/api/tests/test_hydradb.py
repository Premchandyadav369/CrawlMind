from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from crawlmind_api.core.config import settings
from crawlmind_api.graph.analytics import graph_analytics_engine
from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.hydradb import (
    HydraDBError,
    decode_hydradb_cell,
    entity_vertex_id,
    hydradb_client,
)
from crawlmind_api.graph.store import KnowledgeGraphStore
from crawlmind_api.main import app


def test_hydradb_vertex_id_and_cell_decoding():
    vid1 = entity_vertex_id("CrawlMind")
    vid2 = entity_vertex_id("CrawlMind")
    assert vid1 == vid2
    assert vid1 > 0

    assert decode_hydradb_cell({"type": "null"}) is None
    assert decode_hydradb_cell({"type": "vertex_id", "value": 42}) == 42
    assert decode_hydradb_cell(
        {"type": "list", "value": [{"type": "string", "value": "a"}, {"type": "null"}]}
    ) == ["a", None]


def test_hydradb_query_envelope_and_422_handling():
    req = httpx.Request("POST", "http://127.0.0.1:8443/v1/graphs/default/query")
    resp_ok = httpx.Response(
        200,
        request=req,
        json={
            "query_id": "q-1",
            "columns": ["id", "name"],
            "rows": [[{"type": "vertex_id", "value": 10}, {"type": "null"}]],
        },
    )
    parsed = hydradb_client._parse_response(resp_ok)
    assert parsed["rows"] == [{"id": 10, "name": None}]

    resp_422 = httpx.Response(
        422, request=req, text="Failed to deserialize: missing field `cell_id`"
    )
    with pytest.raises(HydraDBError):
        hydradb_client._parse_response(resp_422)


def test_hydradb_two_phase_sync_and_graphblas_path(monkeypatch):
    monkeypatch.setattr(settings, "HYDRADB_ENABLED", True)
    captured_calls: list[dict] = []

    def fake_execute(query: str, parameters: dict | None = None):
        captured_calls.append({"query": query, "parameters": parameters})
        if "algo.SPpaths" in query:
            return {
                "rows": [
                    {
                        "path": {
                            "nodes": [
                                entity_vertex_id("CrawlMind"),
                                entity_vertex_id("HydraDB"),
                            ]
                        }
                    }
                ]
            }
        if "RETURN n.id AS id, n.name AS name" in query:
            return {
                "rows": [
                    {"id": entity_vertex_id("CrawlMind"), "name": "CrawlMind"},
                    {"id": entity_vertex_id("HydraDB"), "name": "HydraDB"},
                ]
            }
        return {"rows": []}

    with patch.object(hydradb_client, "execute_sync", side_effect=fake_execute):
        store = KnowledgeGraphStore()
        store.add_triples([EntityTriple("CrawlMind", "persists_to", "HydraDB")], persist=False)

        assert len(captured_calls) >= 2
        assert "SET n:KnowledgeEntity" in captured_calls[0]["query"]
        assert "MERGE (a:KnowledgeEntity" in captured_calls[1]["query"]

        path = graph_analytics_engine.find_entity_path("CrawlMind", "HydraDB")
        assert path["found"] is True
        assert path["engine"] == "hydradb-graphblas"
        assert path["path_nodes"] == ["CrawlMind", "HydraDB"]


def test_hydradb_status_and_sync_endpoints(monkeypatch):
    monkeypatch.setattr(settings, "HYDRADB_ENABLED", False)
    with TestClient(app) as client:
        status_resp = client.get("/api/v1/graph/hydradb/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["enabled"] is False
        assert status_resp.json()["backend"] == "local-networkx-sqlite"

        sync_resp = client.post("/api/v1/graph/hydradb/sync")
        assert sync_resp.status_code == 503

        nbr_resp = client.get("/api/v1/graph/neighbors", params={"entity": "CrawlMind"})
        assert nbr_resp.status_code == 200
        assert nbr_resp.json()["entity"] == "CrawlMind"

        prefix_resp = client.get("/api/v1/graph/hydradb/prefix", params={"prefix": "Crawl"})
        assert prefix_resp.status_code == 200
        assert prefix_resp.json()["engine"] == "networkx-fallback"


def test_hydradb_namespace_isolation_neighbors_degree_and_prefix(monkeypatch):
    monkeypatch.setattr(settings, "HYDRADB_ENABLED", True)
    seen_namespaces: list[str | None] = []

    def fake_execute(
        query: str,
        parameters: dict | None = None,
        namespace: str | None = None,
        query_id: str | None = None,
    ):
        seen_namespaces.append(namespace)
        if "algo.degree" in query:
            return {"rows": [{"degree": 7}]}
        if "RETURN b.name AS neighbor" in query:
            return {
                "rows": [
                    {
                        "neighbor": "FastAPI",
                        "predicate": "uses",
                        "confidence": 0.9,
                        "source_url": "https://crawlmind.io",
                    }
                ]
            }
        if "STARTS WITH $prefix" in query:
            return {"rows": [{"id": 10, "name": "CrawlMind", "kind": "Entity"}]}
        return {"rows": []}

    with patch.object(hydradb_client, "execute_sync", side_effect=fake_execute):
        hydradb_client.upsert_triples_sync(
            [
                EntityTriple(
                    "CrawlMind",
                    "uses",
                    "FastAPI",
                    source_url="https://crawlmind.io",
                    case_id="case_abc123",
                )
            ],
            namespace="detective-case_abc123",
            case_id="case_abc123",
        )
        nbrs = graph_analytics_engine.get_entity_neighbors(
            "CrawlMind", namespace="detective-case_abc123"
        )
        matches = hydradb_client.search_entities_prefix_sync(
            "Crawl", namespace="detective-case_abc123"
        )

    assert all(ns == "detective-case_abc123" for ns in seen_namespaces)
    assert nbrs["engine"] == "hydradb-graphblas"
    assert nbrs["degree"] == 7
    assert nbrs["neighbors"][0]["neighbor"] == "FastAPI"
    assert matches[0]["name"] == "CrawlMind"
