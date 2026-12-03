from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from crawlmind_api.crawler.fetcher import FetchResult
from crawlmind_api.crawler.legal import ComplianceCheckResult
from crawlmind_api.crawler.parser import DocumentParser
from crawlmind_api.main import app


def test_document_parser_extracts_robots_meta_and_structured_data():
    html = """
    <html>
      <head>
        <title>Structured Docs</title>
        <meta name="robots" content="index, nofollow" />
        <script type="application/ld+json">{"@type": "Article", "headline": "CrawlMind"}</script>
      </head>
      <body>
        <h1>CrawlMind Platform</h1>
        <table><tr><th>Engine</th><th>Speed</th></tr><tr><td>FastAPI</td><td>High</td></tr></table>
        <a href="/guide">Guide</a>
      </body>
    </html>
    """
    parsed = DocumentParser.parse_html("https://example.org", html)
    assert parsed.robots_meta == "index, nofollow"
    assert len(parsed.structured_data["json_ld"]) == 1
    assert len(parsed.structured_data["tables"]) == 1
    assert "https://example.org/guide" in parsed.links


def test_end_to_end_sync_crawl_indexes_rag_and_graph():
    sample_html = """
    <html>
      <head><title>Quantum Crawl Specification</title></head>
      <body>
        <p>QuantumEngine uses RustParser and implements DistributedBloomFilters for fast crawling.</p>
      </body>
    </html>
    """
    mock_fetch = AsyncMock(
        return_value=FetchResult(
            url="https://spec.example.org/docs",
            status_code=200,
            content_type="text/html",
            html=sample_html,
            headers={"content-type": "text/html"},
        )
    )
    mock_robots = AsyncMock(
        return_value=ComplianceCheckResult(allowed=True, reason="Permitted", crawl_delay=0.0)
    )

    with (
        patch("crawlmind_api.crawler.engine.crawl_engine.fetcher.fetch", mock_fetch),
        patch("crawlmind_api.crawler.legal.robots_cache.is_allowed_async", mock_robots),
        TestClient(app) as client,
    ):
        crawl_resp = client.post(
            "/api/v1/crawl/start",
            json={
                "urls": ["https://spec.example.org/docs"],
                "max_depth": 0,
                "max_pages": 1,
                "run_sync": True,
            },
        )
        assert crawl_resp.status_code == 200
        job = crawl_resp.json()
        assert job["status"] == "COMPLETED"
        assert job["pages_crawled"] == 1
        assert job["chunks_indexed"] >= 1

        # Verify Hybrid Search finds newly crawled content
        search_resp = client.post(
            "/api/v1/search/hybrid",
            json={"query": "QuantumEngine DistributedBloomFilters", "top_k": 5, "alpha": 0.5},
        )
        assert search_resp.status_code == 200
        titles = [r["title"] for r in search_resp.json()["results"]]
        assert "Quantum Crawl Specification" in titles

        # Verify Research Agent cites the newly crawled document
        research_resp = client.post(
            "/api/v1/research/analyze",
            json={"query": "QuantumEngine", "max_citations": 3},
        )
        assert research_resp.status_code == 200
        assert research_resp.json()["confidence_score"] > 0.7

        # Verify Knowledge Graph extracted triples and PageRank computes cleanly
        graph_resp = client.get("/api/v1/graph/export")
        assert graph_resp.status_code == 200
        node_ids = {n["id"] for n in graph_resp.json()["nodes"]}
        assert "QuantumEngine" in node_ids

        rank_resp = client.get("/api/v1/graph/pagerank")
        assert rank_resp.status_code == 200
        assert "QuantumEngine" in rank_resp.json()["pagerank"]
