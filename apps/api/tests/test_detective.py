from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from crawlmind_api.crawler.fetcher import FetchResult
from crawlmind_api.main import app


def test_detective_cross_domain_separation_and_export():
    alpha_html = """
    <html>
      <head>
        <title>Alpha Portal</title>
        <meta name="robots" content="noindex, nofollow" />
        <link rel="alternate" type="application/rss+xml" href="/feed.xml" />
        <script src="https://cdn.example.net/app.js"></script>
      </head>
      <body>
        <p>AlphaCorp uses HydraDB and contacts security@alpha.example.org @alphacorp.</p>
        <a href="https://beta.example.com/profile">Beta Profile</a>
        <a href="https://github.com/alphacorp">GitHub</a>
        <a href="https://alpha.example.org/files/brief.pdf">Brief PDF</a>
      </body>
    </html>
    """
    beta_html = """
    <html>
      <head><title>Beta Profile</title></head>
      <body>
        <p>BetaLabs implements CrawlMind. Email info@beta.example.com.</p>
      </body>
    </html>
    """

    async def fake_fetch(url: str) -> FetchResult:
        if "beta.example.com" in url:
            return FetchResult(
                url="https://beta.example.com/profile",
                status_code=200,
                content_type="text/html",
                html=beta_html,
                headers={"server": "nginx", "strict-transport-security": "max-age=31536000"},
            )
        return FetchResult(
            url="https://alpha.example.org/",
            status_code=200,
            content_type="text/html",
            html=alpha_html,
            headers={"server": "cloudflare", "content-security-policy": "default-src 'self'"},
        )

    with (
        patch(
            "crawlmind_api.crawler.engine.crawl_engine.fetcher.fetch",
            AsyncMock(side_effect=fake_fetch),
        ),
        TestClient(app) as client,
    ):
        resp = client.post(
            "/api/v1/detective/cases",
            json={
                "title": "Cross-Domain Demo Investigation",
                "target_urls": ["https://alpha.example.org/"],
                "follow_external_links": True,
                "ignore_robots": True,
                "max_depth": 2,
                "max_pages": 5,
                "max_domains": 5,
                "run_sync": True,
            },
        )
        assert resp.status_code == 200
        dossier = resp.json()
        case_id = dossier["case"]["case_id"]
        buckets = dossier["buckets"]

        # Verify cross-domain crawling discovered both domains and link edge
        domain_names = {d["domain"] for d in buckets["domains"]["items"]}
        assert "alpha.example.org" in domain_names
        assert "beta.example.com" in domain_names
        assert any(
            edge["source"] == "alpha.example.org" and edge["target"] == "beta.example.com"
            for edge in buckets["domains"]["cross_domain_links"]
        )

        # Verify separated contacts, assets, entities, security headers, and evidence
        emails = {e["value"] for e in buckets["contacts"]["emails"]}
        assert "security@alpha.example.org" in emails
        assert "info@beta.example.com" in emails
        assert any(
            "github.com/alphacorp" in s["url"] for s in buckets["contacts"]["social_profiles"]
        )
        assert any(f["url"].endswith("brief.pdf") for f in buckets["assets"]["files"])
        assert any(s["host"] == "cdn.example.net" for s in buckets["assets"]["script_hosts"])
        assert "AlphaCorp" in buckets["entities"]["unique_entities"]
        assert any(sig["csp"] is True for sig in buckets["security_signals"])
        assert len(buckets["evidence"]) >= 2

        # Verify Markdown export
        md_resp = client.get(f"/api/v1/detective/cases/{case_id}/export?format=md")
        assert md_resp.status_code == 200
        assert "Detective Investigation Dossier" in md_resp.text


def test_detective_still_blocks_ssrf_targets():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/detective/cases",
            json={
                "title": "Blocked Internal Probe",
                "target_urls": ["http://127.0.0.1/admin"],
                "ignore_robots": True,
                "run_sync": True,
            },
        )
        assert resp.status_code == 400
        assert "SSRF" in resp.json()["detail"]
