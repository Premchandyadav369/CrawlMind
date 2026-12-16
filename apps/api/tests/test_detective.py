from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from crawlmind_api.agent.osint_tools import grade_security_headers, scan_ioc_and_secrets
from crawlmind_api.core.config import settings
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


def test_unrestricted_demo_crawl_mode_and_osint_ioc_scanners(monkeypatch):
    iocs = scan_ioc_and_secrets("Found token ghp_1234567890abcdefghij123456 and /wp-admin")
    assert any(item["kind"] == "github_token" for item in iocs)
    assert any(item["kind"] == "config_or_env_ref" for item in iocs)

    grade = grade_security_headers({"server": "nginx", "strict-transport-security": "max-age=63072000"})
    assert grade["grade"] in ("C", "D")
    assert "server:nginx" in grade["tech_stack"]

    demo_html = """
    <html>
      <head>
        <title>Unrestricted Demo Target</title>
        <meta name="robots" content="noindex, nofollow" />
      </head>
      <body>
        <p>DemoNode connects to HydraDB and exposes AKIA1234567890ABCDEF and /wp-admin.</p>
      </body>
    </html>
    """

    async def fake_fetch(url: str) -> FetchResult:
        return FetchResult(
            url=url,
            status_code=200,
            content_type="text/html",
            html=demo_html,
            headers={"server": "demo-httpd"},
        )

    monkeypatch.setattr(settings, "HYDRADB_ENABLED", False)
    with (
        patch(
            "crawlmind_api.crawler.engine.crawl_engine.fetcher.fetch",
            AsyncMock(side_effect=fake_fetch),
        ),
        TestClient(app) as client,
    ):
        resp = client.post(
            "/api/v1/crawl/start",
            json={
                "urls": ["https://demo.example.org/"],
                "mode": "UNRESTRICTED",
                "skip_pii_redaction": True,
                "max_depth": 1,
                "max_pages": 3,
                "run_sync": True,
            },
        )
        assert resp.status_code == 200
        job = resp.json()
        assert job["mode"] == "UNRESTRICTED"
        assert job["ignore_robots"] is True
        assert job["follow_external_links"] is True
        assert job["skip_pii_redaction"] is True
        assert job["pages_crawled"] == 1
        assert job["pages_skipped_legal"] == 0

        docs_resp = client.get(f"/api/v1/crawl/jobs/{job['job_id']}/documents")
        assert docs_resp.status_code == 200
        doc = docs_resp.json()["documents"][0]
        assert doc["osint_signals"]["security_grade"] in ("E", "D", "F")
        assert len(doc["osint_signals"]["ioc_findings"]) >= 1


def test_identity_osint_pivots_arsenal_and_endpoints():
    from crawlmind_api.agent.identity_osint import extract_identity_pivots
    from crawlmind_api.agent.osint_arsenal import recommend_tools_for_entity, search_arsenal

    arsenal = search_arsenal(query="holehe", limit=5)
    assert arsenal["total_catalog_tools"] > 700
    assert any("holehe" in t["id"].lower() for t in arsenal["tools"])
    assert len(recommend_tools_for_entity("email", limit=4)) == 4

    pivots = extract_identity_pivots(
        "octocat",
        [
            {
                "site": "GitHub",
                "extra": {
                    "twitter_username": "octocat_x",
                    "blog": "https://github.blog",
                    "email": "octo@personal.io",
                },
            },
            {
                "site": "GitLab",
                "extra": {
                    "email": "noreply@example.com",
                },
            },
        ],
    )
    assert any(h["handle"] == "octocat_x" for h in pivots["handles"])
    assert any(d["domain"] == "github.blog" for d in pivots["domains"])
    assert [e["email"] for e in pivots["emails"]] == ["octo@personal.io"]

    mock_pivot_res = {
        "seed": "octocat",
        "seed_type": "username",
        "triples_added": 2,
        "hydradb_namespace": "detective-case_demo",
        "primary": {
            "target": "octocat",
            "target_type": "username",
            "scanned_count": 16,
            "found_count": 1,
            "found_profiles": [
                {
                    "site": "GitHub",
                    "category": "dev",
                    "status": "FOUND",
                    "confidence": "high",
                    "url": "https://github.com/octocat",
                    "extra": {},
                }
            ],
            "pivots": pivots,
            "recommended_arsenal": [],
        },
        "secondary_pivots": [],
    }

    with (
        patch(
            "crawlmind_api.routers.detective.run_identity_pivot",
            AsyncMock(return_value=mock_pivot_res),
        ),
        TestClient(app) as client,
    ):
        ars_resp = client.get("/api/v1/detective/osint/arsenal", params={"q": "user-scanner"})
        assert ars_resp.status_code == 200
        ars_json = ars_resp.json()
        assert ars_json["total_catalog_tools"] > 700
        assert any(t["id"] == "user-scanner" for t in ars_json["tools"])

        piv_resp = client.post(
            "/api/v1/detective/osint/identity-pivot",
            json={"target": "octocat", "namespace": "detective-case_demo"},
        )
        assert piv_resp.status_code == 200
        assert piv_resp.json()["triples_added"] == 2


def test_deep_infra_osint_crtsh_rdap_internetdb_wayback(monkeypatch):
    import asyncio

    import httpx

    from crawlmind_api.agent.osint_tools import (
        fetch_crtsh_subdomains,
        fetch_rdap_domain,
        fetch_shodan_internetdb,
        fetch_wayback_snapshots,
    )

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str, **_kwargs):
            req = httpx.Request("GET", url)
            if "crt.sh" in url:
                return httpx.Response(
                    200,
                    request=req,
                    json=[{"name_value": "*.api.example.org\ndev.example.org"}],
                )
            if "internetdb.shodan.io" in url:
                return httpx.Response(
                    200,
                    request=req,
                    json={"ports": [80, 443], "vulns": ["CVE-2024-0001"], "cpes": [], "hostnames": []},
                )
            if "rdap.org" in url:
                return httpx.Response(
                    200,
                    request=req,
                    json={
                        "status": ["active"],
                        "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                        "nameservers": [{"ldhName": "ns1.example.org"}],
                        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Demo Registrar"]]]}],
                    },
                )
            if "web.archive.org" in url:
                return httpx.Response(
                    200,
                    request=req,
                    json=[["timestamp", "original", "statuscode"], ["20240101000000", "https://example.org/old", "200"]],
                )
            return httpx.Response(404, request=req)

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    async def _run():
        subs = await fetch_crtsh_subdomains("example.org")
        idb = await fetch_shodan_internetdb("93.184.216.34")
        rdap = await fetch_rdap_domain("example.org")
        wb = await fetch_wayback_snapshots("example.org")
        return subs, idb, rdap, wb

    subs, idb, rdap, wb = asyncio.run(_run())
    assert "api.example.org" in subs
    assert "dev.example.org" in subs
    assert idb["ports"] == [80, 443]
    assert idb["vulns"] == ["CVE-2024-0001"]
    assert rdap["registrar"] == "Demo Registrar"
    assert wb[0]["url"] == "https://example.org/old"


def test_spiderfoot_correlations_and_social_analyzer_scoring():
    from crawlmind_api.agent.identity_osint import (
        generate_handle_permutations,
        score_profile_match,
    )
    from crawlmind_api.agent.osint_correlator import correlate_osint_findings

    score_good, tier_good = score_profile_match(
        "FOUND", "high", {"name": "Alice", "bio": "Security researcher", "blog": "https://a.dev"}
    )
    score_maybe, tier_maybe = score_profile_match("FOUND", "medium", {})
    score_no, tier_no = score_profile_match("NOT_FOUND", "high", {})
    assert score_good >= 85 and tier_good == "good"
    assert 45 <= score_maybe < 75 and tier_maybe == "maybe"
    assert score_no == 0 and tier_no == "no"

    perms = generate_handle_permutations("Alice Smith")
    assert "alice.smith" in perms
    assert "alice_smith" in perms
    assert "asmith" in perms

    findings = correlate_osint_findings(
        recon_reports=[
            {
                "domain": "example.org",
                "ct_subdomains": ["staging.example.org", "www.example.org"],
                "dns_doh": {"spf_present": False, "dmarc": []},
                "shodan_internetdb": [
                    {"ip": "93.184.216.34", "ports": [5432, 22], "vulns": ["CVE-2024-0001"]}
                ],
                "robots_intelligence": {"disallowed_paths": ["/admin", "/.env"]},
            }
        ],
        ioc_findings=[{"kind": "aws_access_key", "evidence": "AKIA...WXYZ"}],
        security_signals=[{"url": "http://example.org/login", "https": False}],
        identity_pivots=[{"seed": "alice_dev", "triples_added": 4}],
    )
    rule_ids = [f["rule_id"] for f in findings]
    assert "database_exposed" in rule_ids
    assert "vulnerability_cves_reported" in rule_ids
    assert "dev_or_test_system" in rule_ids
    assert "weak_email_auth" in rule_ids
    assert "ioc_secret_exposure" in rule_ids
    assert findings[0]["risk"] == "HIGH"


def test_builtin_spyder_osint_runners_and_arsenal_mapping():
    with TestClient(app) as client:
        ars = client.get("/api/v1/detective/osint/arsenal", params={"limit": 50})
        assert ars.status_code == 200
        tools = ars.json()["tools"]
        assert len(tools) > 0
        assert all(t.get("spyder_runner") for t in tools)

        phone_resp = client.post("/api/v1/detective/osint/phone", json={"target": "+14155552671"})
        assert phone_resp.status_code == 200
        assert phone_resp.json()["valid_length"] is True
        assert phone_resp.json()["country_code"] == "+1"

        dork_resp = client.post("/api/v1/detective/osint/dork", json={"target": "example.org"})
        assert dork_resp.status_code == 200
        assert dork_resp.json()["domain"] == "example.org"
        assert len(dork_resp.json()["dork_groups"]) >= 4

        run_phone = client.post(
            "/api/v1/detective/osint/run-tool",
            json={"runner": "phone", "target": "+919876543210", "tool_name": "PhoneInfoga"},
        )
        assert run_phone.status_code == 200
        assert run_phone.json()["runner"] == "phone"
        assert run_phone.json()["result"]["country_code"] == "+91"

        run_hash = client.post(
            "/api/v1/detective/osint/run-tool",
            json={"runner": "hash", "target": "d41d8cd98f00b204e9800998ecf8427e"},
        )
        assert run_hash.status_code == 200
        assert "MD5" in run_hash.json()["result"]["possible_algorithms"]

        ip_ssrf = client.post("/api/v1/detective/osint/ip", json={"target": "127.0.0.1"})
        assert ip_ssrf.status_code == 400
        assert "SSRF" in ip_ssrf.json()["detail"]


def test_auto_sweep_classification_and_workspace_purge():
    from crawlmind_api.agent.osint_sweep import classify_osint_target

    assert classify_osint_target("https://github.com/Premchandyadav369") == (
        "github_profile",
        "Premchandyadav369",
    )
    assert classify_osint_target("8.8.8.8") == ("ip", "8.8.8.8")
    assert classify_osint_target("alice@example.org") == ("email", "alice@example.org")
    assert classify_osint_target("CVE-2024-3094") == ("cve_or_hash", "CVE-2024-3094")
    assert classify_osint_target("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")[0] == "crypto"

    with TestClient(app) as client:
        sw = client.post(
            "/api/v1/detective/osint/auto-sweep",
            json={"target": "+14155552671", "sync_to_graph": True},
        )
        assert sw.status_code == 200
        assert sw.json()["detected_type"] == "phone"
        assert sw.json()["graph_triples_synced"] >= 1

        purge = client.post("/api/v1/workspace/purge")
        assert purge.status_code == 200
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        m = metrics_resp.json()
        assert m["vector_store_count"] == 0
        assert m["graph_node_count"] == 0
        assert m["graph_edge_count"] == 0
        assert m["total_jobs"] == 0

        # Create a phone sweep after purge and confirm sweeps listing & multi-format case export
        sw2 = client.post(
            "/api/v1/detective/osint/auto-sweep",
            json={"target": "+442079460958", "max_hops": 2, "sync_to_graph": True},
        )
        assert sw2.status_code == 200
        assert sw2.json()["sweep_id"].startswith("sweep_")

        sweeps_list = client.get("/api/v1/detective/osint/sweeps")
        assert sweeps_list.status_code == 200
        assert any(s["sweep_id"] == sw2.json()["sweep_id"] for s in sweeps_list.json())
