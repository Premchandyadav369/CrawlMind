import pytest
from fastapi.testclient import TestClient

from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, validate_url_safety
from crawlmind_api.main import app


def test_ssrf_blocks_localhost():
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://localhost:8000/admin")


def test_ssrf_blocks_private_ip():
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://127.0.0.1/")


def test_ssrf_blocks_ipv6_loopback_and_metadata():
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://[::1]:8080/internal")
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(SSRFValidationError):
        validate_url_safety("http://service.internal/metrics")


def test_ssrf_allows_public_https():
    url = "https://docs.python.org/3/"
    assert validate_url_safety(url) == url


def test_ssrf_normalizes_bare_domain_while_still_blocking_localhost():
    assert validate_url_safety("example.com") == "https://example.com"
    with pytest.raises(SSRFValidationError):
        validate_url_safety("localhost")
    with pytest.raises(SSRFValidationError):
        validate_url_safety("127.0.0.1")


def test_api_key_enforcement_rejects_invalid_key():
    client = TestClient(app)
    resp = client.post(
        "/api/v1/crawl/start",
        json={"urls": ["https://example.com"]},
        headers={"X-API-Key": "invalid-wrong-key"},
    )
    assert resp.status_code == 401


def test_api_key_enforcement_accepts_valid_key(monkeypatch):
    monkeypatch.setattr(settings, "REQUIRE_API_KEY", True)
    client = TestClient(app)
    resp_missing = client.post("/api/v1/crawl/start", json={"urls": ["https://127.0.0.1/"]})
    assert resp_missing.status_code == 401

    resp_ssrf = client.post(
        "/api/v1/crawl/start",
        json={"urls": ["http://127.0.0.1/"]},
        headers={"X-API-Key": settings.API_KEY},
    )
    assert resp_ssrf.status_code == 400
