from crawlmind_api.agent.scheduler import research_scheduler
from crawlmind_api.rag.summarizer import ExtractiveSummarizer


def test_research_scheduler_create_and_pause():
    job = research_scheduler.create_scheduled_job(
        name="Security Advisory Watcher",
        target_url="https://cve.mitre.org",
        interval_hours=12.0,
    )
    assert job.name == "Security Advisory Watcher"
    assert job.status == "ACTIVE"

    assert research_scheduler.pause_job(job.job_id) is True
    assert job.status == "PAUSED"


def test_extractive_summarizer():
    text = (
        "CrawlMind is a production-oriented web crawler and research platform. "
        "It supports hybrid vector search combining BM25 and dense embeddings. "
        "The architecture enforces SSRF protection and robots.txt legal compliance."
    )
    summary = ExtractiveSummarizer.summarize_text(text, max_sentences=2)
    assert len(summary) > 10
    assert "CrawlMind" in summary


def test_watchlist_snapshot_diff_and_run_now():
    from crawlmind_api.agent.scheduler import _compute_snapshot_diff

    prev = {"subdomains": ["www.example.org"], "ports": [80, 443], "cves": [], "grade": "A"}
    curr = {
        "subdomains": ["www.example.org", "dev.example.org"],
        "ports": [80, 443, 5432],
        "cves": ["CVE-2024-3094"],
        "grade": "B",
    }
    diff = _compute_snapshot_diff(prev, curr)
    assert diff["has_changes"] is True
    assert diff["new_subdomains"] == ["dev.example.org"]
    assert diff["new_ports"] == [5432]
    assert diff["new_cves"] == ["CVE-2024-3094"]
    assert diff["grade_changed"] is True

    job = research_scheduler.create_scheduled_job(
        name="Example Watchlist",
        target_url="+14155552671",
        interval_hours=6.0,
        mode="osint_monitor",
    )
    assert job.mode == "osint_monitor"
    assert research_scheduler.delete_job(job.job_id) is True
