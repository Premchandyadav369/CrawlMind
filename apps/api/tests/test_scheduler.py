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
