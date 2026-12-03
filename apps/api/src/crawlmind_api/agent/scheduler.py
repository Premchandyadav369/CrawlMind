"""
Autonomous Web Research & Crawl Task Scheduler Engine.
Supports periodic cron-style execution, job pausing/resuming, and report archiving.
"""

import time
import uuid
from typing import Any


class ScheduledJob:
    def __init__(
        self,
        job_id: str,
        name: str,
        target_url: str,
        cron_expression: str = "0 0 * * *",
        interval_hours: float = 24.0,
        max_pages: int = 100,
    ):
        self.job_id = job_id
        self.name = name
        self.target_url = target_url
        self.cron_expression = cron_expression
        self.interval_hours = interval_hours
        self.max_pages = max_pages
        self.status = "ACTIVE"
        self.created_at = time.time()
        self.last_run_at: float | None = None
        self.next_run_at = self.created_at + (interval_hours * 3600.0)
        self.total_runs = 0
        self.execution_history: list[dict[str, Any]] = []

    def record_run(self, pages_crawled: int, status: str = "SUCCESS"):
        now = time.time()
        self.last_run_at = now
        self.next_run_at = now + (self.interval_hours * 3600.0)
        self.total_runs += 1
        self.execution_history.append(
            {
                "run_number": self.total_runs,
                "timestamp": now,
                "pages_crawled": pages_crawled,
                "status": status,
            }
        )
        if len(self.execution_history) > 100:
            self.execution_history = self.execution_history[-100:]

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "target_url": self.target_url,
            "cron_expression": self.cron_expression,
            "interval_hours": self.interval_hours,
            "max_pages": self.max_pages,
            "status": self.status,
            "total_runs": self.total_runs,
            "last_run_at": self.last_run_at,
            "next_run_at": self.next_run_at,
            "history_count": len(self.execution_history),
        }


class ResearchSchedulerEngine:
    """Enterprise Recurring Research & Crawl Task Scheduler."""

    def __init__(self):
        self.jobs: dict[str, ScheduledJob] = {}
        # Seed default scheduled task
        default_job = ScheduledJob(
            job_id="sched_demo_001",
            name="Daily Python Docs Crawl & Security Audit",
            target_url="https://docs.python.org/3/",
            cron_expression="0 2 * * *",
            interval_hours=24.0,
            max_pages=50,
        )
        self.jobs[default_job.job_id] = default_job

    def create_scheduled_job(
        self,
        name: str,
        target_url: str,
        interval_hours: float = 24.0,
        cron_expression: str = "0 0 * * *",
        max_pages: int = 100,
    ) -> ScheduledJob:
        job_id = f"sched_{uuid.uuid4().hex[:8]}"
        job = ScheduledJob(
            job_id=job_id,
            name=name,
            target_url=target_url,
            cron_expression=cron_expression,
            interval_hours=interval_hours,
            max_pages=max_pages,
        )
        self.jobs[job_id] = job
        return job

    def pause_job(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if job:
            job.status = "PAUSED"
            return True
        return False

    def resume_job(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if job:
            job.status = "ACTIVE"
            return True
        return False

    def delete_job(self, job_id: str) -> bool:
        if job_id in self.jobs:
            del self.jobs[job_id]
            return True
        return False


research_scheduler = ResearchSchedulerEngine()
