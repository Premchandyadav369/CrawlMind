"""
Autonomous OSINT Watchlist Monitor & Crawl Task Scheduler Engine.
Supports periodic monitoring, diff detection (new subdomains, ports, CVEs, grade drift),
SQLite persistence, WebSocket alert broadcasting, and pause/resume/on-demand execution.
"""

import asyncio
import contextlib
import logging
import time
import uuid
from typing import Any

from crawlmind_api.core.config import settings
from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import telemetry_bus

logger = logging.getLogger("crawlmind.scheduler")


class ScheduledJob:
    def __init__(
        self,
        job_id: str,
        name: str,
        target_url: str,
        cron_expression: str = "0 0 * * *",
        interval_hours: float = 24.0,
        max_pages: int = 100,
        mode: str = "osint_monitor",
    ):
        self.job_id = job_id
        self.name = name
        self.target_url = target_url
        self.cron_expression = cron_expression
        self.interval_hours = interval_hours
        self.max_pages = max_pages
        self.mode = mode
        self.status = "ACTIVE"
        self.created_at = time.time()
        self.last_run_at: float | None = None
        self.next_run_at = self.created_at + (interval_hours * 3600.0)
        self.total_runs = 0
        self.execution_history: list[dict[str, Any]] = []
        self.last_snapshot: dict[str, Any] = {}
        self.diff_alerts: list[dict[str, Any]] = []

    def record_run(
        self,
        pages_crawled: int,
        status: str = "SUCCESS",
        diff_summary: dict[str, Any] | None = None,
    ) -> None:
        now = time.time()
        self.last_run_at = now
        self.next_run_at = now + (self.interval_hours * 3600.0)
        self.total_runs += 1
        entry: dict[str, Any] = {
            "run_number": self.total_runs,
            "timestamp": now,
            "pages_crawled": pages_crawled,
            "status": status,
        }
        if diff_summary:
            entry["diff"] = diff_summary
        self.execution_history.append(entry)
        if len(self.execution_history) > 100:
            self.execution_history = self.execution_history[-100:]

    def to_persist_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "target_url": self.target_url,
            "cron_expression": self.cron_expression,
            "interval_hours": self.interval_hours,
            "max_pages": self.max_pages,
            "mode": self.mode,
            "status": self.status,
            "created_at": self.created_at,
            "last_run_at": self.last_run_at,
            "next_run_at": self.next_run_at,
            "total_runs": self.total_runs,
            "execution_history": self.execution_history,
            "last_snapshot": self.last_snapshot,
            "diff_alerts": self.diff_alerts[-40:],
        }

    @classmethod
    def from_persist_dict(cls, data: dict[str, Any]) -> "ScheduledJob":
        job = cls(
            job_id=str(data["job_id"]),
            name=str(data.get("name", "Watchlist Monitor")),
            target_url=str(data.get("target_url", "")),
            cron_expression=str(data.get("cron_expression", "0 0 * * *")),
            interval_hours=float(data.get("interval_hours", 24.0)),
            max_pages=int(data.get("max_pages", 100)),
            mode=str(data.get("mode", "osint_monitor")),
        )
        job.status = str(data.get("status", "ACTIVE"))
        job.created_at = float(data.get("created_at", time.time()))
        job.last_run_at = data.get("last_run_at")
        job.next_run_at = float(data.get("next_run_at", time.time() + 3600.0))
        job.total_runs = int(data.get("total_runs", 0))
        job.execution_history = list(data.get("execution_history") or [])
        job.last_snapshot = dict(data.get("last_snapshot") or {})
        job.diff_alerts = list(data.get("diff_alerts") or [])
        return job

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "name": self.name,
            "target_url": self.target_url,
            "mode": self.mode,
            "cron_expression": self.cron_expression,
            "interval_hours": self.interval_hours,
            "max_pages": self.max_pages,
            "status": self.status,
            "total_runs": self.total_runs,
            "last_run_at": self.last_run_at,
            "next_run_at": self.next_run_at,
            "history_count": len(self.execution_history),
            "alerts_count": len(self.diff_alerts),
            "latest_alert": self.diff_alerts[-1] if self.diff_alerts else None,
        }


def _extract_snapshot(sweep_result: dict[str, Any]) -> dict[str, Any]:
    secs = sweep_result.get("sections") or {}
    dom_rec = secs.get("domain_recon") or secs.get("linked_domain_recon") or {}
    ip_int = secs.get("ip_intel") or {}
    ports: set[int] = set()
    cves: set[str] = set()
    for idb in dom_rec.get("shodan_internetdb") or []:
        ports.update(int(p) for p in (idb.get("ports") or []) if isinstance(p, (int, float)))
        cves.update(str(v) for v in (idb.get("vulns") or []))
    if ip_int.get("shodan_internetdb"):
        idb2 = ip_int["shodan_internetdb"]
        ports.update(int(p) for p in (idb2.get("ports") or []) if isinstance(p, (int, float)))
        cves.update(str(v) for v in (idb2.get("vulns") or []))
    return {
        "subdomains": sorted(str(s) for s in (dom_rec.get("ct_subdomains") or [])),
        "ports": sorted(ports),
        "cves": sorted(cves),
        "grade": (dom_rec.get("security_posture") or {}).get("grade"),
    }


def _compute_snapshot_diff(prev: dict[str, Any], curr: dict[str, Any]) -> dict[str, Any]:
    if not prev:
        return {"baseline": True, "has_changes": False, "summary": "Baseline snapshot recorded."}
    new_subs = sorted(set(curr.get("subdomains", [])) - set(prev.get("subdomains", [])))
    new_ports = sorted(set(curr.get("ports", [])) - set(prev.get("ports", [])))
    new_cves = sorted(set(curr.get("cves", [])) - set(prev.get("cves", [])))
    grade_changed = prev.get("grade") != curr.get("grade")
    changes: list[str] = []
    if new_subs:
        changes.append(f"+{len(new_subs)} new subdomain(s): {', '.join(new_subs[:5])}")
    if new_ports:
        changes.append(f"+{len(new_ports)} new open port(s): {', '.join(str(p) for p in new_ports[:6])}")
    if new_cves:
        changes.append(f"+{len(new_cves)} new CVE(s): {', '.join(new_cves[:5])}")
    if grade_changed:
        changes.append(f"Header grade changed {prev.get('grade')} -> {curr.get('grade')}")
    return {
        "baseline": False,
        "has_changes": bool(changes),
        "new_subdomains": new_subs,
        "new_ports": new_ports,
        "new_cves": new_cves,
        "grade_changed": grade_changed,
        "summary": "; ".join(changes) if changes else "No exposure drift detected.",
    }


class ResearchSchedulerEngine:
    """Persistent OSINT Watchlist Monitor & Scheduled Research Engine."""

    def __init__(self) -> None:
        self.jobs: dict[str, ScheduledJob] = {}
        self._monitor_task: asyncio.Task[None] | None = None

    def load_from_storage(self) -> int:
        rows = storage.load_schedules()
        for row in rows:
            jid = str(row.get("job_id", ""))
            if jid and jid not in self.jobs:
                self.jobs[jid] = ScheduledJob.from_persist_dict(row)
        if not self.jobs and settings.AUTO_SEED_DEMO:
            default_job = ScheduledJob(
                job_id="sched_demo_001",
                name="Daily Python Docs Security Watch",
                target_url="https://docs.python.org/3/",
                cron_expression="0 2 * * *",
                interval_hours=24.0,
                max_pages=50,
            )
            self.jobs[default_job.job_id] = default_job
        return len(self.jobs)

    def create_scheduled_job(
        self,
        name: str,
        target_url: str,
        interval_hours: float = 24.0,
        cron_expression: str = "0 0 * * *",
        max_pages: int = 100,
        mode: str = "osint_monitor",
    ) -> ScheduledJob:
        job_id = f"sched_{uuid.uuid4().hex[:8]}"
        job = ScheduledJob(
            job_id=job_id,
            name=name,
            target_url=target_url,
            cron_expression=cron_expression,
            interval_hours=interval_hours,
            max_pages=max_pages,
            mode=mode,
        )
        self.jobs[job_id] = job
        storage.save_schedule(job_id, job.to_persist_dict(), job.created_at)
        return job

    def pause_job(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if job:
            job.status = "PAUSED"
            storage.save_schedule(job_id, job.to_persist_dict(), job.created_at)
            return True
        return False

    def resume_job(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if job:
            job.status = "ACTIVE"
            storage.save_schedule(job_id, job.to_persist_dict(), job.created_at)
            return True
        return False

    def delete_job(self, job_id: str) -> bool:
        if job_id in self.jobs:
            del self.jobs[job_id]
            storage.delete_schedule(job_id)
            return True
        return False

    async def run_job_now(self, job_id: str) -> dict[str, Any] | None:
        job = self.jobs.get(job_id)
        if not job:
            return None
        from crawlmind_api.agent.osint_sweep import run_auto_target_sweep

        sweep = await run_auto_target_sweep(job.target_url, max_hops=1, sync_to_graph=True)
        curr_snap = _extract_snapshot(sweep)
        diff = _compute_snapshot_diff(job.last_snapshot, curr_snap)
        job.last_snapshot = curr_snap
        job.record_run(pages_crawled=len(curr_snap.get("subdomains", [])), status="COMPLETED", diff_summary=diff)

        if diff.get("has_changes") or diff.get("baseline"):
            alert = {
                "job_id": job.job_id,
                "name": job.name,
                "target": job.target_url,
                "timestamp": time.time(),
                "summary": diff["summary"],
                "has_changes": diff["has_changes"],
                "diff": diff,
            }
            job.diff_alerts.append(alert)
            if len(job.diff_alerts) > 40:
                job.diff_alerts = job.diff_alerts[-40:]
            if diff.get("has_changes"):
                await telemetry_bus.publish("all", "WATCHLIST_DIFF_ALERT", alert)

        storage.save_schedule(job.job_id, job.to_persist_dict(), job.created_at)
        return {
            "job": job.to_dict(),
            "diff": diff,
            "snapshot": curr_snap,
            "sweep_id": sweep.get("sweep_id"),
        }

    def list_alerts(self, limit: int = 30) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for job in self.jobs.values():
            alerts.extend(job.diff_alerts)
        alerts.sort(key=lambda a: float(a.get("timestamp", 0.0)), reverse=True)
        return alerts[:limit]

    async def _monitor_tick_loop(self) -> None:
        while True:
            await asyncio.sleep(60.0)
            now = time.time()
            for jid, job in list(self.jobs.items()):
                if job.status == "ACTIVE" and job.next_run_at <= now:
                    try:
                        await self.run_job_now(jid)
                    except (OSError, RuntimeError, ValueError) as exc:
                        logger.debug(f"Scheduled watchlist tick failed for {jid}: {exc}")

    def start_monitor_loop(self) -> None:
        if self._monitor_task is None or self._monitor_task.done():
            self._monitor_task = asyncio.create_task(self._monitor_tick_loop())

    async def stop_monitor_loop(self) -> None:
        if self._monitor_task and not self._monitor_task.done():
            self._monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor_task


research_scheduler = ResearchSchedulerEngine()
