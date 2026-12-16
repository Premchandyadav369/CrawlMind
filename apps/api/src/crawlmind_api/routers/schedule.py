"""
Scheduled Research Jobs REST Router.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from crawlmind_api.agent.scheduler import research_scheduler
from crawlmind_api.core.security import SSRFValidationError

router = APIRouter(prefix="/api/v1/schedule", tags=["Task Scheduler"])


class CreateScheduleRequest(BaseModel):
    name: str
    target_url: str
    interval_hours: float | None = 24.0
    cron_expression: str | None = "0 0 * * *"
    max_pages: int | None = 100
    mode: str | None = "osint_monitor"


@router.get("/jobs")
async def list_scheduled_jobs():
    return [job.to_dict() for job in research_scheduler.jobs.values()]


@router.get("/alerts")
async def list_watchlist_alerts():
    return {"alerts": research_scheduler.list_alerts()}


@router.post("/create")
async def create_scheduled_job(payload: CreateScheduleRequest):
    if not payload.name or not payload.target_url:
        raise HTTPException(status_code=400, detail="Name and target_url are required.")

    job = research_scheduler.create_scheduled_job(
        name=payload.name,
        target_url=payload.target_url,
        interval_hours=payload.interval_hours or 24.0,
        cron_expression=payload.cron_expression or "0 0 * * *",
        max_pages=payload.max_pages or 100,
        mode=payload.mode or "osint_monitor",
    )
    return {"message": "Scheduled job created.", "job": job.to_dict()}


@router.post("/run-now/{job_id}")
async def run_scheduled_job_now(job_id: str):
    """Triggers an immediate OSINT sweep & exposure diff check on a watchlist target."""
    try:
        res = await research_scheduler.run_job_now(job_id)
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target: {exc!s}") from exc
    if res is None:
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_id}' not found.")
    return res


@router.post("/pause/{job_id}")
async def pause_job(job_id: str):
    if not research_scheduler.pause_job(job_id):
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_id}' not found.")
    return {"message": f"Scheduled job '{job_id}' paused."}


@router.post("/resume/{job_id}")
async def resume_job(job_id: str):
    if not research_scheduler.resume_job(job_id):
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_id}' not found.")
    return {"message": f"Scheduled job '{job_id}' resumed."}


@router.delete("/jobs/{job_id}")
async def delete_job(job_id: str):
    if not research_scheduler.delete_job(job_id):
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_id}' not found.")
    return {"message": f"Scheduled job '{job_id}' deleted."}
