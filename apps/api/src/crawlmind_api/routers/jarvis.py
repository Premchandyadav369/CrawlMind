"""
J.A.R.V.I.S. Autonomous Intelligence REST Router.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from crawlmind_api.agent.jarvis import jarvis_orchestrator
from crawlmind_api.core.security import verify_api_key

router = APIRouter(prefix="/api/v1/jarvis", tags=["JARVIS Intelligence"])


class JarvisCommandRequest(BaseModel):
    command: str
    session_id: str | None = None
    execute_actions: bool = True


@router.get("/briefing")
async def get_operational_briefing():
    """Returns real-time operational telemetry, PageRank entities, and security posture."""
    return jarvis_orchestrator.generate_briefing()


@router.post("/command")
async def run_jarvis_command(payload: JarvisCommandRequest, api_key: str = Depends(verify_api_key)):
    if not payload.command.strip():
        raise HTTPException(status_code=400, detail="Command prompt cannot be empty.")

    return await jarvis_orchestrator.process_command(
        command=payload.command,
        session_id=payload.session_id,
        execute_actions=payload.execute_actions,
    )
