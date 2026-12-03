"""
AI Research REST Endpoints.
"""

from fastapi import APIRouter
from pydantic import BaseModel

from crawlmind_api.agent.workflow import research_agent

router = APIRouter(prefix="/api/v1/research", tags=["AI Research Agent"])


class ResearchRequest(BaseModel):
    query: str
    max_citations: int | None = 5


@router.post("/analyze")
async def analyze_topic(payload: ResearchRequest):
    report = await research_agent.execute_research(
        query=payload.query,
        max_citations=payload.max_citations or 5,
    )
    return report.to_dict()
