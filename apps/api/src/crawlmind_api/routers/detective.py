"""
Detective / Investigative Mode REST Endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crawlmind_api.agent.detective import detective_engine
from crawlmind_api.core.security import SSRFValidationError, verify_api_key

router = APIRouter(prefix="/api/v1/detective", tags=["Detective & Investigative Mode"])


class CreateInvestigationRequest(BaseModel):
    title: str
    target_urls: list[str]
    notes: str = ""
    follow_external_links: bool = True
    ignore_robots: bool = True
    max_depth: int = 3
    max_pages: int = 30
    max_domains: int = 12
    run_sync: bool = False


@router.get("/cases")
async def list_cases():
    return detective_engine.list_cases()


@router.post("/cases")
async def create_case(payload: CreateInvestigationRequest, api_key: str = Depends(verify_api_key)):
    if not payload.target_urls:
        raise HTTPException(status_code=400, detail="At least one target URL is required.")
    try:
        case = await detective_engine.start_case(
            title=payload.title,
            target_urls=payload.target_urls,
            notes=payload.notes,
            follow_external_links=payload.follow_external_links,
            ignore_robots=payload.ignore_robots,
            max_depth=payload.max_depth,
            max_pages=payload.max_pages,
            max_domains=payload.max_domains,
            run_sync=payload.run_sync,
        )
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=400, detail=f"SSRF Guard blocked target URL: {exc!s}"
        ) from exc

    return case.build_separated_dossier()


@router.get("/cases/{case_id}/dossier")
async def get_case_dossier(case_id: str):
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    return case.build_separated_dossier()


@router.get("/cases/{case_id}/export")
async def export_case_dossier(
    case_id: str,
    format: str = Query(default="json", pattern="^(json|md)$"),
):
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    if format == "md":
        return PlainTextResponse(content=case.export_markdown(), media_type="text/markdown")
    return case.build_separated_dossier()


@router.delete("/cases/{case_id}")
async def delete_case(case_id: str, api_key: str = Depends(verify_api_key)):
    if not detective_engine.delete_case(case_id):
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    return {"message": f"Investigation case '{case_id}' removed."}
