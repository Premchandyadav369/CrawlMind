"""
Detective / Investigative Mode REST Endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crawlmind_api.agent.detective import detective_engine
from crawlmind_api.agent.identity_osint import (
    run_identity_pivot,
    scan_email,
    scan_username,
    scanner_capabilities,
)
from crawlmind_api.agent.osint_arsenal import search_arsenal
from crawlmind_api.agent.osint_tools import run_domain_recon
from crawlmind_api.core.security import SSRFValidationError, verify_api_key
from crawlmind_api.graph.hydradb import HydraDBError, hydradb_client

router = APIRouter(prefix="/api/v1/detective", tags=["Detective & Investigative Mode"])


class CreateInvestigationRequest(BaseModel):
    title: str
    target_urls: list[str]
    notes: str = ""
    follow_external_links: bool = True
    ignore_robots: bool = True
    skip_pii_redaction: bool = False
    run_recon: bool = False
    max_depth: int = 3
    max_pages: int = 30
    max_domains: int = 12
    run_sync: bool = False


class OsintReconRequest(BaseModel):
    url: str


class UsernameScanRequest(BaseModel):
    username: str
    categories: list[str] | None = None
    include_hudson_rock: bool = False


class EmailScanRequest(BaseModel):
    email: str
    use_external_plugins: bool = True
    include_hudson_rock: bool = False


class IdentityPivotRequest(BaseModel):
    target: str
    case_id: str = ""
    namespace: str | None = None
    sync_to_graph: bool = True
    include_hudson_rock: bool = False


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
            skip_pii_redaction=payload.skip_pii_redaction,
            run_recon=payload.run_recon,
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


@router.post("/cases/{case_id}/recon")
async def run_case_recon(case_id: str, api_key: str = Depends(verify_api_key)):
    """Enriches an investigation case with passive DNS, TLS cert, robots.txt routes, and header grade."""
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    try:
        reports = await case.enrich_with_recon()
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target URL: {exc!s}") from exc
    return {"case_id": case_id, "recon_reports": reports, "dossier": case.build_separated_dossier()}


@router.post("/cases/{case_id}/sync-hydradb")
async def sync_case_to_hydradb(case_id: str, api_key: str = Depends(verify_api_key)):
    """Isolates and pushes this case's entity/domain triples into its dedicated HydraDB namespace."""
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    if not hydradb_client.enabled:
        raise HTTPException(
            status_code=503,
            detail="HydraDB integration is disabled. Set HYDRADB_ENABLED=true to enable case scope sync.",
        )
    try:
        synced = case.sync_case_to_hydradb()
    except (HydraDBError, OSError) as exc:
        raise HTTPException(status_code=502, detail=f"HydraDB case sync failed: {exc!s}") from exc
    return {
        "case_id": case_id,
        "namespace": case.hydradb_namespace,
        "synced_triples": synced,
    }


@router.post("/cases/{case_id}/identity-pivot")
async def pivot_case_identities(case_id: str, api_key: str = Depends(verify_api_key)):
    """Runs Holehe/User-Scanner identity pivots on emails/handles discovered in this case."""
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    pivots = await case.run_case_identity_pivots()
    return {"case_id": case_id, "pivots": pivots, "dossier": case.build_separated_dossier()}


@router.post("/osint/recon")
async def direct_osint_recon(payload: OsintReconRequest, api_key: str = Depends(verify_api_key)):
    """Runs passive OSINT infrastructure recon on a public URL without persisting a case."""
    try:
        return await run_domain_recon(payload.url)
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target URL: {exc!s}") from exc


@router.post("/osint/username")
async def osint_username_scan(
    payload: UsernameScanRequest, api_key: str = Depends(verify_api_key)
):
    """User-Scanner engine: scans a handle across developer, social & package registries."""
    try:
        return await scan_username(
            payload.username,
            categories=payload.categories,
            include_hudson_rock=payload.include_hudson_rock,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/osint/email")
async def osint_email_scan(
    payload: EmailScanRequest, api_key: str = Depends(verify_api_key)
):
    """Holehe-style email footprint scan across public registries + optional plugin bridge."""
    try:
        return await scan_email(
            payload.email,
            use_external_plugins=payload.use_external_plugins,
            include_hudson_rock=payload.include_hudson_rock,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/osint/identity-pivot")
async def osint_identity_pivot(
    payload: IdentityPivotRequest, api_key: str = Depends(verify_api_key)
):
    """Runs cross-target identity pivot scan and writes discovered edges to Knowledge Graph & HydraDB."""
    try:
        return await run_identity_pivot(
            payload.target,
            case_id=payload.case_id,
            namespace=payload.namespace,
            sync_to_graph=payload.sync_to_graph,
            include_hudson_rock=payload.include_hudson_rock,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/osint/arsenal")
async def query_osint_arsenal(
    q: str = Query(default="", description="Search keyword across 750+ OSINT tools"),
    category: str | None = Query(default=None, description="Optional OSINT category filter"),
    limit: int = Query(default=24, ge=1, le=100),
):
    """Queries the Awesome OSINT Arsenal catalog and reports live scanner plugin capabilities."""
    data = search_arsenal(query=q, category=category, limit=limit)
    data["capabilities"] = scanner_capabilities()
    return data


@router.delete("/cases/{case_id}")
async def delete_case(case_id: str, api_key: str = Depends(verify_api_key)):
    if not detective_engine.delete_case(case_id):
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    return {"message": f"Investigation case '{case_id}' removed."}
