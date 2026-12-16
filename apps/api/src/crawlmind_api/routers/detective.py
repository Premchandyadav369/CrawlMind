"""
Detective / Investigative Mode REST Endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from crawlmind_api.agent.detective import detective_engine
from crawlmind_api.agent.identity_osint import (
    run_identity_pivot,
    scan_email,
    scan_username,
    scanner_capabilities,
)
from crawlmind_api.agent.osint_arsenal import search_arsenal
from crawlmind_api.agent.osint_correlator import correlate_osint_findings
from crawlmind_api.agent.osint_sweep import run_auto_target_sweep
from crawlmind_api.agent.osint_tools import (
    analyze_hash_or_cve,
    build_osint_dork_suite,
    inspect_crypto_address,
    inspect_phone_number,
    run_domain_recon,
    run_ip_intel,
)
from crawlmind_api.core.security import SSRFValidationError, verify_api_key
from crawlmind_api.core.storage import storage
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


class IndicatorRequest(BaseModel):
    target: str


class RunArsenalToolRequest(BaseModel):
    runner: str
    target: str
    tool_name: str = ""
    namespace: str | None = None
    sync_to_graph: bool = True
    include_hudson_rock: bool = False
    max_hops: int = 2
    pivot_budget: int = 6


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
    format: str = Query(default="json", pattern="^(json|md|stix|csv|html)$"),
):
    case = detective_engine.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail=f"Investigation case '{case_id}' not found.")
    if format == "md":
        return PlainTextResponse(content=case.export_markdown(), media_type="text/markdown")
    if format == "csv":
        return PlainTextResponse(content=case.export_csv(), media_type="text/csv")
    if format == "html":
        return HTMLResponse(content=case.export_html_report())
    if format == "stix":
        return case.export_stix_bundle()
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
    """Runs passive OSINT infrastructure recon on a public domain or URL without persisting a case."""
    try:
        report = await run_domain_recon(payload.url)
        report["correlations"] = correlate_osint_findings(recon_reports=[report])
        return report
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target URL: {exc!s}") from exc


@router.post("/osint/ip")
async def osint_ip_intel(payload: IndicatorRequest, api_key: str = Depends(verify_api_key)):
    """Runs passive IP, ASN, Geo, RDAP & Shodan InternetDB port/CVE inspection."""
    try:
        intel = await run_ip_intel(payload.target)
        fake_recon = {"domain": intel["ip"], "shodan_internetdb": [intel["shodan_internetdb"]]}
        intel["correlations"] = correlate_osint_findings(recon_reports=[fake_recon])
        return intel
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked IP/host: {exc!s}") from exc


@router.post("/osint/phone")
async def osint_phone_inspect(payload: IndicatorRequest, api_key: str = Depends(verify_api_key)):
    """Normalizes E.164 phone numbers, resolves country prefix, and prepares OSINT pivots."""
    return inspect_phone_number(payload.target)


@router.post("/osint/crypto")
async def osint_crypto_inspect(payload: IndicatorRequest, api_key: str = Depends(verify_api_key)):
    """Identifies cryptocurrency wallets (BTC/ETH/SOL/TRX/XMR) and fetches public explorer state."""
    return await inspect_crypto_address(payload.target)


@router.post("/osint/hash")
async def osint_hash_cve_inspect(payload: IndicatorRequest, api_key: str = Depends(verify_api_key)):
    """Identifies hashes (MD5/SHA1/SHA256/bcrypt) or CVEs and queries MalwareBazaar / CIRCL CVE."""
    return await analyze_hash_or_cve(payload.target)


@router.post("/osint/dork")
async def osint_dork_builder(payload: IndicatorRequest, api_key: str = Depends(verify_api_key)):
    """Builds defensive search-engine, GitHub, and Certificate Transparency OSINT dork suites."""
    return build_osint_dork_suite(payload.target)


class AutoSweepRequest(BaseModel):
    target: str
    namespace: str | None = None
    sync_to_graph: bool = True
    include_hudson_rock: bool = False
    max_hops: int = 2
    pivot_budget: int = 6


@router.get("/osint/sweeps")
async def list_osint_sweeps(limit: int = Query(default=25, ge=1, le=100)):
    """Returns persisted Auto-OSINT sweep dossiers ordered newest-first."""
    return storage.load_sweeps(limit=limit)


@router.post("/osint/auto-sweep")
async def osint_auto_sweep(payload: AutoSweepRequest, api_key: str = Depends(verify_api_key)):
    """Runs SPYDER's unified auto-detecting multi-hop OSINT sweep pipeline and syncs entities to HydraDB."""
    if not payload.target.strip():
        raise HTTPException(status_code=400, detail="Target input is required.")
    try:
        return await run_auto_target_sweep(
            payload.target,
            namespace=payload.namespace,
            sync_to_graph=payload.sync_to_graph,
            include_hudson_rock=payload.include_hudson_rock,
            max_hops=payload.max_hops,
            pivot_budget=payload.pivot_budget,
        )
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target: {exc!s}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/osint/run-tool")
async def osint_run_built_in_tool(
    payload: RunArsenalToolRequest, api_key: str = Depends(verify_api_key)
):
    """Unified SPYDER OSINT runner invoked by any tool card in the 750+ tool catalog."""
    runner = payload.runner.strip().lower()
    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target input is required.")
    try:
        if runner == "sweep":
            result = await run_auto_target_sweep(
                target,
                namespace=payload.namespace,
                sync_to_graph=payload.sync_to_graph,
                include_hudson_rock=payload.include_hudson_rock,
                max_hops=payload.max_hops,
                pivot_budget=payload.pivot_budget,
            )
        elif runner == "username":
            result = await scan_username(
                target.lstrip("@"), include_hudson_rock=payload.include_hudson_rock
            )
        elif runner == "email":
            result = await scan_email(target, include_hudson_rock=payload.include_hudson_rock)
        elif runner == "domain":
            result = await run_domain_recon(target)
            result["correlations"] = correlate_osint_findings(recon_reports=[result])
        elif runner == "ip":
            result = await run_ip_intel(target)
            fake_recon = {"domain": result["ip"], "shodan_internetdb": [result["shodan_internetdb"]]}
            result["correlations"] = correlate_osint_findings(recon_reports=[fake_recon])
        elif runner == "phone":
            result = inspect_phone_number(target)
        elif runner == "crypto":
            result = await inspect_crypto_address(target)
        elif runner == "hash":
            result = await analyze_hash_or_cve(target)
        elif runner == "dork":
            result = build_osint_dork_suite(target)
        else:
            result = await run_identity_pivot(
                target,
                namespace=payload.namespace,
                sync_to_graph=payload.sync_to_graph,
                include_hudson_rock=payload.include_hudson_rock,
            )
    except SSRFValidationError as exc:
        raise HTTPException(status_code=400, detail=f"SSRF Guard blocked target: {exc!s}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "tool_name": payload.tool_name or f"SPYDER {runner.upper()} Engine",
        "runner": runner,
        "target": target,
        "result": result,
    }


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
