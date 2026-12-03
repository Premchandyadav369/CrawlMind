"""
Knowledge Graph, PageRank Analytics, and HydraDB Management REST Endpoints.
"""

from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from crawlmind_api.core.security import verify_api_key
from crawlmind_api.graph.analytics import graph_analytics_engine
from crawlmind_api.graph.hydradb import HydraDBError, hydradb_client
from crawlmind_api.graph.store import knowledge_graph_store

router = APIRouter(prefix="/api/v1/graph", tags=["Knowledge Graph & HydraDB"])


class IngestTextRequest(BaseModel):
    text: str


class HydraQueryRequest(BaseModel):
    query: str
    parameters: dict[str, Any] | None = None


@router.get("/export")
async def export_graph():
    return knowledge_graph_store.export_d3_json()


@router.get("/pagerank")
async def get_graph_pagerank():
    """Computes PageRank centrality scores across all knowledge graph nodes."""
    return {
        "pagerank": graph_analytics_engine.compute_pagerank(),
        "total_nodes": knowledge_graph_store.graph.number_of_nodes(),
    }


@router.get("/path")
async def find_entity_path(
    source: str = Query(..., description="Source entity name"),
    target: str = Query(..., description="Target entity name"),
):
    """Finds the shortest topological relation path connecting two entities."""
    return graph_analytics_engine.find_entity_path(source, target)


@router.post("/ingest")
async def ingest_graph_text(payload: IngestTextRequest):
    knowledge_graph_store.ingest_text(payload.text)
    return {
        "message": "Text processed and entity triples extracted.",
        "graph": knowledge_graph_store.export_d3_json(),
    }


@router.get("/hydradb/status")
async def get_hydradb_status():
    """Returns live HydraDB connection status, graph/cell coordinates, and local edge count."""
    status = await hydradb_client.check_health_async()
    status["local_edges"] = knowledge_graph_store.graph.number_of_edges()
    status["local_nodes"] = knowledge_graph_store.graph.number_of_nodes()
    status["synced_triples_session"] = knowledge_graph_store.hydradb_synced_count
    return status


@router.post("/hydradb/sync")
async def sync_graph_to_hydradb(api_key: str = Depends(verify_api_key)):
    """Synchronizes all local knowledge graph triples into HydraDB via OpenCypher batching."""
    if not hydradb_client.enabled:
        raise HTTPException(
            status_code=503,
            detail="HydraDB integration is disabled. Set HYDRADB_ENABLED=true to enable sync.",
        )
    try:
        synced = knowledge_graph_store.sync_to_hydradb()
    except (HydraDBError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=f"HydraDB sync failed: {exc!s}") from exc

    return {
        "message": f"Synchronized {synced} triples into HydraDB.",
        "synced_triples": synced,
        "graph_id": hydradb_client.enabled,
    }


@router.post("/hydradb/query")
async def run_hydradb_opencypher(
    payload: HydraQueryRequest, api_key: str = Depends(verify_api_key)
):
    """Executes an OpenCypher query directly against the configured HydraDB graph node."""
    if not hydradb_client.enabled:
        raise HTTPException(
            status_code=503,
            detail="HydraDB integration is disabled. Set HYDRADB_ENABLED=true to enable OpenCypher execution.",
        )
    try:
        return await hydradb_client.execute_async(payload.query, payload.parameters)
    except (HydraDBError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
