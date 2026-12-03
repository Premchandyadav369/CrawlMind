"""
Knowledge Graph REST Endpoints & Analytics.
"""

from fastapi import APIRouter, Query
from pydantic import BaseModel

from crawlmind_api.graph.analytics import graph_analytics_engine
from crawlmind_api.graph.store import knowledge_graph_store

router = APIRouter(prefix="/api/v1/graph", tags=["Knowledge Graph & Analytics"])


class IngestTextRequest(BaseModel):
    text: str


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
