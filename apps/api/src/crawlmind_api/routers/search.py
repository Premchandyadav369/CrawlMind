"""
Semantic & Hybrid Search REST Endpoints & Topic Clustering.
"""

from fastapi import APIRouter
from pydantic import BaseModel

from crawlmind_api.rag.hybrid_search import hybrid_search_engine
from crawlmind_api.rag.summarizer import extractive_summarizer, topic_clusterer
from crawlmind_api.rag.vector_store import vector_store

router = APIRouter(prefix="/api/v1/search", tags=["Hybrid Search & Summarization"])


class SearchRequest(BaseModel):
    query: str
    top_k: int | None = 10
    alpha: float | None = 0.5


class SummarizeRequest(BaseModel):
    text: str
    max_sentences: int | None = 3


@router.post("/hybrid")
async def hybrid_search(payload: SearchRequest):
    results = hybrid_search_engine.hybrid_search(
        query=payload.query,
        top_k=payload.top_k or 10,
        alpha=payload.alpha or 0.5,
    )
    return {
        "query": payload.query,
        "total_results": len(results),
        "results": results,
    }


@router.post("/semantic")
async def semantic_search(payload: SearchRequest):
    vector_results = vector_store.search(query=payload.query, top_k=payload.top_k or 10)
    return {
        "query": payload.query,
        "total_results": len(vector_results),
        "results": [v.to_dict() for v in vector_results],
    }


@router.get("/topics")
async def get_topic_clusters():
    """Organizes indexed vector chunks into topical clusters."""
    return {
        "clusters": topic_clusterer.cluster_indexed_chunks(),
        "total_indexed_chunks": vector_store.count,
    }


@router.post("/summarize")
async def summarize_content(payload: SummarizeRequest):
    summary = extractive_summarizer.summarize_text(
        payload.text, max_sentences=payload.max_sentences or 3
    )
    return {"original_length": len(payload.text), "summary": summary}
