"""
Enterprise FastAPI Application Instance for CrawlMind.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from crawlmind_api.core.config import settings
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.chunker import DocumentChunk
from crawlmind_api.rag.vector_store import vector_store
from crawlmind_api.routers import (
    crawl,
    detective,
    graph,
    health,
    jarvis,
    research,
    schedule,
    search,
    workspace,
    ws,
)


def _seed_demo_knowledge_if_empty() -> None:
    """Seed baseline demonstration entries only when both stores are empty."""
    if knowledge_graph_store.graph.number_of_nodes() == 0:
        demo_triples = [
            EntityTriple("CrawlMind", "uses", "FastAPI"),
            EntityTriple("CrawlMind", "uses", "NextJS"),
            EntityTriple("CrawlMind", "implements", "HybridRAG"),
            EntityTriple("HybridRAG", "combines", "BM25"),
            EntityTriple("HybridRAG", "combines", "VectorStore"),
            EntityTriple("CrawlMind", "builds", "KnowledgeGraph"),
            EntityTriple("CrawlMind", "runs on", "Vercel"),
            EntityTriple("CrawlMind", "runs on", "Docker"),
        ]
        knowledge_graph_store.add_triples(demo_triples)

    if vector_store.count == 0:
        demo_chunks = [
            DocumentChunk(
                chunk_id="chk_demo_001",
                doc_url="https://crawlmind.io/docs/architecture",
                title="CrawlMind Architecture Overview",
                text=(
                    "CrawlMind combines asynchronous URL crawling with SSRF protection, "
                    "hybrid BM25 dense vector retrieval, and automated knowledge graph extraction."
                ),
                start_char=0,
                end_char=160,
                chunk_index=0,
            ),
            DocumentChunk(
                chunk_id="chk_demo_002",
                doc_url="https://crawlmind.io/docs/vercel-deployment",
                title="Vercel Serverless Deployment Guide",
                text=(
                    "Deploying CrawlMind to Vercel requires configuring vercel.json for monorepo "
                    "routing between Next.js App Router and Python serverless API functions."
                ),
                start_char=0,
                end_char=170,
                chunk_index=1,
            ),
        ]
        vector_store.add_chunks(demo_chunks)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Load persisted state from SQLite/HydraDB on startup and seed demo entries if empty."""
    vector_store.load_from_storage()
    knowledge_graph_store.load_from_storage()
    knowledge_graph_store.load_from_hydradb()
    crawl_engine.load_from_storage()
    _seed_demo_knowledge_if_empty()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise Web Intelligence, Legal Crawling & AI Research Platform API.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Enable CORS for Next.js frontend & external API clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(health.router)
app.include_router(crawl.router)
app.include_router(detective.router)
app.include_router(search.router)
app.include_router(research.router)
app.include_router(jarvis.router)
app.include_router(graph.router)
app.include_router(schedule.router)
app.include_router(workspace.router)
app.include_router(ws.router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("crawlmind_api.main:app", host="0.0.0.0", port=8000, reload=True)
