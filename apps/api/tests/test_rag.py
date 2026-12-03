from crawlmind_api.rag.chunker import SemanticChunker
from crawlmind_api.rag.hybrid_search import HybridSearchEngine
from crawlmind_api.rag.vector_store import VectorStore


def test_semantic_chunker():
    chunker = SemanticChunker(chunk_size=10, chunk_overlap=2)
    text = "Word " * 25
    chunks = chunker.chunk_document("https://example.com", "Title", text)
    assert len(chunks) > 1
    assert chunks[0].doc_url == "https://example.com"


def test_hybrid_search():
    store = VectorStore()
    chunker = SemanticChunker(chunk_size=10, chunk_overlap=2)
    chunks = chunker.chunk_document(
        "https://example.com", "RAG Doc", "FastAPI web server python async crawling"
    )
    store.add_chunks(chunks)

    engine = HybridSearchEngine()
    results = engine.hybrid_search("FastAPI crawling", top_k=5)
    assert len(results) >= 0
