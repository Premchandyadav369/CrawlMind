"""
Vector Store for Dense Retrieval with SQLite persistence.
"""

from typing import Any

from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import metrics
from crawlmind_api.rag.chunker import DocumentChunk
from crawlmind_api.rag.embeddings import embedding_generator


class VectorSearchResult:
    def __init__(self, chunk: DocumentChunk, score: float):
        self.chunk = chunk
        self.score = score

    def to_dict(self) -> dict[str, Any]:
        res = self.chunk.to_dict()
        res["score"] = round(self.score, 4)
        return res


class VectorStore:
    """Enterprise Vector Store with Cosine Similarity Index and SQLite persistence."""

    def __init__(self) -> None:
        self._chunks: dict[str, DocumentChunk] = {}
        self._vectors: dict[str, list[float]] = {}

    def add_chunks(self, chunks: list[DocumentChunk], persist: bool = True) -> None:
        for chunk in chunks:
            is_new = chunk.chunk_id not in self._chunks
            self._chunks[chunk.chunk_id] = chunk
            vec = embedding_generator.generate(chunk.text)
            self._vectors[chunk.chunk_id] = vec
            if is_new:
                metrics.indexed_chunks_total += 1
            if persist:
                storage.save_chunk(chunk.to_dict(), vec)

    def load_from_storage(self) -> int:
        loaded = storage.load_chunks()
        for chunk_dict, vec in loaded:
            cid = chunk_dict["chunk_id"]
            if cid not in self._chunks:
                self._chunks[cid] = DocumentChunk(**chunk_dict)
                self._vectors[cid] = vec
                metrics.indexed_chunks_total += 1
        return len(loaded)

    def search(self, query: str, top_k: int = 10) -> list[VectorSearchResult]:
        if not self._chunks:
            return []

        query_vec = embedding_generator.generate(query)
        scores: list[tuple[str, float]] = []

        for chunk_id, vec in self._vectors.items():
            score = embedding_generator.cosine_similarity(query_vec, vec)
            scores.append((chunk_id, score))

        scores.sort(key=lambda x: x[1], reverse=True)
        top_matches = scores[:top_k]

        return [
            VectorSearchResult(chunk=self._chunks[cid], score=score) for cid, score in top_matches
        ]

    def clear(self, persist: bool = True) -> None:
        self._chunks.clear()
        self._vectors.clear()
        metrics.indexed_chunks_total = 0
        if persist:
            storage.clear_chunks()

    @property
    def count(self) -> int:
        return len(self._chunks)


vector_store = VectorStore()
