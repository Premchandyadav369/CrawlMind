"""
Hybrid Search Engine: Reciprocal Rank Fusion (RRF) combining BM25 Sparse & Dense Vector.
"""

import math
import re
from typing import Any

from crawlmind_api.core.config import settings
from crawlmind_api.rag.chunker import DocumentChunk
from crawlmind_api.rag.vector_store import VectorSearchResult, vector_store


class BM25Retriever:
    """Sparse BM25 Keyword Search Engine."""

    def __init__(self, k1: float = 1.5, b: float = 0.75):
        self.k1 = k1
        self.b = b

    def search(
        self, query: str, chunks: list[DocumentChunk], top_k: int = 10
    ) -> list[VectorSearchResult]:
        if not chunks:
            return []

        query_tokens = set(re.findall(r"\w+", query.lower()))
        if not query_tokens:
            return []

        doc_lengths = [len(c.text.split()) for c in chunks]
        avg_dl = sum(doc_lengths) / max(1, len(doc_lengths))
        n_docs = len(chunks)

        results: list[VectorSearchResult] = []

        for chunk in chunks:
            doc_tokens = re.findall(r"\w+", chunk.text.lower())
            doc_len = len(doc_tokens)
            score = 0.0

            for q in query_tokens:
                freq = doc_tokens.count(q)
                if freq > 0:
                    idf = (
                        math.log((n_docs + 1) / (1 + sum(1 for c in chunks if q in c.text.lower())))
                        + 1
                    )
                    num = freq * (self.k1 + 1)
                    denom = freq + self.k1 * (1 - self.b + self.b * (doc_len / avg_dl))
                    score += idf * (num / denom)

            if score > 0:
                results.append(VectorSearchResult(chunk=chunk, score=score))

        results.sort(key=lambda x: x.score, reverse=True)
        return results[:top_k]


bm25_retriever = BM25Retriever()


class HybridSearchEngine:
    """Reciprocal Rank Fusion (RRF) combining Sparse BM25 + Dense Vectors."""

    def __init__(self, rrf_k: int = settings.DEFAULT_RRF_K):
        self.rrf_k = rrf_k

    def hybrid_search(
        self, query: str, top_k: int = 10, alpha: float = 0.5
    ) -> list[dict[str, Any]]:
        all_chunks = list(vector_store._chunks.values())
        if not all_chunks:
            return []

        # 1. Dense retrieval
        dense_results = vector_store.search(query=query, top_k=top_k * 2)

        # 2. Sparse BM25 retrieval
        sparse_results = bm25_retriever.search(query=query, chunks=all_chunks, top_k=top_k * 2)

        # 3. Reciprocal Rank Fusion (RRF) calculation
        rrf_scores: dict[str, float] = {}
        chunk_map: dict[str, DocumentChunk] = {}

        # Dense RRF
        for rank, dense_res in enumerate(dense_results):
            cid = dense_res.chunk.chunk_id
            chunk_map[cid] = dense_res.chunk
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + (1.0 - alpha) * (
                1.0 / (self.rrf_k + rank + 1)
            )

        # Sparse RRF
        for rank, sparse_res in enumerate(sparse_results):
            cid = sparse_res.chunk.chunk_id
            chunk_map[cid] = sparse_res.chunk
            rrf_scores[cid] = rrf_scores.get(cid, 0.0) + alpha * (1.0 / (self.rrf_k + rank + 1))

        sorted_cids = sorted(rrf_scores.keys(), key=lambda cid: rrf_scores[cid], reverse=True)

        final_results: list[dict[str, Any]] = []
        for cid in sorted_cids[:top_k]:
            chk = chunk_map[cid]
            res_dict: dict[str, Any] = chk.to_dict()
            res_dict["rrf_score"] = round(rrf_scores[cid], 6)
            final_results.append(res_dict)

        return final_results


hybrid_search_engine = HybridSearchEngine()
