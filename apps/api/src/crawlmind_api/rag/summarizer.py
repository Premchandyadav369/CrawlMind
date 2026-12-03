"""
Extractive Content Summarizer & Topic Clustering Engine.
"""

import re
from typing import Any

from crawlmind_api.rag.vector_store import vector_store


class ExtractiveSummarizer:
    """TF-IDF sentence ranking summarizer."""

    @staticmethod
    def summarize_text(text: str, max_sentences: int = 3) -> str:
        sentences = [s.strip() for s in re.split(r"[.!?]\s+", text) if len(s.strip()) > 10]
        if not sentences:
            return text[:200]

        if len(sentences) <= max_sentences:
            return ". ".join(sentences) + "."

        # Sentence score based on word frequency
        words = re.findall(r"\w+", text.lower())
        word_freq: dict[str, int] = {}
        for w in words:
            word_freq[w] = word_freq.get(w, 0) + 1

        sentence_scores: list[tuple[str, float]] = []
        for s in sentences:
            s_words = re.findall(r"\w+", s.lower())
            score = sum(word_freq.get(w, 0) for w in s_words) / max(1, len(s_words))
            sentence_scores.append((s, score))

        sentence_scores.sort(key=lambda x: x[1], reverse=True)
        top_sentences = [s[0] for s in sentence_scores[:max_sentences]]
        return ". ".join(top_sentences) + "."


class TopicClusterer:
    """Organizes indexed vector chunks into topical clusters."""

    @staticmethod
    def cluster_indexed_chunks() -> list[dict[str, Any]]:
        chunks = list(vector_store._chunks.values())
        if not chunks:
            return []

        # Simple keyword-based clustering
        topics = {
            "Architecture & System": ["architecture", "system", "crawling", "fastapi", "engine"],
            "Security & SSRF": ["ssrf", "security", "private", "ip", "protection", "guard"],
            "RAG & Information Retrieval": ["rag", "bm25", "vector", "embedding", "rrf", "hybrid"],
            "Deployment & Cloud": ["vercel", "docker", "deployment", "serverless", "cloud"],
        }

        clusters: list[dict[str, Any]] = []

        for topic_name, keywords in topics.items():
            matched_chunks = []
            for chk in chunks:
                text_lower = chk.text.lower()
                if any(kw in text_lower for kw in keywords):
                    matched_chunks.append(
                        {
                            "chunk_id": chk.chunk_id,
                            "title": chk.title,
                            "url": chk.doc_url,
                        }
                    )

            clusters.append(
                {
                    "topic": topic_name,
                    "count": len(matched_chunks),
                    "chunks": matched_chunks[:10],
                }
            )

        return clusters


topic_clusterer = TopicClusterer()
extractive_summarizer = ExtractiveSummarizer()
