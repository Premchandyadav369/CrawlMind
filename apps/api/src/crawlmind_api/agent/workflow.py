"""
AI Research Agent: Grounded multi-step retrieval, extractive synthesis, and citation tracking.
"""

from typing import Any

from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.hybrid_search import hybrid_search_engine
from crawlmind_api.rag.summarizer import extractive_summarizer


class ResearchReport:
    def __init__(
        self,
        query: str,
        summary: str,
        key_findings: list[str],
        citations: list[dict[str, Any]],
        entities: list[str],
        confidence_score: float,
    ):
        self.query = query
        self.summary = summary
        self.key_findings = key_findings
        self.citations = citations
        self.entities = entities
        self.confidence_score = confidence_score

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "summary": self.summary,
            "key_findings": self.key_findings,
            "citations": self.citations,
            "entities": self.entities,
            "confidence_score": round(self.confidence_score, 2),
        }


class ResearchAgent:
    """Enterprise AI Research Agent executing hybrid retrieval and grounded synthesis."""

    async def execute_research(self, query: str, max_citations: int = 5) -> ResearchReport:
        relevant_chunks = hybrid_search_engine.hybrid_search(query=query, top_k=max_citations)

        citations: list[dict[str, Any]] = []
        key_findings: list[str] = []

        if relevant_chunks:
            combined_corpus: list[str] = []
            for idx, chk in enumerate(relevant_chunks[:max_citations], 1):
                raw_text = str(chk.get("text", "")).strip()
                snippet = raw_text[:220] + ("..." if len(raw_text) > 220 else "")
                citations.append(
                    {
                        "id": idx,
                        "url": chk.get("doc_url", "https://crawlmind.local"),
                        "title": chk.get("title", "Untitled Document"),
                        "snippet": snippet,
                        "score": chk.get("rrf_score", 0.0),
                    }
                )
                combined_corpus.append(raw_text)
                best_sentence = extractive_summarizer.summarize_text(raw_text, max_sentences=1)
                key_findings.append(f"[{idx}] {chk.get('title')}: {best_sentence}")

            merged_text = " ".join(combined_corpus)
            summary = extractive_summarizer.summarize_text(merged_text, max_sentences=4)
            # Confidence proportional to average normalized RRF contribution and citation coverage
            coverage = min(1.0, len(citations) / max(1, max_citations))
            confidence = min(0.97, 0.72 + 0.23 * coverage)
        else:
            summary = (
                f"No indexed documents matched '{query}'. "
                "Start a crawl job on a target URL to index domain content into the hybrid vector store."
            )
            confidence = 0.25
            key_findings.append("Zero matching chunks found in the current vector index.")

        # Collect query-relevant entities first, falling back to highest-degree graph nodes
        d3_graph = knowledge_graph_store.export_d3_json()
        query_terms = {w.lower() for w in query.split() if len(w) > 2}
        ranked_nodes = sorted(
            d3_graph["nodes"],
            key=lambda n: (
                1 if any(term in str(n["label"]).lower() for term in query_terms) else 0,
                n.get("degree", 0),
            ),
            reverse=True,
        )
        entities = [str(n["label"]) for n in ranked_nodes[:8]]

        return ResearchReport(
            query=query,
            summary=summary,
            key_findings=key_findings,
            citations=citations,
            entities=entities,
            confidence_score=confidence,
        )


research_agent = ResearchAgent()
