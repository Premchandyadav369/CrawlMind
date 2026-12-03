"""
Knowledge Graph Manager backed by NetworkX with D3.js format export and SQLite persistence.
"""

from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import metrics
from crawlmind_api.graph.extractor import EntityTriple, triplet_extractor


class KnowledgeGraphStore:
    """Enterprise Knowledge Graph Engine."""

    def __init__(self) -> None:
        self.graph = nx.DiGraph()

    def add_triples(self, triples: list[EntityTriple], persist: bool = True) -> None:
        for t in triples:
            is_new_edge = not self.graph.has_edge(t.subject, t.object_)
            self.graph.add_node(t.subject, label=t.subject, type="Entity")
            self.graph.add_node(t.object_, label=t.object_, type="Concept")
            self.graph.add_edge(
                t.subject,
                t.object_,
                predicate=t.predicate,
                confidence=t.confidence,
            )
            if is_new_edge:
                metrics.knowledge_triples_total += 1
            if persist:
                storage.save_triple(t.subject, t.predicate, t.object_, t.confidence)

    def ingest_text(self, text: str, persist: bool = True) -> int:
        triples = triplet_extractor.extract_triples(text)
        self.add_triples(triples, persist=persist)
        return len(triples)

    def load_from_storage(self) -> int:
        rows = storage.load_triples()
        triples = [
            EntityTriple(
                subject=r["subject"],
                predicate=r["predicate"],
                object_=r["object"],
                confidence=r["confidence"],
            )
            for r in rows
        ]
        self.add_triples(triples, persist=False)
        return len(triples)

    def export_d3_json(self) -> dict[str, Any]:
        """Export nodes and links in standard D3 force-directed layout format."""
        nodes = []
        for node, data in self.graph.nodes(data=True):
            degree = self.graph.degree(node)
            nodes.append(
                {
                    "id": node,
                    "label": data.get("label", node),
                    "type": data.get("type", "Entity"),
                    "degree": degree,
                }
            )

        links = []
        for u, v, data in self.graph.edges(data=True):
            links.append(
                {
                    "source": u,
                    "target": v,
                    "predicate": data.get("predicate", "related_to"),
                    "confidence": data.get("confidence", 0.8),
                }
            )

        return {
            "nodes": nodes,
            "links": links,
            "summary": {
                "total_nodes": self.graph.number_of_nodes(),
                "total_edges": self.graph.number_of_edges(),
            },
        }

    def clear(self, persist: bool = True) -> None:
        self.graph.clear()
        metrics.knowledge_triples_total = 0
        if persist:
            storage.clear_triples()


knowledge_graph_store = KnowledgeGraphStore()
