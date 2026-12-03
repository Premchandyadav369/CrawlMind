"""
Knowledge Graph Manager backed by HydraDB (OpenCypher + SlateDB) and NetworkX with SQLite cache.
"""

import logging
from typing import Any

import httpx
import networkx as nx  # type: ignore[import-untyped]

from crawlmind_api.core.storage import storage
from crawlmind_api.core.telemetry import metrics
from crawlmind_api.graph.extractor import EntityTriple, triplet_extractor
from crawlmind_api.graph.hydradb import HydraDBError, hydradb_client

logger = logging.getLogger("crawlmind.graph.store")


class KnowledgeGraphStore:
    """Enterprise Knowledge Graph Engine with HydraDB primary backend and NetworkX cache."""

    def __init__(self) -> None:
        self.graph = nx.DiGraph()
        self.hydradb_synced_count = 0

    def add_triples(
        self,
        triples: list[EntityTriple],
        persist: bool = True,
        sync_hydradb: bool = True,
    ) -> None:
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

        if sync_hydradb and hydradb_client.enabled and triples:
            try:
                self.hydradb_synced_count += hydradb_client.upsert_triples_sync(triples)
            except (HydraDBError, httpx.HTTPError) as exc:
                logger.warning(f"HydraDB write-through skipped (local cache intact): {exc}")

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
        self.add_triples(triples, persist=False, sync_hydradb=False)
        return len(triples)

    def load_from_hydradb(self) -> int:
        if not hydradb_client.enabled:
            return 0
        try:
            remote_triples = hydradb_client.fetch_triples_sync()
            if remote_triples:
                self.add_triples(remote_triples, persist=True, sync_hydradb=False)
            return len(remote_triples)
        except (HydraDBError, httpx.HTTPError) as exc:
            logger.warning(f"Could not hydrate graph from HydraDB on startup: {exc}")
            return 0

    def sync_to_hydradb(self) -> int:
        """Pushes all local in-memory triples to HydraDB using two-phase OpenCypher batching."""
        all_triples = [
            EntityTriple(
                subject=str(u),
                predicate=str(data.get("predicate", "related_to")),
                object_=str(v),
                confidence=float(data.get("confidence", 0.85)),
            )
            for u, v, data in self.graph.edges(data=True)
        ]
        if not all_triples:
            return 0
        count = hydradb_client.upsert_triples_sync(all_triples)
        self.hydradb_synced_count += count
        return count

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
                "hydradb_enabled": hydradb_client.enabled,
            },
        }

    def clear(self, persist: bool = True) -> None:
        if hydradb_client.enabled and self.graph.number_of_nodes() > 0:
            try:
                hydradb_client.clear_graph_sync([str(n) for n in self.graph.nodes()])
            except (HydraDBError, httpx.HTTPError) as exc:
                logger.warning(f"HydraDB clear skipped: {exc}")

        self.graph.clear()
        metrics.knowledge_triples_total = 0
        if persist:
            storage.clear_triples()


knowledge_graph_store = KnowledgeGraphStore()
