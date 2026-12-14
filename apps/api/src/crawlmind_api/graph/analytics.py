"""
Graph Analytics Engine: HydraDB GraphBLAS shortest-path + pure-Python PageRank Centrality.
"""

import logging
from typing import Any

import httpx
import networkx as nx  # type: ignore[import-untyped]

from crawlmind_api.graph.hydradb import HydraDBError, hydradb_client
from crawlmind_api.graph.store import knowledge_graph_store

logger = logging.getLogger("crawlmind.graph.analytics")


class GraphAnalyticsEngine:
    """Enterprise Graph Analytics Subsystem (HydraDB GraphBLAS + local pure-Python PageRank)."""

    @staticmethod
    def compute_pagerank(
        alpha: float = 0.85, max_iter: int = 100, tol: float = 1e-6
    ) -> dict[str, float]:
        graph = knowledge_graph_store.graph
        n = graph.number_of_nodes()
        if n == 0:
            return {}

        nodes = list(graph.nodes())
        rank: dict[str, float] = {node: 1.0 / n for node in nodes}
        out_degree: dict[str, int] = {node: int(graph.out_degree(node)) for node in nodes}

        for _ in range(max_iter):
            prev_rank = rank
            rank = {}
            dangling_sum = sum(prev_rank[node] for node in nodes if out_degree[node] == 0)
            base_score = (1.0 - alpha) / n + alpha * (dangling_sum / n)

            for node in nodes:
                inbound_sum = 0.0
                for pred in graph.predecessors(node):
                    deg = out_degree[pred]
                    if deg > 0:
                        inbound_sum += prev_rank[pred] / deg
                rank[node] = base_score + alpha * inbound_sum

            err = sum(abs(rank[node] - prev_rank[node]) for node in nodes)
            if err < n * tol:
                break

        return {node: round(score, 4) for node, score in rank.items()}

    @staticmethod
    def find_entity_path(
        source_entity: str, target_entity: str, namespace: str | None = None
    ) -> dict[str, Any]:
        # Prefer HydraDB GraphBLAS algo.SPpaths when HydraDB is enabled and reachable
        if hydradb_client.enabled:
            try:
                hydra_res = (
                    hydradb_client.shortest_path_sync(source_entity, target_entity)
                    if namespace is None
                    else hydradb_client.shortest_path_sync(
                        source_entity, target_entity, namespace=namespace
                    )
                )
                if hydra_res is not None:
                    return hydra_res
            except (HydraDBError, httpx.HTTPError) as exc:
                logger.warning(f"HydraDB path query fell back to local NetworkX: {exc}")

        graph = knowledge_graph_store.graph
        if not graph.has_node(source_entity) or not graph.has_node(target_entity):
            return {
                "found": False,
                "reason": "One or both entities not found in Knowledge Graph.",
                "path": [],
                "engine": "networkx",
            }

        try:
            path = nx.shortest_path(
                graph.to_undirected(), source=source_entity, target=target_entity
            )
            edges = []
            for i in range(len(path) - 1):
                u, v = path[i], path[i + 1]
                edge_data = graph.get_edge_data(u, v) or graph.get_edge_data(v, u) or {}
                edges.append(
                    {
                        "from": u,
                        "to": v,
                        "predicate": edge_data.get("predicate", "related_to"),
                    }
                )

            return {
                "found": True,
                "source": source_entity,
                "target": target_entity,
                "path_length": len(path) - 1,
                "path_nodes": path,
                "path_edges": edges,
                "engine": "networkx",
            }
        except nx.NetworkXNoPath:
            return {
                "found": False,
                "reason": f"No topological path connects '{source_entity}' to '{target_entity}'.",
                "path": [],
                "engine": "networkx",
            }

    @staticmethod
    def get_entity_neighbors(
        entity_name: str, limit: int = 12, namespace: str | None = None
    ) -> dict[str, Any]:
        """Retrieves 1-hop neighbors and degree metrics from HydraDB when enabled, else NetworkX."""
        if hydradb_client.enabled:
            try:
                neighbors = (
                    hydradb_client.entity_neighbors_sync(entity_name, limit=limit)
                    if namespace is None
                    else hydradb_client.entity_neighbors_sync(
                        entity_name, limit=limit, namespace=namespace
                    )
                )
                degree = (
                    hydradb_client.entity_degree_sync(entity_name)
                    if namespace is None
                    else hydradb_client.entity_degree_sync(entity_name, namespace=namespace)
                )
                return {
                    "entity": entity_name,
                    "degree": degree if degree is not None else len(neighbors),
                    "neighbors": neighbors,
                    "engine": "hydradb-graphblas",
                }
            except (HydraDBError, httpx.HTTPError) as exc:
                logger.warning(f"HydraDB neighbor lookup fell back to local NetworkX: {exc}")

        graph = knowledge_graph_store.graph
        if not graph.has_node(entity_name):
            return {"entity": entity_name, "degree": 0, "neighbors": [], "engine": "networkx"}

        neighbors_list: list[dict[str, Any]] = []
        for nbr in list(graph.successors(entity_name))[:limit]:
            data = graph.get_edge_data(entity_name, nbr) or {}
            neighbors_list.append(
                {
                    "neighbor": nbr,
                    "predicate": data.get("predicate", "related_to"),
                    "confidence": data.get("confidence", 0.85),
                    "direction": "outgoing",
                }
            )
        remaining = max(0, limit - len(neighbors_list))
        for nbr in list(graph.predecessors(entity_name))[:remaining]:
            data = graph.get_edge_data(nbr, entity_name) or {}
            neighbors_list.append(
                {
                    "neighbor": nbr,
                    "predicate": data.get("predicate", "related_to"),
                    "confidence": data.get("confidence", 0.85),
                    "direction": "incoming",
                }
            )
        return {
            "entity": entity_name,
            "degree": int(graph.degree(entity_name)),
            "neighbors": neighbors_list,
            "engine": "networkx",
        }


graph_analytics_engine = GraphAnalyticsEngine()
