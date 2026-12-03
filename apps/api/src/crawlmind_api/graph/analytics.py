"""
Graph Analytics Engine: Pure-Python PageRank Centrality and Entity Path Finding.
"""

from typing import Any

import networkx as nx  # type: ignore[import-untyped]

from crawlmind_api.graph.store import knowledge_graph_store


class GraphAnalyticsEngine:
    """Enterprise Graph Analytics Subsystem (zero scipy dependency for lean serverless builds)."""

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
    def find_entity_path(source_entity: str, target_entity: str) -> dict[str, Any]:
        graph = knowledge_graph_store.graph
        if not graph.has_node(source_entity) or not graph.has_node(target_entity):
            return {
                "found": False,
                "reason": "One or both entities not found in Knowledge Graph.",
                "path": [],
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
            }
        except nx.NetworkXNoPath:
            return {
                "found": False,
                "reason": f"No topological path connects '{source_entity}' to '{target_entity}'.",
                "path": [],
            }


graph_analytics_engine = GraphAnalyticsEngine()
