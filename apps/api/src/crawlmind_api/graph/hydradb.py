"""
HydraDB Client (https://github.com/hydra-db/hydradb).
Implements the HydraDB HTTP OpenCypher Query API, typed cell decoding,
two-phase idempotent batch writes, and native GraphBLAS shortest-path procedures.
"""

import hashlib
import logging
import re
from typing import Any

import httpx

from crawlmind_api.core.config import settings
from crawlmind_api.graph.extractor import EntityTriple

logger = logging.getLogger("crawlmind.hydradb")

HYDRADB_BATCH_LIMIT = 1000  # Admission control caps batches at 1024 items


class HydraDBError(Exception):
    """Raised when HydraDB rejects a query or returns a non-envelope failure."""


def sanitize_namespace(namespace: str | None) -> str:
    """Normalizes a tenant or detective case namespace into a HydraDB-safe identifier."""
    raw = (namespace or settings.HYDRADB_NAMESPACE or "default").strip()
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "-", raw).strip("-")
    return cleaned[:96] or "default"


def entity_vertex_id(entity_name: str) -> int:
    """Deterministically maps an entity label to a positive 56-bit HydraDB vertex_id."""
    digest = hashlib.blake2b(entity_name.strip().encode("utf-8"), digest_size=7).digest()
    vid = int.from_bytes(digest, "big")
    return vid if vid > 0 else 1


def decode_hydradb_cell(cell: Any) -> Any:
    """Decodes typed HydraDB response cells safely, including null cells without 'value'."""
    if not isinstance(cell, dict):
        return cell
    cell_type = cell.get("type")
    if cell_type == "null":
        return None
    if cell_type == "list":
        raw_items = cell.get("value") or []
        return [decode_hydradb_cell(item) for item in raw_items]
    return cell.get("value")


class HydraDBClient:
    """Client for HydraDB's OpenCypher HTTP Query API and GraphBLAS path procedures."""

    def __init__(self) -> None:
        self._last_reachable: bool | None = None

    @property
    def enabled(self) -> bool:
        return settings.HYDRADB_ENABLED

    def _query_url(self) -> str:
        base = settings.HYDRADB_URL.rstrip("/")
        return f"{base}/v1/graphs/{settings.HYDRADB_GRAPH_ID}/query"

    def _headers(self, namespace: str | None = None) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {settings.HYDRADB_TOKEN}",
            "X-Graph-Namespace": sanitize_namespace(namespace),
            "Content-Type": "application/json",
        }

    def _run_sync_with_optional_ns(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
        namespace: str | None = None,
    ) -> dict[str, Any]:
        if namespace is None:
            return self.execute_sync(query, parameters)
        return self.execute_sync(query, parameters, namespace=namespace)

    def _parse_response(self, response: httpx.Response) -> dict[str, Any]:
        if response.status_code == 422:
            raise HydraDBError(f"HydraDB rejected request payload (422): {response.text}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise HydraDBError(
                f"HydraDB non-JSON response ({response.status_code}): {response.text}"
            ) from exc

        if not isinstance(payload, dict):
            raise HydraDBError(f"Unexpected HydraDB response envelope: {payload!r}")
        if "error" in payload:
            err = payload["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise HydraDBError(f"HydraDB query error: {msg}")
        if "rows" not in payload:
            raise HydraDBError(f"HydraDB response missing 'rows': {payload!r}")

        columns: list[str] = payload.get("columns", [])
        decoded_rows: list[dict[str, Any]] = []
        for row in payload.get("rows", []):
            decoded_cells = [decode_hydradb_cell(c) for c in row]
            if columns:
                decoded_rows.append(dict(zip(columns, decoded_cells)))
            else:
                decoded_rows.append({"values": decoded_cells})

        return {
            "query_id": payload.get("query_id"),
            "columns": columns,
            "rows": decoded_rows,
            "read_epoch": payload.get("read_epoch"),
            "bookmark": payload.get("bookmark"),
        }

    def execute_sync(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
        namespace: str | None = None,
        query_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "cell_id": settings.HYDRADB_CELL_ID,
            "query": query,
        }
        if parameters is not None:
            body["parameters"] = parameters
        if query_id is not None:
            body["query_id"] = query_id

        with httpx.Client(timeout=settings.HYDRADB_TIMEOUT_SECONDS) as client:
            resp = client.post(
                self._query_url(), headers=self._headers(namespace), json=body
            )
        return self._parse_response(resp)

    async def execute_async(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
        namespace: str | None = None,
        query_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "cell_id": settings.HYDRADB_CELL_ID,
            "query": query,
        }
        if parameters is not None:
            body["parameters"] = parameters
        if query_id is not None:
            body["query_id"] = query_id

        async with httpx.AsyncClient(timeout=settings.HYDRADB_TIMEOUT_SECONDS) as client:
            resp = await client.post(
                self._query_url(), headers=self._headers(namespace), json=body
            )
        return self._parse_response(resp)

    async def check_health_async(self) -> dict[str, Any]:
        """Probes HydraDB query /healthz and admin /readyz endpoints."""
        if not self.enabled:
            return {
                "enabled": False,
                "reachable": False,
                "backend": "local-networkx-sqlite",
                "url": settings.HYDRADB_URL,
                "graph_id": settings.HYDRADB_GRAPH_ID,
                "cell_id": settings.HYDRADB_CELL_ID,
            }

        query_ok = False
        ready_ok = False
        base = settings.HYDRADB_URL.rstrip("/")
        admin = settings.HYDRADB_ADMIN_URL.rstrip("/")

        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r1 = await client.get(f"{base}/healthz")
                query_ok = r1.status_code == 200
                try:
                    r2 = await client.get(f"{admin}/readyz")
                    ready_ok = r2.status_code == 200
                except httpx.HTTPError:
                    ready_ok = query_ok
        except httpx.HTTPError:
            query_ok = False
            ready_ok = False

        reachable = query_ok and ready_ok
        self._last_reachable = reachable
        return {
            "enabled": True,
            "reachable": reachable,
            "query_healthy": query_ok,
            "admin_ready": ready_ok,
            "backend": "hydradb-opencypher" if reachable else "local-networkx-fallback",
            "url": settings.HYDRADB_URL,
            "bolt_uri": settings.HYDRADB_BOLT_URI,
            "namespace": settings.HYDRADB_NAMESPACE,
            "graph_id": settings.HYDRADB_GRAPH_ID,
            "cell_id": settings.HYDRADB_CELL_ID,
        }

    def upsert_triples_sync(
        self,
        triples: list[EntityTriple],
        namespace: str | None = None,
        case_id: str = "",
    ) -> int:
        """
        Two-phase idempotent write to HydraDB:
        1. UNWIND MERGE labeled node records (chunked <= 1000) so labels & properties exist first.
        2. Idempotent MERGE edges carrying predicate, confidence & provenance (or bulk UNWIND CREATE > 100).
        """
        if not self.enabled or not triples:
            return 0

        # Deduplicate node records
        nodes_by_id: dict[int, dict[str, Any]] = {}
        for t in triples:
            sid = entity_vertex_id(t.subject)
            oid = entity_vertex_id(t.object_)
            nodes_by_id[sid] = {"id": sid, "name": t.subject, "kind": "Entity"}
            nodes_by_id[oid] = {"id": oid, "name": t.object_, "kind": "Concept"}

        node_rows = list(nodes_by_id.values())
        node_cypher = (
            "UNWIND $rows AS row "
            "MERGE (n {id: row.id}) "
            "SET n:KnowledgeEntity, n.name = row.name, n.kind = row.kind"
        )
        for i in range(0, len(node_rows), HYDRADB_BATCH_LIMIT):
            self._run_sync_with_optional_ns(
                node_cypher,
                {"rows": node_rows[i : i + HYDRADB_BATCH_LIMIT]},
                namespace=namespace,
            )

        if len(triples) <= 100:
            edge_cypher = (
                "MERGE (a:KnowledgeEntity {id: $src})-[:LINKED_TO {predicate: $predicate, "
                "confidence: $confidence, source_url: $source_url, case_id: $case_id}]"
                "->(b:KnowledgeEntity {id: $dst})"
            )
            for t in triples:
                self._run_sync_with_optional_ns(
                    edge_cypher,
                    {
                        "src": entity_vertex_id(t.subject),
                        "dst": entity_vertex_id(t.object_),
                        "predicate": t.predicate,
                        "confidence": float(t.confidence),
                        "source_url": t.source_url or "",
                        "case_id": t.case_id or case_id,
                    },
                    namespace=namespace,
                )
        else:
            edge_rows = [
                {"src": entity_vertex_id(t.subject), "dst": entity_vertex_id(t.object_)}
                for t in triples
            ]
            bulk_edge_cypher = (
                "UNWIND $rows AS row CREATE (a {id: row.src})-[:LINKED_TO]->(b {id: row.dst})"
            )
            for i in range(0, len(edge_rows), HYDRADB_BATCH_LIMIT):
                self._run_sync_with_optional_ns(
                    bulk_edge_cypher,
                    {"rows": edge_rows[i : i + HYDRADB_BATCH_LIMIT]},
                    namespace=namespace,
                )

        return len(triples)

    def fetch_triples_sync(
        self, limit: int = 1000, namespace: str | None = None
    ) -> list[EntityTriple]:
        """Reads labeled KnowledgeEntity relations from HydraDB."""
        if not self.enabled:
            return []

        cypher = (
            "MATCH (a:KnowledgeEntity)-[r:LINKED_TO]->(b:KnowledgeEntity) "
            "RETURN a.name AS source, r.predicate AS predicate, "
            "r.confidence AS confidence, r.source_url AS source_url, "
            "r.case_id AS case_id, b.name AS target LIMIT $limit"
        )
        res = self._run_sync_with_optional_ns(cypher, {"limit": limit}, namespace=namespace)
        triples: list[EntityTriple] = []
        for row in res["rows"]:
            src = row.get("source")
            tgt = row.get("target")
            if isinstance(src, str) and isinstance(tgt, str):
                pred = row.get("predicate") or "related_to"
                conf = row.get("confidence")
                triples.append(
                    EntityTriple(
                        subject=src,
                        predicate=str(pred),
                        object_=tgt,
                        confidence=float(conf) if conf is not None else 0.85,
                        source_url=str(row.get("source_url") or ""),
                        case_id=str(row.get("case_id") or ""),
                    )
                )
        return triples

    def shortest_path_sync(
        self, source_entity: str, target_entity: str, namespace: str | None = None
    ) -> dict[str, Any] | None:
        """Executes HydraDB's GraphBLAS algo.SPpaths procedure between two entities."""
        if not self.enabled:
            return None

        src_id = entity_vertex_id(source_entity)
        dst_id = entity_vertex_id(target_entity)
        cypher = (
            "CALL algo.SPpaths({"
            "sourceNode: $src, targetNode: $dst, relTypes: ['LINKED_TO'], "
            "relDirection: 'both', maxLen: 6, pathCount: 1"
            "}) YIELD path RETURN path"
        )
        res = self._run_sync_with_optional_ns(
            cypher, {"src": src_id, "dst": dst_id}, namespace=namespace
        )
        if not res["rows"]:
            return {
                "found": False,
                "reason": f"No topological path connects '{source_entity}' to '{target_entity}' in HydraDB.",
                "path": [],
                "engine": "hydradb-graphblas",
            }

        path_cell = res["rows"][0].get("path")
        node_ids = self._extract_vertex_ids_from_path(path_cell)
        if not node_ids:
            node_ids = [src_id, dst_id]

        id_to_name = {src_id: source_entity, dst_id: target_entity}
        name_res = self._run_sync_with_optional_ns(
            "UNWIND $ids AS vid MATCH (n:KnowledgeEntity {id: vid}) RETURN n.id AS id, n.name AS name",
            {"ids": node_ids},
            namespace=namespace,
        )
        for row in name_res["rows"]:
            if row.get("id") is not None and row.get("name"):
                id_to_name[int(row["id"])] = str(row["name"])

        path_nodes = [id_to_name.get(vid, str(vid)) for vid in node_ids]
        edges = [
            {"from": path_nodes[i], "to": path_nodes[i + 1], "predicate": "LINKED_TO"}
            for i in range(len(path_nodes) - 1)
        ]
        return {
            "found": True,
            "source": source_entity,
            "target": target_entity,
            "path_length": max(0, len(path_nodes) - 1),
            "path_nodes": path_nodes,
            "path_edges": edges,
            "engine": "hydradb-graphblas",
        }

    def entity_neighbors_sync(
        self, entity_name: str, limit: int = 12, namespace: str | None = None
    ) -> list[dict[str, Any]]:
        """Fetches 1-hop neighborhood relations for an entity from HydraDB."""
        if not self.enabled:
            return []
        vid = entity_vertex_id(entity_name)
        cypher = (
            "MATCH (a:KnowledgeEntity {id: $vid})-[r:LINKED_TO]-(b:KnowledgeEntity) "
            "RETURN b.name AS neighbor, r.predicate AS predicate, r.confidence AS confidence, "
            "r.source_url AS source_url LIMIT $limit"
        )
        res = self._run_sync_with_optional_ns(
            cypher, {"vid": vid, "limit": limit}, namespace=namespace
        )
        neighbors: list[dict[str, Any]] = []
        for row in res["rows"]:
            name = row.get("neighbor")
            if isinstance(name, str) and name:
                neighbors.append(
                    {
                        "neighbor": name,
                        "predicate": str(row.get("predicate") or "related_to"),
                        "confidence": row.get("confidence"),
                        "source_url": row.get("source_url") or "",
                    }
                )
        return neighbors

    def search_entities_prefix_sync(
        self, prefix: str, limit: int = 10, namespace: str | None = None
    ) -> list[dict[str, Any]]:
        """Prefix lookup using HydraDB's supported WHERE ... STARTS WITH clause."""
        if not self.enabled or not prefix.strip():
            return []
        cypher = (
            "MATCH (n:KnowledgeEntity) WHERE n.name STARTS WITH $prefix "
            "RETURN n.id AS id, n.name AS name, n.kind AS kind LIMIT $limit"
        )
        res = self._run_sync_with_optional_ns(
            cypher, {"prefix": prefix.strip(), "limit": limit}, namespace=namespace
        )
        return [row for row in res["rows"] if isinstance(row.get("name"), str)]

    def entity_degree_sync(
        self, entity_name: str, namespace: str | None = None
    ) -> int | None:
        """Calls HydraDB native algo.degree procedure for vertex degree telemetry."""
        if not self.enabled:
            return None
        vid = entity_vertex_id(entity_name)
        cypher = (
            "CALL algo.degree({node: $vid, relTypes: ['LINKED_TO'], relDirection: 'both'}) "
            "YIELD degree RETURN degree"
        )
        res = self._run_sync_with_optional_ns(cypher, {"vid": vid}, namespace=namespace)
        if not res["rows"]:
            return None
        deg = res["rows"][0].get("degree")
        return int(deg) if isinstance(deg, (int, float)) else None

    @staticmethod
    def _extract_vertex_ids_from_path(path_val: Any) -> list[int]:
        """Extracts ordered integer vertex IDs from HydraDB path cell payloads."""
        if not isinstance(path_val, dict):
            return []
        nodes = path_val.get("nodes") or path_val.get("vertices") or []
        ids: list[int] = []
        for item in nodes:
            if isinstance(item, int):
                ids.append(item)
            elif isinstance(item, dict):
                vid = item.get("id") or item.get("value")
                if isinstance(vid, int):
                    ids.append(vid)
        return ids

    def clear_graph_sync(
        self, entity_names: list[str], namespace: str | None = None
    ) -> int:
        if not self.enabled or not entity_names:
            return 0
        rows = [{"id": entity_vertex_id(name)} for name in entity_names]
        cypher = "UNWIND $rows AS row MATCH (n {id: row.id}) DETACH DELETE n"
        for i in range(0, len(rows), HYDRADB_BATCH_LIMIT):
            self._run_sync_with_optional_ns(
                cypher,
                {"rows": rows[i : i + HYDRADB_BATCH_LIMIT]},
                namespace=namespace,
            )
        return len(rows)


hydradb_client = HydraDBClient()
