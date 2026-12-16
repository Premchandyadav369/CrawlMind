"""
Lightweight SQLite Persistence Layer for CrawlMind.
Persists document chunks, knowledge graph triples, and crawl jobs across restarts
while degrading gracefully on read-only or ephemeral serverless filesystems.
"""

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from crawlmind_api.core.config import settings

logger = logging.getLogger("crawlmind.storage")


class PersistentStorage:
    """SQLite-backed state persistence for chunks, triples, and crawl jobs."""

    def __init__(self, db_path: str | None = None):
        self.db_path = self._resolve_db_path(db_path or settings.STORAGE_DB_PATH)
        self._init_schema()

    @staticmethod
    def _resolve_db_path(configured: str) -> str:
        if configured:
            return configured
        if os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
            return "/tmp/crawlmind.db"
        data_dir = Path("data")
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
            return str(data_dir / "crawlmind.db")
        except OSError:
            return ":memory:"

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS document_chunks (
                        chunk_id TEXT PRIMARY KEY,
                        doc_url TEXT NOT NULL,
                        title TEXT NOT NULL,
                        text TEXT NOT NULL,
                        start_char INTEGER NOT NULL,
                        end_char INTEGER NOT NULL,
                        chunk_index INTEGER NOT NULL,
                        vector_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS graph_triples (
                        subject TEXT NOT NULL,
                        predicate TEXT NOT NULL,
                        object TEXT NOT NULL,
                        confidence REAL NOT NULL,
                        PRIMARY KEY (subject, predicate, object)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS crawl_jobs (
                        job_id TEXT PRIMARY KEY,
                        status TEXT NOT NULL,
                        seed_urls_json TEXT NOT NULL,
                        max_depth INTEGER NOT NULL,
                        max_pages INTEGER NOT NULL,
                        pages_crawled INTEGER NOT NULL,
                        pages_failed INTEGER NOT NULL,
                        pages_skipped_legal INTEGER NOT NULL,
                        created_at REAL NOT NULL,
                        documents_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS detective_cases (
                        case_id TEXT PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS osint_sweeps (
                        sweep_id TEXT PRIMARY KEY,
                        target TEXT NOT NULL,
                        detected_type TEXT NOT NULL,
                        namespace TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scheduled_jobs (
                        job_id TEXT PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.warning(f"SQLite init degraded to ephemeral mode: {exc}")
            self.db_path = ":memory:"

    def save_chunk(self, chunk_dict: dict[str, Any], vector: list[float]) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO document_chunks
                    (chunk_id, doc_url, title, text, start_char, end_char, chunk_index, vector_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk_dict["chunk_id"],
                        chunk_dict["doc_url"],
                        chunk_dict["title"],
                        chunk_dict["text"],
                        chunk_dict["start_char"],
                        chunk_dict["end_char"],
                        chunk_dict["chunk_index"],
                        json.dumps(vector),
                    ),
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to persist chunk: {exc}")

    def load_chunks(self) -> list[tuple[dict[str, Any], list[float]]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT chunk_id, doc_url, title, text, start_char, end_char, chunk_index, vector_json FROM document_chunks"
                ).fetchall()
                results: list[tuple[dict[str, Any], list[float]]] = []
                for row in rows:
                    chunk_dict = {
                        "chunk_id": row["chunk_id"],
                        "doc_url": row["doc_url"],
                        "title": row["title"],
                        "text": row["text"],
                        "start_char": row["start_char"],
                        "end_char": row["end_char"],
                        "chunk_index": row["chunk_index"],
                    }
                    vec = json.loads(row["vector_json"])
                    results.append((chunk_dict, vec))
                return results
        except sqlite3.Error as exc:
            logger.debug(f"Failed to load persisted chunks: {exc}")
            return []

    def clear_chunks(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM document_chunks")
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to clear chunks: {exc}")

    def save_triple(self, subject: str, predicate: str, obj: str, confidence: float) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO graph_triples (subject, predicate, object, confidence)
                    VALUES (?, ?, ?, ?)
                    """,
                    (subject, predicate, obj, confidence),
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to persist triple: {exc}")

    def load_triples(self) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT subject, predicate, object, confidence FROM graph_triples"
                ).fetchall()
                return [
                    {
                        "subject": row["subject"],
                        "predicate": row["predicate"],
                        "object": row["object"],
                        "confidence": row["confidence"],
                    }
                    for row in rows
                ]
        except sqlite3.Error as exc:
            logger.debug(f"Failed to load triples: {exc}")
            return []

    def clear_triples(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM graph_triples")
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to clear triples: {exc}")

    def clear_jobs(self) -> None:
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM crawl_jobs")
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to clear crawl jobs: {exc}")

    def purge_all(self) -> None:
        """Removes all persisted chunks, triples, crawl jobs, cases, sweeps, and schedules."""
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM document_chunks")
                conn.execute("DELETE FROM graph_triples")
                conn.execute("DELETE FROM crawl_jobs")
                conn.execute("DELETE FROM detective_cases")
                conn.execute("DELETE FROM osint_sweeps")
                conn.execute("DELETE FROM scheduled_jobs")
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to purge database: {exc}")

    def save_case(self, case_id: str, payload: dict[str, Any], created_at: float) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO detective_cases (case_id, payload_json, created_at) VALUES (?, ?, ?)",
                    (case_id, json.dumps(payload), created_at),
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to persist detective case: {exc}")

    def load_cases(self) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM detective_cases ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
                return [json.loads(r["payload_json"]) for r in rows]
        except (sqlite3.Error, ValueError) as exc:
            logger.debug(f"Failed to load detective cases: {exc}")
            return []

    def delete_case(self, case_id: str) -> None:
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM detective_cases WHERE case_id = ?", (case_id,))
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to delete detective case: {exc}")

    def save_sweep(self, sweep: dict[str, Any]) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO osint_sweeps
                    (sweep_id, target, detected_type, namespace, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sweep["sweep_id"],
                        sweep["input"],
                        sweep["detected_type"],
                        sweep["hydradb_namespace"],
                        json.dumps(sweep),
                        float(sweep.get("created_at", 0.0)),
                    ),
                )
                conn.commit()
        except (sqlite3.Error, KeyError) as exc:
            logger.debug(f"Failed to persist OSINT sweep: {exc}")

    def load_sweeps(self, limit: int = 40) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM osint_sweeps ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [json.loads(r["payload_json"]) for r in rows]
        except (sqlite3.Error, ValueError) as exc:
            logger.debug(f"Failed to load OSINT sweeps: {exc}")
            return []

    def save_schedule(self, job_id: str, payload: dict[str, Any], created_at: float) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO scheduled_jobs (job_id, payload_json, created_at) VALUES (?, ?, ?)",
                    (job_id, json.dumps(payload), created_at),
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to persist schedule: {exc}")

    def load_schedules(self) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT payload_json FROM scheduled_jobs ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
                return [json.loads(r["payload_json"]) for r in rows]
        except (sqlite3.Error, ValueError) as exc:
            logger.debug(f"Failed to load schedules: {exc}")
            return []

    def delete_schedule(self, job_id: str) -> None:
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM scheduled_jobs WHERE job_id = ?", (job_id,))
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to delete schedule: {exc}")

    def save_job(self, job_dict: dict[str, Any]) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO crawl_jobs
                    (job_id, status, seed_urls_json, max_depth, max_pages, pages_crawled, pages_failed, pages_skipped_legal, created_at, documents_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job_dict["job_id"],
                        job_dict["status"],
                        json.dumps(job_dict["seed_urls"]),
                        job_dict["max_depth"],
                        job_dict["max_pages"],
                        job_dict["pages_crawled"],
                        job_dict["pages_failed"],
                        job_dict["pages_skipped_legal"],
                        job_dict["created_at"],
                        json.dumps(job_dict.get("crawled_documents", [])),
                    ),
                )
                conn.commit()
        except sqlite3.Error as exc:
            logger.debug(f"Failed to persist crawl job: {exc}")

    def load_jobs(self) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM crawl_jobs ORDER BY created_at DESC LIMIT 50"
                ).fetchall()
                jobs: list[dict[str, Any]] = []
                for row in rows:
                    jobs.append(
                        {
                            "job_id": row["job_id"],
                            "status": row["status"],
                            "seed_urls": json.loads(row["seed_urls_json"]),
                            "max_depth": row["max_depth"],
                            "max_pages": row["max_pages"],
                            "pages_crawled": row["pages_crawled"],
                            "pages_failed": row["pages_failed"],
                            "pages_skipped_legal": row["pages_skipped_legal"],
                            "created_at": row["created_at"],
                            "crawled_documents": json.loads(row["documents_json"]),
                        }
                    )
                return jobs
        except sqlite3.Error as exc:
            logger.debug(f"Failed to load crawl jobs: {exc}")
            return []


storage = PersistentStorage()
