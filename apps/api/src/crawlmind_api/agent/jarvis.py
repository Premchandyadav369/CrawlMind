"""
J.A.R.V.I.S. Cognitive Orchestration Core for CrawlMind.
Plans and executes multi-step web intelligence workflows (SSRF audit, compliant crawling,
hybrid RAG search, Knowledge Graph analytics, scheduling, and grounded synthesis).
"""

import logging
import re
import time
import uuid
from typing import Any

import httpx

from crawlmind_api.agent.scheduler import research_scheduler
from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, validate_url_safety
from crawlmind_api.core.telemetry import metrics
from crawlmind_api.core.workspace import workspace_manager
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.crawler.legal import robots_cache
from crawlmind_api.graph.analytics import graph_analytics_engine
from crawlmind_api.graph.hydradb import HydraDBError, hydradb_client
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.hybrid_search import hybrid_search_engine
from crawlmind_api.rag.summarizer import extractive_summarizer, topic_clusterer
from crawlmind_api.rag.vector_store import vector_store

logger = logging.getLogger("crawlmind.jarvis")

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


class JarvisExecutionStep:
    def __init__(self, step: int, tool: str, status: str, duration_ms: float, detail: str):
        self.step = step
        self.tool = tool
        self.status = status
        self.duration_ms = round(duration_ms, 2)
        self.detail = detail

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "tool": self.tool,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
        }


class JarvisOrchestrator:
    """Autonomous multi-tool reasoning and command orchestrator."""

    def __init__(self) -> None:
        self.sessions: dict[str, dict[str, Any]] = {}

    def _get_session(self, session_id: str | None) -> tuple[str, dict[str, Any]]:
        sid = session_id or f"jarvis_{uuid.uuid4().hex[:8]}"
        if sid not in self.sessions:
            self.sessions[sid] = {
                "last_url": None,
                "last_topic": None,
                "history": [],
                "created_at": time.time(),
            }
        return sid, self.sessions[sid]

    def generate_briefing(self) -> dict[str, Any]:
        """Produces a real-time executive operational & security briefing."""
        pagerank = graph_analytics_engine.compute_pagerank()
        top_entities = sorted(pagerank.items(), key=lambda kv: kv[1], reverse=True)[:5]
        clusters = topic_clusterer.cluster_indexed_chunks()
        active_schedules = [
            j.to_dict() for j in research_scheduler.jobs.values() if j.status == "ACTIVE"
        ]

        failed_jobs = sum(1 for j in crawl_engine.jobs.values() if j.status == "FAILED")
        legal_skips = sum(j.pages_skipped_legal for j in crawl_engine.jobs.values())

        llm_mode = "local-deterministic"
        if settings.GEMINI_API_KEY:
            llm_mode = "gemini-enhanced"
        elif settings.OPENAI_API_KEY:
            llm_mode = "openai-enhanced"

        return {
            "status": "NOMINAL" if failed_jobs == 0 else "ATTENTION",
            "cognition_mode": llm_mode,
            "hydradb": {
                "enabled": hydradb_client.enabled,
                "graph_id": settings.HYDRADB_GRAPH_ID,
                "cell_id": settings.HYDRADB_CELL_ID,
                "url": settings.HYDRADB_URL,
            },
            "telemetry": {
                "pages_crawled": metrics.crawled_urls_total,
                "indexed_chunks": vector_store.count,
                "graph_nodes": knowledge_graph_store.graph.number_of_nodes(),
                "graph_edges": knowledge_graph_store.graph.number_of_edges(),
                "active_jobs": metrics.active_jobs_count,
                "legal_skips": legal_skips,
                "failed_jobs": failed_jobs,
                "tenants_count": len(workspace_manager.tenants),
                "active_schedules": len(active_schedules),
            },
            "top_entities": [{"entity": k, "pagerank": v} for k, v in top_entities],
            "topic_distribution": [{"topic": c["topic"], "count": c["count"]} for c in clusters],
            "recommendations": self._build_recommendations(legal_skips, failed_jobs),
        }

    @staticmethod
    def _build_recommendations(legal_skips: int, failed_jobs: int) -> list[str]:
        recs: list[str] = []
        if vector_store.count <= 2:
            recs.append(
                "Index is currently minimal; crawl a documentation URL to expand Hybrid RAG coverage."
            )
        if legal_skips > 0:
            recs.append(
                f"{legal_skips} URL(s) were skipped by robots.txt or noindex compliance controls."
            )
        if failed_jobs > 0:
            recs.append(
                f"{failed_jobs} crawl job(s) recorded failures; inspect telemetry logs for details."
            )
        if not recs:
            recs.append(
                "All subsystems nominal. SSRF boundaries, TLS verification, and PII redaction are enforced."
            )
        return recs

    async def _optional_llm_synthesis(self, prompt: str, context_lines: list[str]) -> str | None:
        """Uses configured Gemini or OpenAI API if a key is provided; otherwise returns None."""
        context_block = "\n".join(context_lines[:8])
        system_msg = (
            "You are J.A.R.V.I.S., the concise technical intelligence core of CrawlMind. "
            "Answer strictly using the observed tool output and indexed context provided. "
            "Never invent URLs, metrics, or facts."
        )
        user_msg = f"Command: {prompt}\n\nObserved Context:\n{context_block}"

        if settings.GEMINI_API_KEY:
            try:
                endpoint = (
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                    f"gemini-2.0-flash:generateContent?key={settings.GEMINI_API_KEY}"
                )
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        endpoint,
                        json={"contents": [{"parts": [{"text": f"{system_msg}\n\n{user_msg}"}]}]},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        candidates = data.get("candidates", [])
                        if candidates:
                            parts = candidates[0].get("content", {}).get("parts", [])
                            if parts and "text" in parts[0]:
                                return str(parts[0]["text"]).strip()
            except httpx.HTTPError as exc:
                logger.debug(f"Gemini fallback triggered: {exc}")

        if settings.OPENAI_API_KEY:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        "https://api.openai.com/v1/chat/completions",
                        headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                        json={
                            "model": "gpt-4o-mini",
                            "messages": [
                                {"role": "system", "content": system_msg},
                                {"role": "user", "content": user_msg},
                            ],
                            "temperature": 0.2,
                        },
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        choices = data.get("choices", [])
                        if choices:
                            return str(choices[0]["message"]["content"]).strip()
            except httpx.HTTPError as exc:
                logger.debug(f"OpenAI fallback triggered: {exc}")

        return None

    async def process_command(
        self, command: str, session_id: str | None = None, execute_actions: bool = True
    ) -> dict[str, Any]:
        sid, session = self._get_session(session_id)
        cleaned = command.strip()
        lower = cleaned.lower()
        trace: list[JarvisExecutionStep] = []
        citations: list[dict[str, Any]] = []
        context_lines: list[str] = []
        actions_taken: list[str] = []

        # Extract URL(s) or inherit from session context for follow-ups
        found_urls = URL_PATTERN.findall(cleaned)
        target_url = found_urls[0].rstrip(".,;)") if found_urls else session.get("last_url")
        if found_urls:
            session["last_url"] = target_url

        # 1. Determine Intent(s)
        wants_crawl = any(k in lower for k in ("crawl", "scrape", "fetch", "index")) and bool(
            found_urls or ("it" in lower and target_url)
        )
        wants_audit = any(k in lower for k in ("audit", "robots", "ssrf", "legal", "compliance"))
        wants_schedule = "schedule" in lower and bool(target_url)
        wants_graph_path = any(
            k in lower for k in ("path", "connect", "link between", "related to")
        )
        wants_hydradb = "hydradb" in lower
        wants_status = any(
            k in lower for k in ("status", "brief", "health", "metrics", "telemetry", "cluster")
        )

        # Step A: SSRF & Compliance Pre-Flight when URL-centric action is requested
        if (wants_crawl or wants_audit) and target_url:
            t0 = time.perf_counter()
            try:
                safe_url = validate_url_safety(target_url)
                robots_res = await robots_cache.is_allowed_async(safe_url)
                status_str = "PASSED" if robots_res.allowed else "BLOCKED"
                detail = f"SSRF cleared; robots.txt={status_str} ({robots_res.reason})"
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "ssrf_and_robots_audit",
                        status_str,
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(f"Compliance check for {safe_url}: {detail}")
                actions_taken.append(f"Audited {safe_url}")
            except SSRFValidationError as exc:
                detail = f"Blocked by SSRF Guard: {exc!s}"
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "ssrf_guard",
                        "BLOCKED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                reply = f"Blocked execution for '{target_url}'. {detail}."
                session["history"].append({"command": cleaned, "reply": reply})
                return {
                    "session_id": sid,
                    "intent": "SECURITY_BLOCK",
                    "reply": reply,
                    "trace": [s.to_dict() for s in trace],
                    "citations": [],
                    "actions_taken": ["Blocked unsafe URL"],
                }

        # Step B: Schedule creation
        if wants_schedule and target_url and execute_actions:
            t0 = time.perf_counter()
            hours_match = re.search(r"(\d+)\s*hour", lower)
            interval = float(hours_match.group(1)) if hours_match else 24.0
            job = research_scheduler.create_scheduled_job(
                name=f"Jarvis Monitor: {target_url[:40]}",
                target_url=target_url,
                interval_hours=interval,
                max_pages=20,
            )
            detail = f"Created schedule {job.job_id} running every {interval}h for {target_url}"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "research_scheduler",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    detail,
                )
            )
            context_lines.append(detail)
            actions_taken.append(f"Scheduled recurring crawl {job.job_id}")

        # Step C: Execute synchronous mini-crawl if explicitly asked
        if wants_crawl and target_url and execute_actions:
            t0 = time.perf_counter()
            job_id = await crawl_engine.start_job(
                seed_urls=[target_url], max_depth=1, max_pages=5, run_sync=True
            )
            job_obj = crawl_engine.get_job(job_id)
            if job_obj:
                detail = (
                    f"Job {job_id} {job_obj.status}: crawled {job_obj.pages_crawled} page(s), "
                    f"indexed {job_obj.chunks_indexed} chunk(s), extracted {job_obj.triples_extracted} triple(s)"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "crawl_and_index",
                        job_obj.status,
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Crawled and indexed {target_url} ({job_id})")

        # Step D: Graph Path & Centrality Analysis
        if wants_graph_path:
            t0 = time.perf_counter()
            nodes = list(knowledge_graph_store.graph.nodes())
            matched_nodes = sorted(
                (n for n in nodes if str(n).lower() in lower),
                key=lambda n: lower.find(str(n).lower()),
            )
            if len(matched_nodes) >= 2:
                path_res = graph_analytics_engine.find_entity_path(
                    matched_nodes[0], matched_nodes[1]
                )
                detail = f"Path {matched_nodes[0]} -> {matched_nodes[1]}: " + (
                    " -> ".join(path_res["path_nodes"])
                    if path_res.get("found")
                    else str(path_res.get("reason"))
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "graph_path_finder",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append("Computed Knowledge Graph path")
            else:
                ranks = graph_analytics_engine.compute_pagerank()
                top = sorted(ranks.items(), key=lambda kv: kv[1], reverse=True)[:4]
                detail = "Top PageRank entities: " + ", ".join(f"{k} ({v})" for k, v in top)
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "graph_pagerank",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)

        # Step D2: HydraDB Status / Sync
        if wants_hydradb:
            t0 = time.perf_counter()
            if "sync" in lower and hydradb_client.enabled and execute_actions:
                try:
                    synced = knowledge_graph_store.sync_to_hydradb()
                    detail = f"Synchronized {synced} triples to HydraDB ({settings.HYDRADB_GRAPH_ID}/{settings.HYDRADB_CELL_ID})"
                    status_flag = "COMPLETED"
                except (HydraDBError, httpx.HTTPError) as exc:
                    detail = f"HydraDB sync error: {exc!s}"
                    status_flag = "ERROR"
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "hydradb_sync",
                        status_flag,
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append("Synchronized graph to HydraDB")
            else:
                h_status = await hydradb_client.check_health_async()
                detail = (
                    f"HydraDB enabled={h_status['enabled']}, reachable={h_status['reachable']}, "
                    f"backend={h_status['backend']}, graph={h_status['graph_id']}/{h_status['cell_id']}"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "hydradb_health",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)

        # Step E: Status / Telemetry Briefing
        if wants_status:
            t0 = time.perf_counter()
            briefing = self.generate_briefing()
            tel = briefing["telemetry"]
            detail = (
                f"Status {briefing['status']}: {tel['pages_crawled']} pages crawled, "
                f"{tel['indexed_chunks']} chunks indexed, {tel['graph_nodes']} graph nodes, "
                f"{tel['active_jobs']} active jobs"
            )
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "cluster_telemetry",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    detail,
                )
            )
            context_lines.append(detail)

        # Step F: Hybrid RAG Search (always run when query contains semantic terms or no pure status command)
        search_query = URL_PATTERN.sub("", cleaned).strip()
        if not search_query and session.get("last_topic"):
            search_query = str(session["last_topic"])
        if search_query and (not wants_status or len(search_query.split()) > 2):
            session["last_topic"] = search_query
            t0 = time.perf_counter()
            hits = hybrid_search_engine.hybrid_search(query=search_query, top_k=4, alpha=0.5)
            for idx, h in enumerate(hits, 1):
                snippet = str(h.get("text", ""))[:200]
                citations.append(
                    {
                        "id": idx,
                        "title": h.get("title", "Untitled"),
                        "url": h.get("doc_url", ""),
                        "score": h.get("rrf_score", 0.0),
                        "snippet": snippet,
                    }
                )
                context_lines.append(f"[{idx}] {h.get('title')}: {snippet}")

            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "hybrid_rag_search",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    f"Retrieved {len(hits)} ranked document chunks via RRF",
                )
            )

        # Step G: Synthesis (Optional LLM if configured, else deterministic extractive synthesis)
        t0 = time.perf_counter()
        llm_reply = await self._optional_llm_synthesis(cleaned, context_lines)
        if llm_reply:
            reply = llm_reply
            synth_tool = "llm_grounded_synthesis"
        elif context_lines:
            if (
                citations
                and not wants_crawl
                and not wants_audit
                and not wants_status
                and not wants_graph_path
                and not wants_hydradb
            ):
                joined_snippets = " ".join(c["snippet"] for c in citations)
                summary = extractive_summarizer.summarize_text(joined_snippets, max_sentences=3)
                reply = f"{summary}\n\nSources inspected: {len(citations)} indexed chunk(s)."
            else:
                non_citation_lines = [line for line in context_lines if not line.startswith("[")]
                reply = (
                    " | ".join(non_citation_lines[:4])
                    if non_citation_lines
                    else " | ".join(context_lines[:4])
                )
            synth_tool = "extractive_synthesis"
        else:
            reply = (
                "Ready. Ask me to audit or crawl a public URL, query indexed knowledge, "
                "trace entity paths in the knowledge graph, or inspect cluster telemetry."
            )
            synth_tool = "command_router"

        trace.append(
            JarvisExecutionStep(
                len(trace) + 1,
                synth_tool,
                "COMPLETED",
                (time.perf_counter() - t0) * 1000,
                "Synthesized response",
            )
        )

        session["history"].append({"command": cleaned, "reply": reply})
        if len(session["history"]) > 30:
            session["history"] = session["history"][-30:]

        return {
            "session_id": sid,
            "intent": (
                "CRAWL_AND_INDEX"
                if wants_crawl
                else "LEGAL_AUDIT"
                if wants_audit
                else "GRAPH_ANALYTICS"
                if wants_graph_path
                else "HYDRADB_ENGINE"
                if wants_hydradb
                else "SYSTEM_BRIEFING"
                if wants_status
                else "RAG_INTELLIGENCE"
            ),
            "reply": reply,
            "trace": [s.to_dict() for s in trace],
            "citations": citations,
            "actions_taken": actions_taken,
        }


jarvis_orchestrator = JarvisOrchestrator()
