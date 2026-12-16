"""
J.A.R.V.I.S. Cognitive Orchestration Core for SPYDER.
Plans and executes multi-step OSINT & web intelligence workflows (SSRF audit, compliant/unrestricted
crawling, IP/Domain/Email/Username/Crypto/Phone/CVE OSINT, HydraDB graph analytics, and synthesis).
"""

import json
import logging
import re
import time
import uuid
from typing import Any

import httpx

from crawlmind_api.agent.detective import detective_engine
from crawlmind_api.agent.identity_osint import (
    EMAIL_RE,
    run_identity_pivot,
    scan_email,
    scan_username,
)
from crawlmind_api.agent.osint_arsenal import search_arsenal
from crawlmind_api.agent.osint_correlator import correlate_osint_findings
from crawlmind_api.agent.osint_sweep import GITHUB_URL_RE, run_auto_target_sweep
from crawlmind_api.agent.osint_tools import (
    analyze_hash_or_cve,
    build_osint_dork_suite,
    inspect_crypto_address,
    inspect_phone_number,
    run_domain_recon,
    run_ip_intel,
)
from crawlmind_api.agent.scheduler import research_scheduler
from crawlmind_api.core.config import settings
from crawlmind_api.core.security import (
    SSRFValidationError,
    normalize_target_url,
    validate_url_safety,
)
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
BARE_DOMAIN_PATTERN = re.compile(
    r"(?<![@\w.])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|io|dev|ai|app|edu|gov|co|in|uk|de|xyz|info)\b",
    re.IGNORECASE,
)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HASH_PATTERN = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
ETH_WALLET_PATTERN = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_WALLET_PATTERN = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
PHONE_CMD_PATTERN = re.compile(r"(?:phone|number|call|sms)\s+(\+?[0-9][0-9\-\s()]{6,20})", re.IGNORECASE)
INLINE_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HANDLE_CMD_PATTERN = re.compile(
    r"(?:username|handle|user-scanner|user\s+scanner|profile\s+scan|pivot)\s+@?([A-Za-z0-9._-]{2,40})",
    re.IGNORECASE,
)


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
                "detective_cases": len(detective_engine.cases),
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
            "You are J.A.R.V.I.S., the concise technical intelligence core of SPYDER. "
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

    @staticmethod
    def _tool_declarations() -> list[dict[str, Any]]:
        return [
            {
                "name": "spyder_auto_sweep",
                "description": "Run unified multi-hop passive OSINT sweep across GitHub, domains, IPs, emails, phones, CVEs, or wallets and sync to HydraDB.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "Domain, URL, IP, email, @username, phone, wallet, or CVE"},
                        "max_hops": {"type": "integer", "description": "Pivot hops 1-3"},
                    },
                    "required": ["target"],
                },
            },
            {
                "name": "ip_intel",
                "description": "Inspect public IP or host for BGP/ASN, RDAP CIDR, Geo, PTR, Shodan InternetDB ports and CVEs.",
                "parameters": {
                    "type": "object",
                    "properties": {"target": {"type": "string"}},
                    "required": ["target"],
                },
            },
            {
                "name": "scan_username",
                "description": "Check username footprint across 16 developer, package & social platforms.",
                "parameters": {
                    "type": "object",
                    "properties": {"username": {"type": "string"}},
                    "required": ["username"],
                },
            },
            {
                "name": "scan_email",
                "description": "Check Holehe-style public registrations, PGP, Gravatar, and MX/SPF for an email.",
                "parameters": {
                    "type": "object",
                    "properties": {"email": {"type": "string"}},
                    "required": ["email"],
                },
            },
            {
                "name": "analyze_hash_cve",
                "description": "Analyze CVE severity or MalwareBazaar threat intelligence for a file hash.",
                "parameters": {
                    "type": "object",
                    "properties": {"indicator": {"type": "string"}},
                    "required": ["indicator"],
                },
            },
            {
                "name": "graph_neighbors",
                "description": "Inspect 1-hop neighbors of an entity in Knowledge Graph / HydraDB.",
                "parameters": {
                    "type": "object",
                    "properties": {"entity": {"type": "string"}},
                    "required": ["entity"],
                },
            },
            {
                "name": "list_watchlists",
                "description": "Return active OSINT watchlist targets and recent exposure diff alerts.",
                "parameters": {"type": "object", "properties": {}},
            },
        ]

    async def _execute_jarvis_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "spyder_auto_sweep":
            return await run_auto_target_sweep(
                str(args.get("target", "")),
                max_hops=int(args.get("max_hops", 2)),
                sync_to_graph=True,
            )
        if name == "ip_intel":
            return await run_ip_intel(str(args.get("target", "")))
        if name == "scan_username":
            return await scan_username(str(args.get("username", "")))
        if name == "scan_email":
            return await scan_email(str(args.get("email", "")))
        if name == "analyze_hash_cve":
            return await analyze_hash_or_cve(str(args.get("indicator", "")))
        if name == "graph_neighbors":
            return graph_analytics_engine.get_entity_neighbors(str(args.get("entity", "")), limit=10)
        if name == "list_watchlists":
            return {
                "jobs": [j.to_dict() for j in research_scheduler.jobs.values()],
                "alerts": research_scheduler.list_alerts(limit=10),
            }
        return {"error": f"Unknown tool '{name}'"}

    async def _run_llm_function_calling(
        self, prompt: str, trace: list[JarvisExecutionStep], actions_taken: list[str]
    ) -> str | None:
        """Runs native OpenAI/Gemini tool-calling loop when API keys are configured."""
        system_prompt = (
            "You are J.A.R.V.I.S., the autonomous OSINT & graph investigator inside SPYDER. "
            "Use the provided tools to investigate indicators passively and answer strictly from observed results."
        )
        decls = self._tool_declarations()

        if settings.OPENAI_API_KEY:
            try:
                tools = [{"type": "function", "function": d} for d in decls]
                messages: list[dict[str, Any]] = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ]
                async with httpx.AsyncClient(timeout=15.0) as client:
                    for _ in range(4):
                        r = await client.post(
                            "https://api.openai.com/v1/chat/completions",
                            headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                            json={"model": "gpt-4o-mini", "messages": messages, "tools": tools, "temperature": 0.1},
                        )
                        if r.status_code != 200:
                            break
                        msg = ((r.json().get("choices") or [{}])[0]).get("message") or {}
                        tool_calls = msg.get("tool_calls") or []
                        if not tool_calls:
                            content = msg.get("content")
                            return str(content).strip() if content else None
                        messages.append(msg)
                        for tc in tool_calls:
                            fn = (tc.get("function") or {}).get("name", "")
                            raw_args = (tc.get("function") or {}).get("arguments") or "{}"
                            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else {}
                            t0 = time.perf_counter()
                            try:
                                out = await self._execute_jarvis_tool(fn, parsed_args)
                                st = "COMPLETED"
                            except (SSRFValidationError, ValueError, httpx.HTTPError, OSError) as exc:
                                out = {"error": str(exc)}
                                st = "ERROR"
                            trace.append(
                                JarvisExecutionStep(len(trace) + 1, f"llm_tool:{fn}", st, (time.perf_counter() - t0) * 1000, json.dumps(parsed_args))
                            )
                            actions_taken.append(f"Executed {fn}")
                            messages.append(
                                {"role": "tool", "tool_call_id": tc.get("id", ""), "content": json.dumps(out)[:6000]}
                            )
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                logger.debug(f"OpenAI function-calling fallback: {exc}")

        if settings.GEMINI_API_KEY:
            try:
                endpoint = (
                    "https://generativelanguage.googleapis.com/v1beta/models/"
                    f"gemini-2.0-flash:generateContent?key={settings.GEMINI_API_KEY}"
                )
                contents: list[dict[str, Any]] = [
                    {"role": "user", "parts": [{"text": f"{system_prompt}\n\nRequest: {prompt}"}]}
                ]
                async with httpx.AsyncClient(timeout=15.0) as client:
                    for _ in range(4):
                        r = await client.post(
                            endpoint,
                            json={"contents": contents, "tools": [{"functionDeclarations": decls}]},
                        )
                        if r.status_code != 200:
                            break
                        cand = (r.json().get("candidates") or [{}])[0]
                        parts = (cand.get("content") or {}).get("parts") or []
                        fn_calls = [p["functionCall"] for p in parts if isinstance(p, dict) and "functionCall" in p]
                        if not fn_calls:
                            texts = [str(p["text"]) for p in parts if isinstance(p, dict) and "text" in p]
                            return "\n".join(texts).strip() if texts else None
                        contents.append({"role": "model", "parts": parts})
                        resp_parts: list[dict[str, Any]] = []
                        for fc in fn_calls:
                            fn = str(fc.get("name", ""))
                            parsed_args = dict(fc.get("args") or {})
                            t0 = time.perf_counter()
                            try:
                                out = await self._execute_jarvis_tool(fn, parsed_args)
                                st = "COMPLETED"
                            except (SSRFValidationError, ValueError, httpx.HTTPError, OSError) as exc:
                                out = {"error": str(exc)}
                                st = "ERROR"
                            trace.append(
                                JarvisExecutionStep(len(trace) + 1, f"llm_tool:{fn}", st, (time.perf_counter() - t0) * 1000, json.dumps(parsed_args))
                            )
                            actions_taken.append(f"Executed {fn}")
                            resp_parts.append(
                                {"functionResponse": {"name": fn, "response": {"result": out}}}
                            )
                        contents.append({"role": "user", "parts": resp_parts})
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                logger.debug(f"Gemini function-calling fallback: {exc}")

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

        if execute_actions and (settings.OPENAI_API_KEY or settings.GEMINI_API_KEY) and not lower.startswith(("cypher:", "gql:")):
            fc_reply = await self._run_llm_function_calling(cleaned, trace, actions_taken)
            if fc_reply:
                session["history"].append({"command": cleaned, "reply": fc_reply})
                return {
                    "session_id": sid,
                    "intent": "LLM_AUTONOMOUS_AGENT",
                    "reply": fc_reply,
                    "trace": [s.to_dict() for s in trace],
                    "citations": citations,
                    "actions_taken": actions_taken,
                }

        # Extract URL(s) or bare domains or inherit from session context for follow-ups
        found_urls = URL_PATTERN.findall(cleaned)
        if not found_urls:
            bare_domains = BARE_DOMAIN_PATTERN.findall(cleaned)
            if bare_domains and not INLINE_EMAIL_PATTERN.search(cleaned):
                found_urls = [normalize_target_url(bare_domains[0])]
        target_url = found_urls[0].rstrip(".,;)") if found_urls else session.get("last_url")
        if found_urls:
            session["last_url"] = target_url

        # 1. Determine Intent(s)
        cypher_match = re.match(r"^(?:cypher|gql)\s*:\s*(.+)$", cleaned, re.IGNORECASE | re.DOTALL)
        found_emails = INLINE_EMAIL_PATTERN.findall(cleaned)
        target_email = found_emails[0] if found_emails and EMAIL_RE.match(found_emails[0]) else None
        handle_match = HANDLE_CMD_PATTERN.search(cleaned)
        target_handle = handle_match.group(1) if handle_match else None
        ip_match = IP_PATTERN.search(cleaned)
        target_ip = ip_match.group(0) if ip_match and not found_urls else None
        cve_match = CVE_PATTERN.search(cleaned)
        hash_match = HASH_PATTERN.search(cleaned)
        target_hash_or_cve = cve_match.group(0) if cve_match else (hash_match.group(0) if hash_match else None)
        eth_match = ETH_WALLET_PATTERN.search(cleaned)
        btc_match = BTC_WALLET_PATTERN.search(cleaned)
        target_crypto = eth_match.group(0) if eth_match else (btc_match.group(0) if btc_match else None)
        phone_match = PHONE_CMD_PATTERN.search(cleaned)
        target_phone = phone_match.group(1).strip() if phone_match else None

        wants_cypher = bool(cypher_match)
        github_url_match = None
        for u in found_urls:
            ghm = GITHUB_URL_RE.match(u)
            if ghm:
                github_url_match = u
                break
        wants_sweep = bool(
            github_url_match
            or (
                any(k in lower for k in ("sweep", "full osint", "profile", "target check", "check about"))
                and (found_urls or target_email or target_handle or target_ip or target_hash_or_cve)
            )
        )
        wants_arsenal = any(k in lower for k in ("arsenal", "osint tool", "osint catalog", "recommend tool"))
        wants_ip_scan = bool(target_ip and any(k in lower for k in ("ip", "recon", "scan", "check", "ports", "shodan", "rdap", "inspect", "asn")))
        wants_hash_cve = bool(target_hash_or_cve)
        wants_crypto_scan = bool(target_crypto)
        wants_phone_scan = bool(target_phone)
        wants_dork = bool("dork" in lower and (target_url or target_email))
        wants_identity_pivot = bool(("pivot" in lower) and (target_email or target_handle))
        wants_email_scan = bool(
            target_email
            and any(k in lower for k in ("email", "holehe", "scan", "check", "footprint", "account", "lookup"))
            and not wants_identity_pivot
        )
        wants_username_scan = bool(
            target_handle
            and any(k in lower for k in ("username", "handle", "user-scanner", "user scanner", "profile scan"))
            and not wants_identity_pivot
            and not wants_email_scan
        )
        wants_detective = bool(
            any(k in lower for k in ("investigate", "detective", "dossier", "case on"))
            and target_url
        )
        wants_recon = bool(
            any(
                k in lower
                for k in (
                    "recon",
                    "osint",
                    "tls",
                    "ssl",
                    "dns",
                    "headers",
                    "attack surface",
                    "hidden routes",
                    "subdomain",
                    "crt.sh",
                    "cve",
                    "ports",
                    "internetdb",
                    "rdap",
                    "whois",
                    "wayback",
                    "security.txt",
                    "spf",
                    "dmarc",
                )
            )
            and target_url
        )
        wants_unrestricted = any(
            k in lower for k in ("unrestricted", "non-compliant", "non compliance", "bypass robots", "no-robots")
        )
        wants_crawl = (
            any(k in lower for k in ("crawl", "scrape", "fetch", "index", "deep scan"))
            and bool(found_urls or ("it" in lower and target_url))
            and not wants_detective
        )
        wants_audit = any(k in lower for k in ("audit", "robots", "ssrf", "legal", "compliance"))
        wants_schedule = "schedule" in lower and bool(target_url)
        wants_neighbors = any(
            k in lower for k in ("neighbors of", "connections of", "connected to", "around ")
        )
        wants_graph_path = any(
            k in lower for k in ("path", "connect", "link between", "related to")
        )
        wants_hydradb = "hydradb" in lower or wants_cypher
        wants_status = any(
            k in lower for k in ("status", "brief", "health", "metrics", "telemetry", "cluster")
        )

        # Step A0: Unified Auto-OSINT Target Sweep (handles GitHub profiles, full URLs, handles, IPs)
        if wants_sweep and execute_actions:
            sweep_target = github_url_match or target_email or target_handle or target_ip or target_hash_or_cve or target_url or ""
            if sweep_target:
                t0 = time.perf_counter()
                try:
                    sw = await run_auto_target_sweep(sweep_target, sync_to_graph=True)
                    secs = sw.get("sections") or {}
                    summary_bits = [f"Auto-OSINT Sweep [{sw['detected_type']}] on '{sw['normalized_target']}'"]
                    if secs.get("github_dossier"):
                        gd = secs["github_dossier"]
                        summary_bits.append(
                            f"GitHub={gd.get('name') or gd.get('login')} ({gd.get('public_repos')} repos, {gd.get('followers')} followers, site={gd.get('blog') or 'none'})"
                        )
                    if secs.get("username_scan"):
                        us = secs["username_scan"]
                        summary_bits.append(
                            f"Profiles={[p['site'] for p in (us.get('found_profiles') or [])]}"
                        )
                    if secs.get("linked_domain_recon") or secs.get("domain_recon"):
                        dr = secs.get("linked_domain_recon") or secs.get("domain_recon") or {}
                        summary_bits.append(
                            f"Domain={dr.get('domain')} Grade={(dr.get('security_posture') or {}).get('grade')} Subdomains={len(dr.get('ct_subdomains') or [])}"
                        )
                    summary_bits.append(f"Graph synced={sw.get('graph_triples_synced', 0)} triples -> {sw.get('hydradb_namespace')}")
                    detail = " | ".join(summary_bits)
                    trace.append(
                        JarvisExecutionStep(
                            len(trace) + 1, "spyder_auto_sweep", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                        )
                    )
                    context_lines.append(detail)
                    actions_taken.append(f"Executed full OSINT sweep on {sw['normalized_target']}")
                except SSRFValidationError as exc:
                    trace.append(
                        JarvisExecutionStep(
                            len(trace) + 1, "spyder_auto_sweep", "BLOCKED", (time.perf_counter() - t0) * 1000, str(exc)
                        )
                    )
                    context_lines.append(f"SSRF Guard blocked target: {exc!s}")

        # Step A: SSRF & Compliance Pre-Flight when URL-centric action is requested
        if (wants_crawl or wants_audit or wants_recon or wants_detective) and target_url:
            t0 = time.perf_counter()
            try:
                safe_url = validate_url_safety(target_url)
                if wants_unrestricted or wants_detective:
                    detail = "SSRF cleared; robots.txt bypassed (Unrestricted/Detective demonstration mode)"
                    status_str = "BYPASSED"
                else:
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

        # Step A2: Passive OSINT Recon Tool (DNS, TLS cert, robots disallowed routes, header grade)
        if wants_recon and target_url and execute_actions:
            t0 = time.perf_counter()
            try:
                recon = await run_domain_recon(target_url)
                sec = recon.get("security_posture") or {}
                dns_tls = recon.get("dns_tls") or {}
                disallowed = (recon.get("robots_intelligence") or {}).get("disallowed_paths", [])
                ct_subs = recon.get("ct_subdomains") or []
                idb = recon.get("shodan_internetdb") or []
                wayback = recon.get("wayback_snapshots") or []
                rdap = recon.get("rdap") or {}
                open_ports = [p for row in idb for p in (row.get("ports") or [])]
                cves = [v for row in idb for v in (row.get("vulns") or [])]
                corrs = correlate_osint_findings(recon_reports=[recon])
                high_risks = [c["headline"] for c in corrs if c.get("risk") in ("HIGH", "MEDIUM")]
                detail = (
                    f"OSINT recon for {recon.get('domain')}: IPs={dns_tls.get('ips') or []}, "
                    f"subdomains={len(ct_subs)}, ports={open_ports[:8]}, cves={len(cves)}, "
                    f"registrar={rdap.get('registrar') or 'N/A'}, wayback={len(wayback)}, "
                    f"grade={sec.get('grade', 'N/A')}, robots_disallowed={len(disallowed)}"
                )
                if high_risks:
                    detail += f" | Correlations: {'; '.join(high_risks[:2])}"
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "osint_domain_recon",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Ran OSINT recon on {recon.get('domain')}")
            except (SSRFValidationError, OSError, ValueError) as exc:
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "osint_domain_recon",
                        "ERROR",
                        (time.perf_counter() - t0) * 1000,
                        str(exc),
                    )
                )

        # Step A3: Launch Isolated Detective Case directly from J.A.R.V.I.S.
        if wants_detective and target_url and execute_actions:
            t0 = time.perf_counter()
            case = await detective_engine.start_case(
                title=f"JARVIS Case: {target_url[:48]}",
                target_urls=[target_url],
                notes=cleaned,
                follow_external_links=True,
                ignore_robots=True,
                run_recon=True,
                max_depth=2,
                max_pages=10,
                run_sync=True,
            )
            dossier = case.build_separated_dossier()
            b = dossier["buckets"]
            corrs = (b.get("osint") or {}).get("correlations") or []
            detail = (
                f"Case {case.case_id} ({case.hydradb_namespace}): "
                f"{len(b['domains']['items'])} domains, {len(b['entities']['unique_entities'])} entities, "
                f"{len(b['contacts']['emails'])} emails, {len(b['osint']['ioc_findings'])} IOCs, "
                f"{len(corrs)} correlated risk finding(s)"
            )
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "detective_case_launch",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    detail,
                )
            )
            context_lines.append(detail)
            actions_taken.append(f"Opened detective case {case.case_id}")

        # Step A4: Holehe / User-Scanner Email Footprint, Username Scan, Identity Pivot & OSINT Arsenal
        if wants_identity_pivot and execute_actions:
            t0 = time.perf_counter()
            seed_target = target_email or target_handle or ""
            try:
                piv = await run_identity_pivot(seed_target, sync_to_graph=True)
                prim = piv["primary"]
                found_label = (
                    f"{prim.get('registered_count', 0)} email hits"
                    if piv["seed_type"] == "email"
                    else f"{prim.get('found_count', 0)}/{prim.get('scanned_count', 0)} profiles"
                )
                detail = (
                    f"Identity pivot on '{seed_target}' ({piv['seed_type']}): {found_label}, "
                    f"{len(piv['secondary_pivots'])} secondary pivot(s), synced {piv['triples_added']} triples to HydraDB/Graph."
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "identity_pivot_osint",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Executed identity pivot for {seed_target}")
            except ValueError as exc:
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "identity_pivot_osint",
                        "ERROR",
                        (time.perf_counter() - t0) * 1000,
                        str(exc),
                    )
                )

        if wants_email_scan and target_email and execute_actions:
            t0 = time.perf_counter()
            try:
                escan = await scan_email(target_email)
                hits = [c["service"] for c in escan["checks"] if c.get("exists")]
                handles = [h["handle"] for h in (escan.get("pivots") or {}).get("handles", [])]
                detail = (
                    f"Email OSINT for '{target_email}' ({escan['mail_provider']}, disposable={escan['is_disposable']}): "
                    f"{escan['registered_count']} registered hit(s) ({', '.join(hits) or 'none public'}), "
                    f"pivot handles={handles}"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "holehe_email_osint",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Scanned email footprint for {target_email}")
            except ValueError as exc:
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "holehe_email_osint",
                        "ERROR",
                        (time.perf_counter() - t0) * 1000,
                        str(exc),
                    )
                )

        if wants_username_scan and target_handle and execute_actions:
            t0 = time.perf_counter()
            try:
                uscan = await scan_username(target_handle)
                sites = [p["site"] for p in uscan["found_profiles"]]
                detail = (
                    f"User-Scanner for '@{target_handle}': found {uscan['found_count']}/{uscan['scanned_count']} profiles "
                    f"({', '.join(sites[:8]) or 'none matched'})"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "user_scanner_osint",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Scanned username @{target_handle}")
            except ValueError as exc:
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "user_scanner_osint",
                        "ERROR",
                        (time.perf_counter() - t0) * 1000,
                        str(exc),
                    )
                )

        if wants_ip_scan and target_ip and execute_actions:
            t0 = time.perf_counter()
            try:
                ip_res = await run_ip_intel(target_ip)
                idb = ip_res.get("shodan_internetdb") or {}
                geo = ip_res.get("geo_asn") or {}
                detail = (
                    f"IP Recon {ip_res['ip']}: org={geo.get('org') or (ip_res.get('rdap') or {}).get('name') or 'unknown'}, "
                    f"country={geo.get('country') or (ip_res.get('rdap') or {}).get('country') or '?'}, "
                    f"ports={idb.get('ports') or []}, CVEs={len(idb.get('vulns') or [])}"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1, "ip_osint_recon", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Executed IP recon for {target_ip}")
            except SSRFValidationError as exc:
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1, "ip_osint_recon", "BLOCKED", (time.perf_counter() - t0) * 1000, str(exc)
                    )
                )
                context_lines.append(f"SSRF Guard blocked IP {target_ip}: {exc!s}")

        if wants_hash_cve and target_hash_or_cve and execute_actions:
            t0 = time.perf_counter()
            hc = await analyze_hash_or_cve(target_hash_or_cve)
            if hc.get("kind") == "cve":
                det = hc.get("details") or {}
                detail = f"{hc['indicator']}: CVSS={det.get('cvss') or 'N/A'}, summary={(det.get('summary') or 'Queried public CVE DB')[:180]}"
            else:
                ti = hc.get("threat_intel") or {}
                detail = f"Hash {hc['indicator'][:16]}...: algorithms={hc.get('possible_algorithms')}, MalwareBazaar={ti.get('query_status', 'checked')}"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1, "hash_cve_intel", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                )
            )
            context_lines.append(detail)
            actions_taken.append(f"Analyzed {hc['kind'].upper()} indicator")

        if wants_crypto_scan and target_crypto and execute_actions:
            t0 = time.perf_counter()
            cr = await inspect_crypto_address(target_crypto)
            detail = f"Crypto wallet {target_crypto[:14]}... ({cr['chain']}, valid={cr['valid_format']}): {cr['telemetry']}"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1, "crypto_wallet_osint", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                )
            )
            context_lines.append(detail)
            actions_taken.append("Inspected blockchain wallet")

        if wants_phone_scan and target_phone and execute_actions:
            t0 = time.perf_counter()
            ph = inspect_phone_number(target_phone)
            detail = f"Phone {ph.get('e164', target_phone)}: valid={ph.get('valid_length')}, region={ph.get('country_region')}"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1, "phone_osint_inspector", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                )
            )
            context_lines.append(detail)
            actions_taken.append("Analyzed phone indicator")

        if wants_dork and (target_url or target_email) and execute_actions:
            t0 = time.perf_counter()
            dk = build_osint_dork_suite(target_url or target_email or "")
            sample_q = dk["dork_groups"][0]["queries"][0]
            detail = f"Built {len(dk['dork_groups'])} OSINT dork categories for {dk['domain']} (e.g. {sample_q})"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1, "osint_dork_builder", "COMPLETED", (time.perf_counter() - t0) * 1000, detail
                )
            )
            context_lines.append(detail)
            actions_taken.append(f"Generated OSINT dorks for {dk['domain']}")

        if wants_arsenal:
            t0 = time.perf_counter()
            topic = re.sub(
                r"\b(arsenal|osint|tools?|recommend|for|show|search|find|in|the)\b",
                "",
                lower,
            ).strip()
            cat_res = search_arsenal(query=topic, limit=6)
            tool_names = [f"{t['name']} ({t['category']})" for t in cat_res["tools"]]
            detail = (
                f"OSINT Arsenal ({cat_res['total_catalog_tools']} tools): top matches "
                + (", ".join(tool_names) if tool_names else "no exact match")
            )
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "osint_arsenal_lookup",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    detail,
                )
            )
            context_lines.append(detail)
            actions_taken.append("Queried Awesome OSINT Arsenal catalog")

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

        # Step C: Execute synchronous mini-crawl (Compliance or Unrestricted demo mode)
        if wants_crawl and target_url and execute_actions:
            t0 = time.perf_counter()
            crawl_mode = "UNRESTRICTED" if wants_unrestricted else "COMPLIANCE"
            job_id = await crawl_engine.start_job(
                seed_urls=[target_url],
                max_depth=2 if wants_unrestricted else 1,
                max_pages=10 if wants_unrestricted else 5,
                run_sync=True,
                mode=crawl_mode,
                follow_external_links=wants_unrestricted,
                ignore_robots=wants_unrestricted,
            )
            job_obj = crawl_engine.get_job(job_id)
            if job_obj:
                detail = (
                    f"Job {job_id} [{job_obj.mode}] {job_obj.status}: crawled {job_obj.pages_crawled} page(s), "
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
                actions_taken.append(f"Crawled ({crawl_mode}) and indexed {target_url} ({job_id})")

        # Step D: Graph Path, Neighbor Expansion & Centrality Analysis
        if wants_neighbors:
            t0 = time.perf_counter()
            nodes = list(knowledge_graph_store.graph.nodes())
            matched_nodes = sorted(
                (n for n in nodes if str(n).lower() in lower),
                key=lambda n: lower.find(str(n).lower()),
            )
            if matched_nodes:
                nbr_res = graph_analytics_engine.get_entity_neighbors(matched_nodes[0], limit=8)
                nbr_summary = ", ".join(
                    f"{n['predicate']} -> {n['neighbor']}" for n in nbr_res["neighbors"][:6]
                )
                detail = (
                    f"Entity '{matched_nodes[0]}' (degree={nbr_res['degree']}, engine={nbr_res['engine']}): "
                    f"{nbr_summary or 'no edges recorded'}"
                )
                trace.append(
                    JarvisExecutionStep(
                        len(trace) + 1,
                        "graph_neighbor_expansion",
                        "COMPLETED",
                        (time.perf_counter() - t0) * 1000,
                        detail,
                    )
                )
                context_lines.append(detail)
                actions_taken.append(f"Expanded neighborhood for {matched_nodes[0]}")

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

        # Step D2: HydraDB Cypher / Status / Sync
        if wants_cypher and cypher_match and execute_actions:
            t0 = time.perf_counter()
            raw_cypher = cypher_match.group(1).strip()
            if not hydradb_client.enabled:
                detail = "HydraDB direct OpenCypher skipped: set HYDRADB_ENABLED=true to enable execution."
                status_flag = "SKIPPED"
            else:
                try:
                    qres = await hydradb_client.execute_async(raw_cypher)
                    detail = f"HydraDB returned {len(qres['rows'])} row(s): {qres['rows'][:5]}"
                    status_flag = "COMPLETED"
                except (HydraDBError, httpx.HTTPError) as exc:
                    detail = f"HydraDB query error: {exc!s}"
                    status_flag = "ERROR"
            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "hydradb_cypher_exec",
                    status_flag,
                    (time.perf_counter() - t0) * 1000,
                    detail,
                )
            )
            context_lines.append(detail)
        elif wants_hydradb:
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
            matched_entities: list[str] = []
            graph_nodes_lower = {
                str(n).lower(): str(n) for n in knowledge_graph_store.graph.nodes()
            }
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
                lower_chunk = f"{h.get('title', '')} {snippet}".lower()
                for n_low, n_orig in graph_nodes_lower.items():
                    if n_low in lower_chunk and n_orig not in matched_entities:
                        matched_entities.append(n_orig)
                        if len(matched_entities) >= 3:
                            break

            if matched_entities:
                graph_ctx_bits: list[str] = []
                for ent in matched_entities[:2]:
                    nbrs = graph_analytics_engine.get_entity_neighbors(ent, limit=3).get(
                        "neighbors", []
                    )
                    if nbrs:
                        links_txt = ", ".join(f"{x['predicate']} {x['neighbor']}" for x in nbrs)
                        graph_ctx_bits.append(f"{ent} ({links_txt})")
                if graph_ctx_bits:
                    context_lines.append("Graph context: " + "; ".join(graph_ctx_bits))

            trace.append(
                JarvisExecutionStep(
                    len(trace) + 1,
                    "hybrid_rag_search",
                    "COMPLETED",
                    (time.perf_counter() - t0) * 1000,
                    f"Retrieved {len(hits)} ranked document chunks via RRF (+ {len(matched_entities)} linked graph entities)",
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
                and not wants_detective
                and not wants_recon
                and not wants_sweep
                and not wants_identity_pivot
                and not wants_email_scan
                and not wants_username_scan
                and not wants_ip_scan
                and not wants_hash_cve
                and not wants_crypto_scan
                and not wants_phone_scan
                and not wants_dork
                and not wants_arsenal
                and not wants_audit
                and not wants_status
                and not wants_graph_path
                and not wants_neighbors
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
                "SPYDER J.A.R.V.I.S. ready. Ask me to run domain/IP/email/username/CVE/crypto/phone OSINT, "
                "open an unrestricted Detective investigation, query Hybrid RAG, trace HydraDB paths, or inspect telemetry."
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
                "OSINT_AUTO_SWEEP"
                if wants_sweep
                else "IDENTITY_PIVOT"
                if wants_identity_pivot
                else "EMAIL_OSINT"
                if wants_email_scan
                else "USERNAME_OSINT"
                if wants_username_scan
                else "IP_OSINT"
                if wants_ip_scan
                else "THREAT_HASH_CVE"
                if wants_hash_cve
                else "CRYPTO_OSINT"
                if wants_crypto_scan
                else "PHONE_OSINT"
                if wants_phone_scan
                else "OSINT_DORKS"
                if wants_dork
                else "OSINT_ARSENAL"
                if wants_arsenal
                else "DETECTIVE_INVESTIGATION"
                if wants_detective
                else "OSINT_RECON"
                if wants_recon
                else "UNRESTRICTED_CRAWL"
                if (wants_crawl and wants_unrestricted)
                else "CRAWL_AND_INDEX"
                if wants_crawl
                else "LEGAL_AUDIT"
                if wants_audit
                else "GRAPH_ANALYTICS"
                if (wants_graph_path or wants_neighbors)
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
