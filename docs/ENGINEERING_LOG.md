# CrawlMind Engineering Changelog

## v1.1.0 — Enterprise Hardening & J.A.R.V.I.S. Intelligence Core
- **J.A.R.V.I.S. Cognitive Orchestrator**: Multi-step command planning across SSRF audit, compliant crawling, Hybrid RAG retrieval, graph path tracing, and scheduling (`apps/api/src/crawlmind_api/agent/jarvis.py`), with optional Gemini/OpenAI grounded synthesis and `/jarvis` console UI.
- **Security Hardening**: IPv4/IPv6/mapped-IP SSRF guard, redirect-hop SSRF validation, TLS certificate verification, and fixed API-key redaction in `PIIDataMinimizer`.
- **Full Pipeline & Persistence**: Wired async `robots.txt` auditing, semantic chunking, deterministic `blake2b` embeddings, Knowledge Graph triple extraction, and SQLite persistence (`apps/api/src/crawlmind_api/core/storage.py`).
- **Zero-Scipy PageRank**: Implemented pure-Python power-iteration PageRank in `GraphAnalyticsEngine` for lean serverless and CI execution.
- **Enterprise Web Workspace**: Rebuilt Next.js 14 dashboard with live API wiring, WebSocket + HTTP polling telemetry fallback, accessible native `<dialog>` document inspector, and SVG Knowledge Graph topology.
