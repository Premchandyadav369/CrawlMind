# SPYDER Enterprise (formerly CrawlMind)

### OSINT Execution Studio, Dual-Mode Crawling, HydraDB Knowledge Graph, Hybrid RAG & J.A.R.V.I.S. Intelligence Platform

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Next.js](https://img.shields.io/badge/next.js-14.2%2B-black.svg)](https://nextjs.org/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![HydraDB](https://img.shields.io/badge/graph-HydraDB%20OpenCypher%20%2B%20GraphBLAS-3b82f6.svg)](https://github.com/hydra-db/hydradb)
[![Vercel Ready](https://img.shields.io/badge/deploy-vercel-000000.svg)](https://vercel.com)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**SPYDER** (formerly CrawlMind) is a full-stack OSINT & web intelligence platform with an **In-App OSINT Execution Studio** (running Domain/CT/RDAP/DoH, IP/Shodan/ASN, User-Scanner, Holehe Email, Phone E.164, Crypto Wallet, Hash/CVE, and Dork modules natively inside the app), **Detective Mode**, **HydraDB** Knowledge Graph, and **J.A.R.V.I.S.** autonomous AI investigator. It pairs a dual-mode asynchronous crawler (**Compliant Pilot Mode** & **Non-Compliance Demo Mode**) with zero-key passive infrastructure OSINT, cross-platform identity footprinting, SpiderFoot-inspired risk correlation, hybrid dense + BM25 search, and isolated per-case OpenCypher/GraphBLAS graphs stored in [HydraDB](https://github.com/hydra-db/hydradb).

---

## Table of Contents

1. [System Architecture & Flow Diagrams](#system-architecture--flow-diagrams)
2. [How We Integrated HydraDB](#how-we-integrated-hydradb)
3. [OSINT & Detective Studio Flow](#osint--detective-studio-flow)
4. [J.A.R.V.I.S. AI Investigator Flow](#jarvis-ai-investigator-flow)
5. [Crawl Modes & Legal Compliance](#crawl-modes--legal-compliance)
6. [Web Platform Pages](#web-platform-pages)
7. [Repository Structure](#repository-structure)
8. [Local Development & Docker Setup](#local-development--docker-setup)
9. [Deploying to Vercel](#deploying-to-vercel)
10. [Key REST & WebSocket Endpoints](#key-rest--websocket-endpoints)
11. [License](#license)

---

## System Architecture & Flow Diagrams

```mermaid
flowchart TD
    User["User or Analyst (Next.js Web App / API)"] --> Gateway["FastAPI API Gateway"]

    subgraph Crawler["Dual-Mode Crawler & Safety Layer"]
        Gateway --> SSRF["SSRF Guard (Blocks Private IPs & Metadata)"]
        SSRF --> Mode{"Crawl Mode"}
        Mode -->|"COMPLIANCE"| Legal["robots.txt, X-Robots-Tag, Delay & PII Redaction"]
        Mode -->|"UNRESTRICTED / DETECTIVE"| DemoCrawl["Bypass robots & noindex, Cross-Domain Pivot, 0s Delay"]
        Legal --> Fetcher["Async HTTP Fetcher"]
        DemoCrawl --> Fetcher
        Fetcher --> Parser["Multi-Format Parser (HTML, Tables, JSON-LD, IOCs, Assets)"]
    end

    subgraph Storage["RAG & Knowledge Graph Layer"]
        Parser --> Chunker["Semantic Chunker (500w / 50w overlap)"]
        Chunker --> RRF["Hybrid RAG (Dense Vectors + Sparse BM25 via RRF)"]
        Parser --> Triples["Entity Triple & Domain Relation Extractor"]
        Triples --> Hydra["HydraDB (OpenCypher + GraphBLAS + S3/SlateDB)"]
        Triples -.->|"Offline fallback"| NetworkX["Local NetworkX + SQLite Cache"]
    end

    subgraph Intelligence["OSINT Studio & J.A.R.V.I.S."]
        Gateway --> OSINT["Passive Infra, Identity Pivot & Risk Correlator"]
        OSINT --> Hydra
        Gateway --> Jarvis["J.A.R.V.I.S. Multi-Tool Orchestrator"]
        RRF --> Jarvis
        Hydra --> Jarvis
        OSINT --> Jarvis
    end

    Fetcher --> Telemetry["WebSocket & HTTP Telemetry Stream"]
    Telemetry --> User
```

---

## How We Integrated HydraDB

HydraDB (`hydra-db/hydradb`) is an object-store-native graph database built on SlateDB, OpenCypher, and SuiteSparse GraphBLAS. Because HydraDB uses distinct protocol semantics compared to standard Neo4j HTTP endpoints, CrawlMind implements a dedicated adapter in [hydradb.py](apps/api/src/crawlmind_api/graph/hydradb.py) wired into [store.py](apps/api/src/crawlmind_api/graph/store.py), [analytics.py](apps/api/src/crawlmind_api/graph/analytics.py), and [detective.py](apps/api/src/crawlmind_api/agent/detective.py).

### Architectural Integration Flow

```mermaid
flowchart LR
    CM["CrawlMind Extractors & Detective Cases"] --> VID["Deterministic 56-bit blake2b entity_vertex_id"]
    VID --> NS["Select Scope Header: X-Graph-Namespace"]
    NS -->|"Default Graph"| DefNS["namespace: default"]
    NS -->|"Isolated Case"| CaseNS["namespace: detective-case_id"]

    DefNS --> Write["Two-Phase OpenCypher HTTP Batch Write"]
    CaseNS --> Write

    Write --> P1["Phase 1: UNWIND MERGE Nodes (SET n:KnowledgeEntity)"]
    P1 --> P2["Phase 2: MERGE Edges with Provenance or UNWIND CREATE (>100 rows)"]
    P2 --> HydraNode["HydraDB graph-node (/v1/graphs/{graph_id}/query)"]

    HydraNode --> ReadPath["GraphBLAS Shortest Path (CALL algo.SPpaths)"]
    HydraNode --> ReadDeg["Vertex Degree (CALL algo.degree)"]
    HydraNode --> ReadPrefix["Prefix Search (WHERE n.name STARTS WITH)"]
    HydraNode --> CellDec["Typed Cell Decoder (handles null, vertex_id, list, 422)"]
```

### HydraDB Sequence & Resilience Model

```mermaid
sequenceDiagram
    participant App as CrawlMind API
    participant Adapter as HydraDBClient (hydradb.py)
    participant DB as HydraDB graph-node
    participant Local as NetworkX + SQLite Fallback

    App->>Adapter: upsert_triples_sync(triples, namespace="detective-case_abc")
    Adapter->>Adapter: Hash string entity names via blake2b -> uint64 id
    Adapter->>DB: POST /v1/graphs/{id}/query (UNWIND $rows MERGE nodes, <=1000/batch)
    DB-->>Adapter: Rows committed to SlateDB WAL
    Adapter->>DB: POST /v1/graphs/{id}/query (MERGE/CREATE LINKED_TO edges + source_url)
    DB-->>Adapter: Bookmark & read_epoch

    App->>Adapter: shortest_path_sync(source, target, namespace)
    alt HydraDB reachable
        Adapter->>DB: CALL algo.SPpaths(...) + UNWIND node name lookup
        DB-->>Adapter: Ordered path nodes & hops (hydradb-graphblas)
    else HydraDB disabled or unreachable
        Adapter-->>Local: Fallback automatically to NetworkX shortest_path & PageRank
        Local-->>App: Seamless graph result without downtime
    end
```

### Key Engineering Details Solved for HydraDB
1. **Deterministic Entity-to-Integer Addressing (`entity_vertex_id`)**: HydraDB nodes require non-negative integer `id` keys rather than raw string primary keys. CrawlMind hashes entity names deterministically via 56-bit `blake2b` into positive vertex IDs while persisting human-readable `n.name` and `n.kind` properties.
2. **Two-Phase Idempotent OpenCypher Batching (`upsert_triples_sync`)**:
   - **Phase 1**: Chunks up to `1000` nodes (`<= 1024` admission cap) via `UNWIND $rows AS row MERGE (n {id: row.id}) SET n:KnowledgeEntity, n.name = row.name, n.kind = row.kind`.
   - **Phase 2**: Uses idempotent single-statement `MERGE (a:KnowledgeEntity {id: $src})-[:LINKED_TO {predicate, confidence, source_url, case_id}]->(b:KnowledgeEntity {id: $dst})` up to 100 edges, or `UNWIND $rows AS row CREATE ...` for high-volume bulk ingestion.
3. **Per-Case Multi-Tenant Isolation via `X-Graph-Namespace`**: Every Detective Investigation Case (`case_id`) maps dynamically to an isolated HydraDB scope (`detective-<case_id>`), keeping cross-domain OSINT targets, leaked emails, CT subdomains, and CVE edges cleanly separated without deploying separate clusters.
4. **GraphBLAS & OpenCypher Read Primitives**:
   - `CALL algo.SPpaths(...)`: Shortest topological path connecting any two entities across up to 6 hops.
   - `CALL algo.degree(...)` + 1-hop `MATCH`: Live neighborhood degree and edge inspection on `/graph`.
   - `WHERE n.name STARTS WITH $prefix`: Prefix entity resolution compatible with HydraDB's OpenCypher dialect rules.
5. **Defensive Protocol Parsing**: Safely handles omitted `"value"` keys on `{"type": "null"}` cells, `"vertex_id"` scalar typing, JSON error envelopes, and bare text `422` validation rejections, with automatic fallback to local NetworkX + SQLite when offline.

---

## OSINT & Detective Studio Flow

CrawlMind combines passive infrastructure intelligence, identity scanning (inspired by *Holehe*, *User-Scanner*, and *Social-Analyzer*), automated *SpiderFoot*-style risk correlation, and the 753-tool *Awesome OSINT Arsenal* into one workflow:

```mermaid
flowchart LR
    Seed["Target Input: URL, Domain, Username, or Email"] --> Split{"OSINT Pipeline"}

    Split -->|"Domain / URL"| Infra["Passive Infra Recon (No API Keys)"]
    Infra --> CRT["crt.sh Certificate Transparency Subdomains"]
    Infra --> IDB["Shodan InternetDB (Open Ports & CVEs)"]
    Infra --> RDAP["RDAP Registrar & Creation Dates"]
    Infra --> DoH["Google DoH (MX, TXT, SPF, DMARC)"]
    Infra --> SecWB["security.txt, robots.txt Routes & Wayback CDX"]

    Split -->|"Username / Email"| Identity["Identity & Cross-Pivot Engine"]
    Identity --> UScan["16-Platform Username Scan + 0-100 Score & Handle Permutations"]
    Identity --> EScan["Email Checks (Gravatar, OpenPGP, GitHub, Keybase + Holehe Bridge)"]

    CRT --> Correlator["SpiderFoot-Style Risk Correlator (HIGH / MEDIUM / INFO)"]
    IDB --> Correlator
    DoH --> Correlator
    UScan --> Correlator
    EScan --> Correlator

    Correlator --> Arsenal["Awesome OSINT Arsenal Recommender (753 Tools)"]
    Correlator --> Dossier["Isolated Case Dossier (JSON / Markdown) & HydraDB Scope"]
```

---

## J.A.R.V.I.S. AI Investigator Flow

```mermaid
flowchart TD
    Cmd["Plain-English Command in /jarvis"] --> Router["Intent & Entity Extractor"]
    Router --> Security["SSRF Safety Check"]
    Security --> Dispatch{"Selected Tools"}

    Dispatch -->|"crawl / unrestricted"| CrawlTool["Compliant or Unrestricted Crawl + Index"]
    Dispatch -->|"recon / tls / rdap / cve"| ReconTool["Passive Infra Recon + Risk Correlations"]
    Dispatch -->|"username / email / pivot"| IdentityTool["Username, Holehe Email & Identity Pivot"]
    Dispatch -->|"investigate / dossier"| CaseTool["Open Isolated Detective Case + HydraDB Sync"]
    Dispatch -->|"path / neighbors / cypher"| GraphTool["HydraDB GraphBLAS Paths, Neighbors & Cypher"]
    Dispatch -->|"arsenal"| ArsenalTool["Search 753 OSINT Tools"]
    Dispatch -->|"always on semantic queries"| HybridRAG["Hybrid Vector + BM25 Search + 1-Hop Graph Context"]

    CrawlTool --> Synth["Grounded Synthesis (Gemini / OpenAI or Extractive) + Execution Trace"]
    ReconTool --> Synth
    IdentityTool --> Synth
    CaseTool --> Synth
    GraphTool --> Synth
    ArsenalTool --> Synth
    HybridRAG --> Synth
```

---

## Crawl Modes & Legal Compliance

| Mode | Purpose | `robots.txt` & `noindex` | Cross-Domain | Throttle Delay | PII Sanitization |
|---|---|---|---|---|---|
| **`COMPLIANCE`** | Production ethical web indexing | Enforced | Disabled by default | Adaptive token bucket | Enforced (`SSN`, cards, keys redacted) |
| **`UNRESTRICTED`** | Non-compliance demonstration & QA | Bypassed | Enabled | `0.0s` | Enforced by default (optional demo override) |
| **`DETECTIVE`** | Isolated OSINT case investigations | Configurable (default bypassed) | Enabled (bounded by `max_domains`) | `0.1s` | Configurable |

> **SSRF Safety Guard** stays active across all modes (unless `ALLOW_PRIVATE_IPS=true` is explicitly configured on the server), blocking loopback, private RFC 1918 subnets, and cloud metadata IPs even through HTTP redirects.

---

## Web Platform Pages

Every page in the Next.js console (`apps/web/app/`) includes plain-English titles, quick-start guidance, and clear explanations:

- **`/` (Overview)**: Quick-start guide, metrics, launch either **Compliant Pilot Crawler** or **Non-Compliance Demo Crawler**, and run a quick site rules check.
- **`/detective` (Detective Mode & OSINT Studio)**: Launch isolated investigations, inspect separated evidence buckets (`Evidence`, `Domains`, `Entities`, `Contacts`, `Assets & Data`, `Security`, `OSINT & HydraDB`), view **Automated Risk Correlations**, trigger **Identity & Cross-Pivot Scans** (`0–100%` scoring + handle permutations), sync per-case scopes to HydraDB, and browse the **753-tool Awesome OSINT Arsenal**.
- **`/jarvis` (J.A.R.V.I.S. AI Investigator)**: Conversational console with step-by-step execution traces across crawling, OSINT recon, identity pivots, HydraDB queries, and citations.
- **`/crawls` (Crawls & Live Activity Log)**: Real-time WebSocket / HTTP polling stream with mode badges and document inspection modals.
- **`/research` (Research Writer & Auto-Scheduler)**: Generate cited research briefings from crawled pages and manage recurring hourly crawl schedules.
- **`/search` (Smart Document Search)**: Hybrid RAG slider (`AI Meaning 0.0` to `Exact Words 1.0`), topic clusters, and one-click summarization.
- **`/graph` (Connections & Knowledge Graph)**: Visual SVG topology map, live HydraDB engine telemetry, shortest-path finder (`algo.SPpaths`), 1-hop neighbor explorer (`algo.degree`), PageRank scores, and manual triple ingestion.
- **`/settings` (API Keys, Safety & Team Workspaces)**: Browser `X-API-Key` storage, server safety posture view, and multi-tenant workspace provisioning.

---

## Repository Structure

```text
CrawlMind/
├── apps/
│   ├── api/
│   │   ├── src/crawlmind_api/
│   │   │   ├── agent/          # detective.py, jarvis.py, identity_osint.py, osint_tools.py, osint_correlator.py, osint_arsenal.py, scheduler.py
│   │   │   ├── core/           # config.py, security.py (SSRF & auth), storage.py (SQLite), telemetry.py, workspace.py
│   │   │   ├── crawler/        # engine.py, fetcher.py, frontier.py, legal.py, multiformat.py, parser.py
│   │   │   ├── graph/          # hydradb.py, store.py, analytics.py, extractor.py
│   │   │   ├── rag/            # chunker.py, embeddings.py, hybrid_search.py, summarizer.py, vector_store.py
│   │   │   ├── routers/        # crawl.py, detective.py, graph.py, jarvis.py, research.py, schedule.py, search.py, workspace.py, ws.py
│   │   │   └── main.py         # FastAPI app & lifespan startup
│   │   └── tests/              # 37 automated pytest suites covering crawler, OSINT, HydraDB, JARVIS, RAG & security
│   └── web/
│       ├── app/                # Next.js 14 App Router pages (/, /detective, /jarvis, /crawls, /research, /search, /graph, /settings)
│       ├── components/         # AppShell navigation & safety sidebar
│       └── lib/                # Typed API client (api.ts)
├── data/
│   └── osint_arsenal.json      # 753 categorized OSINT tools curated from awesome-osint-arsenal
├── infra/                      # docker-compose.yml (includes HydraDB), Fly, Render, Railway & K8s manifests
└── vercel.json                 # Monorepo Vercel deployment config
```

---

## Local Development & Docker Setup

### Option 1: Docker Compose (with Live HydraDB Container)

Starts HydraDB (`ghcr.io/hydra-db/hydradb:latest`), FastAPI backend (`:8000` with `HYDRADB_ENABLED=true`), Next.js frontend (`:3000`), and Redis (`:6379`):

```bash
docker compose -f infra/docker-compose.yml up --build
```

### Option 2: Run Locally (Python + Node)

1. **Backend (`apps/api`)**:
   ```bash
   pip install -r requirements.txt
   cd apps/api
   # Windows PowerShell: $env:PYTHONPATH="$PWD\src"
   PYTHONPATH=src python -m uvicorn crawlmind_api.main:app --host 127.0.0.1 --port 8000
   ```
   Optional HydraDB environment variables (set `HYDRADB_ENABLED=true` when pointing to a running `graph-node`):
   - `HYDRADB_ENABLED=true`
   - `HYDRADB_URL=http://127.0.0.1:8443`
   - `HYDRADB_ADMIN_URL=http://127.0.0.1:9090`
   - `HYDRADB_NAMESPACE=default`
   - `HYDRADB_GRAPH_ID=default`
   - `HYDRADB_CELL_ID=cell-0`
   - `HYDRADB_TOKEN=local-development-token-32-bytes`

2. **Frontend (`apps/web`)**:
   ```bash
   cd apps/web
   npm install
   npm run dev
   ```

3. **Run Tests, Linting & Type Checks**:
   ```bash
   PYTHONPATH=apps/api/src pytest apps/api/tests -v
   ruff check apps/api/src apps/api/tests
   mypy apps/api/src
   cd apps/web && npm run build
   ```

---

## Deploying to Vercel

1. Push your repository to GitHub (`https://github.com/Premchandyadav369/CrawlMind`).
2. Import the repository into [Vercel Dashboard](https://vercel.com/dashboard) leaving the Root Directory at `./`.
3. Configure environment variables (`ENVIRONMENT=production`, `API_KEY`, `ALLOW_PRIVATE_IPS=false`, `NEXT_PUBLIC_API_URL`, and optional `HYDRADB_*` / `GEMINI_API_KEY` / `OPENAI_API_KEY`).
4. Deploy—`vercel.json` routes the Next.js frontend alongside the FastAPI backend functions.

---

## Key REST & WebSocket Endpoints

- **Crawling & Telemetry**: `POST /api/v1/crawl/start` (`mode: COMPLIANCE | UNRESTRICTED | DETECTIVE`), `POST /api/v1/crawl/compliance-check`, `GET /api/v1/crawl/jobs`, `GET /api/v1/crawl/jobs/{job_id}/documents`, `WS /ws/crawl/{channel}`
- **Detective & OSINT**: `POST /api/v1/detective/cases`, `GET /api/v1/detective/cases/{case_id}/dossier`, `POST /api/v1/detective/cases/{case_id}/recon`, `POST /api/v1/detective/cases/{case_id}/identity-pivot`, `POST /api/v1/detective/cases/{case_id}/sync-hydradb`, `POST /api/v1/detective/osint/username`, `POST /api/v1/detective/osint/email`, `POST /api/v1/detective/osint/identity-pivot`, `GET /api/v1/detective/osint/arsenal`
- **HydraDB & Knowledge Graph**: `GET /api/v1/graph/export`, `GET /api/v1/graph/path`, `GET /api/v1/graph/neighbors`, `GET /api/v1/graph/pagerank`, `GET /api/v1/graph/hydradb/status`, `POST /api/v1/graph/hydradb/sync`, `GET /api/v1/graph/hydradb/prefix`, `POST /api/v1/graph/hydradb/query`
- **J.A.R.V.I.S. & Search**: `GET /api/v1/jarvis/briefing`, `POST /api/v1/jarvis/command`, `POST /api/v1/search/hybrid`, `POST /api/v1/research/analyze`, `POST /api/v1/schedule/create`

---

## License

This repository is licensed under the [MIT License](LICENSE). Clean-room OSINT capabilities are compatible with MIT; curated catalog metadata includes attributions to [`rawfilejson/awesome-osint-arsenal`](https://github.com/rawfilejson/awesome-osint-arsenal) (MIT), [`smicallef/spiderfoot`](https://github.com/smicallef/spiderfoot) (MIT), [`kaifcodec/user-scanner`](https://github.com/kaifcodec/user-scanner) (MIT), with optional runtime plugin support for `megadose/holehe` when installed separately.
