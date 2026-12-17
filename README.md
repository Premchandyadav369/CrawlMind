# SPYDER Enterprise (formerly CrawlMind)

### End-to-End OSINT Studio, People & Contact Graph Intelligence, Multi-Hop Target Sweeps, HydraDB Knowledge Graph & J.A.R.V.I.S. AI Investigator

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Next.js](https://img.shields.io/badge/next.js-14.2%2B-black.svg)](https://nextjs.org/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![HydraDB](https://img.shields.io/badge/graph-HydraDB%20OpenCypher%20%2B%20GraphBLAS-3b82f6.svg)](https://github.com/hydra-db/hydradb)
[![Vercel Ready](https://img.shields.io/badge/deploy-vercel-000000.svg)](https://vercel.com)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**SPYDER** is a unified **OSINT, Reconnaissance & Web Intelligence Platform**. From one browser console or plain-English J.A.R.V.I.S. command, SPYDER lets investigators **harvest phone numbers, emails, usernames, developer footprints, hidden web endpoints, domains, IPs, CVEs, and blockchain wallets**, run **all 753 Awesome OSINT Arsenal modules directly inside the app**, and **connect people, organizations, contacts, and infrastructure together through Knowledge Graphs** backed by [HydraDB](https://github.com/hydra-db/hydradb) (`OpenCypher` + `GraphBLAS`).

---

## SPYDER in Comic Terms: Batman + Avengers + X-Men

If **SPYDER** walked into Gotham, Avengers Tower, or the X-Mansion, here is what each part of the platform maps to:

| Comic Counterpart | SPYDER Subsystem | How It Works End-to-End |
|---|---|---|
| **Batman (The Batcomputer & Detective Vision)** | **Detective Mode & Multi-Hop Auto-Sweep** (`/detective`) | Start with one tiny clue — a `+1` phone number, an `@handle`, an email, or a domain. Like Batman's Batcomputer, SPYDER isolates the investigation into 7 evidence buckets, pivots `1–3` hops across GitHub commits, emails, subdomains, and exposed ports, correlates risks, and exports clean **STIX 2.1 / CSV / HTML / Markdown** case dossiers. |
| **Iron Man (Tony Stark & J.A.R.V.I.S.)** | **J.A.R.V.I.S. Core & 753-Tool Arsenal** (`/jarvis`) | Ask in plain English (*"Sweep this GitHub profile and show connected CVEs"*). J.A.R.V.I.S. plans multi-step OSINT sweeps using OpenAI/Gemini tool-calling (or local deterministic routing offline) and fires **753 Arsenal gadgets** right inside the platform — zero terminal juggling. |
| **Professor X (X-Men's Cerebro)** | **HydraDB Knowledge Graph & Watchlist Monitor** (`/graph`, `/research`) | Just as Cerebro lights up connections between people across the globe, **HydraDB** (`OpenCypher` + `GraphBLAS`) links people, emails, organizations, domains, IPs, and wallets into one traversable graph (`algo.SPpaths` + PageRank), while Watchlists keep constant radar on targets for new subdomains, ports, or CVEs. |
| **Spider-Man (Web-Slinger & Spider-Sense)** | **Dual-Mode Crawler & SSRF Guard** (`/`, `/crawls`) | Spins fast async crawls across domains (`COMPLIANCE` or `UNRESTRICTED`) to catch `mailto:` emails, `tel:` numbers, hidden `robots.txt` admin routes, JS `/api/` paths, and S3 buckets — while **Spider-Sense (SSRF Guard)** instantly blocks loopback, RFC 1918 private IPs, and cloud metadata traps. |

---

## Table of Contents

1. [SPYDER in Comic Terms: Batman + Avengers + X-Men](#spyder-in-comic-terms-batman--avengers--x-men)
2. [What SPYDER Can Do End-to-End](#what-spyder-can-do-end-to-end)
3. [Real-World SPYDER Investigation Playbooks](#real-world-spyder-investigation-playbooks)
4. [How People, Numbers, Emails & Infrastructure Connect in the Graph](#how-people-numbers-emails--infrastructure-connect-in-the-graph)
5. [System Architecture Flow Diagram](#system-architecture-flow-diagram)
6. [Auto-OSINT Multi-Hop Target Sweep Flow](#auto-osint-multi-hop-target-sweep-flow)
7. [How We Integrated HydraDB](#how-we-integrated-hydradb)
8. [J.A.R.V.I.S. AI Investigator Flow](#jarvis-ai-investigator-flow)
9. [Crawl Modes, Legal Controls & Clean Slate](#crawl-modes-legal-controls--clean-slate)
10. [Web Platform Pages](#web-platform-pages)
11. [Repository Structure](#repository-structure)
12. [Local Development, Docker & Vercel Deployment](#local-development-docker--vercel-deployment)
13. [Complete REST & WebSocket API Reference](#complete-rest--websocket-api-reference)
14. [License](#license)

---

## What SPYDER Can Do End-to-End

### 1. Find Phone Numbers, Emails, Usernames & People Footprints
- **Automated Web Contact Harvesting (`DocumentParser` + `Detective Mode`)**: Crawls target websites across internal and external links to automatically extract **`mailto:` and inline email addresses**, **`tel:` phone numbers**, **`@social` handles**, **social links** (`GitHub`, `X/Twitter`, `LinkedIn`, `Instagram`, `YouTube`), **RSS/Atom feeds**, **PDF/CSV/XLSX/DOCX documents**, **JavaScript API routes (`/api/...`, `/graphql`)**, **HTML author/generator metadata**, and **cloud storage bucket references (`*.s3.amazonaws.com`, `storage.googleapis.com`, Azure Blob)**.
- **Phone Number OSINT (`inspect_phone_number`)**: Normalizes raw phone numbers to **E.164** (`+14155552671`), attributes country calling codes & regions across major ITU prefixes, classifies line structure, generates quoted OSINT search strings, and prepares direct messaging pivots (**WhatsApp Web** & **Telegram**).
- **Holehe-Style Email Intelligence (`scan_email`)**: Identifies mail providers (Google Workspace, Microsoft 365, Proton, etc.), detects disposable or role mailboxes, checks **Gravatar**, **OpenPGP Keyserver**, **GitHub email search**, **Keybase**, optional **HaveIBeenPwned v3 (`HIBP_API_KEY`)**, optional **Hudson Rock infostealer check**, and optional installed **`holehe` Python plugin** — then extracts username candidates (`alice` from `alice@company.com`) to pivot next.
- **16-Platform Username Scanner + Social-Analyzer Scoring (`scan_username`)**: Queries handles concurrently across `GitHub`, `GitLab`, `Dev.to`, `HackerNews`, `PyPI`, `npm`, `Crates.io`, `DockerHub`, `HuggingFace`, `Keybase`, `Reddit`, `Mastodon`, `Gravatar`, `Bitbucket`, `Chess.com`, and `WordPress`, scores match confidence (`0–100%`), and generates realistic handle permutations (`alice.dev`, `alice_dev`, `aliceofficial`).
- **GitHub People & Code Attribution (`_fetch_github_dossier`)**: Pulls user bio, company, location, personal website (`blog`), organization memberships (`/orgs`), top repositories, and **non-noreply commit author emails** from public GitHub push events (`/events/public`).

### 2. Connect People, Contacts & Infrastructure Through Knowledge Graphs
- **Multi-Hop Auto-OSINT Target Sweep (`run_auto_target_sweep`)**: Enter **any** single starting indicator (`https://github.com/user`, `example.com`, `1.1.1.1`, `alice@company.com`, `@handle`, `+14155552671`, `CVE-2024-3094`, `SHA-256`, or `0x...` wallet) with **`1–3` pivot hops**. SPYDER auto-detects the type, pivots across connected sites/emails/subdomains/IPs, and builds connected triples:
  - `person_handle` `commits_with_email` → `developer@domain.com`
  - `person_handle` `has_account_on` → `GitHub / PyPI / npm / Keybase`
  - `person_handle` `member_of_org` → `CompanyOrg`
  - `person_handle` `links_to_domain` → `personal-site.com`
  - `domain.com` `has_subdomain` → `staging.domain.com` `resolves_to` → `IP` `exposes_port` → `port-5432` / `flagged_with_cve` → `CVE-...`
- **Visual Graph Exploration & Path Discovery (`/graph` + HydraDB)**:
  - Explore the **Entity Relationship Map** with zoom controls (`60%–180%`), degree sizing, PageRank centrality scores, 1-hop neighbor inspection (`algo.degree`), **shortest topological path traversal (`algo.SPpaths`)** connecting two separate targets through shared emails/domains/IPs, and **`Run OSINT Sweep on Node →`** to expand any discovered node on the spot.

### 3. Hidden Attack Surface, Infra, Crypto, Malware & Dorks
- **Domain, Certificate Transparency & Historical Recon (`run_domain_recon`)**: Zero-key subdomain enumeration via **`crt.sh`** with **`HackerTarget` hostsearch fallback**, **RDAP** registrar/nameserver lookup, **Google DNS-over-HTTPS** (`MX`, `TXT`, `SPF`, `DMARC`), **`/.well-known/security.txt`**, **`robots.txt` hidden/disallowed paths**, **Wayback Machine CDX historical URLs**, **TLS certificate metadata**, and **A–F security header grading**.
- **IP, BGP ASN, Ports & CVE Triage (`run_ip_intel`)**: Reverse PTR lookup, **Shodan InternetDB** open ports/CPEs/hostnames/CVEs, **RDAP IP CIDR**, Geo/ASN org lookup, and **RIPEstat BGP prefix overview**.
- **Blockchain Wallet, Hash & CVE Threat Intelligence**: Live read-only **Bitcoin (`blockstream.info`)** & **Ethereum/EVM (`cloudflare-eth.com`)** balance and tx counts, **MD5/SHA-1/SHA-256/SHA-512/bcrypt** detection + **MalwareBazaar (`abuse.ch`)** lookup, live **CIRCL CVE** scores/summaries, and copyable **OSINT Dork Suites** (exposed PDFs/spreadsheets, admin/login/GraphQL URLs, GitHub/Pastebin code mentions, CT/Wayback pivots).
- **All 753 Awesome OSINT Arsenal Tools Run Inside SPYDER**: Every entry in [`osint_arsenal.json`](data/osint_arsenal.json) is mapped via [`osint_arsenal.py`](apps/api/src/crawlmind_api/agent/osint_arsenal.py) to a built-in `spyder_runner` with a 1-click **`Run in SPYDER`** button directly on `/detective`.

### 4. Automated Risk Correlations, Continuous Watchlists & Standard Exports
- **SpiderFoot-Style Correlation (`correlate_osint_findings`)**: Highlights exposed databases (`MySQL`, `PostgreSQL`, `Redis`, `MongoDB`, `Elasticsearch`), SSH/RDP/VNC, dev/staging subdomains, leaked key/JWT patterns, and missing SPF/DMARC with clear remediation guidance.
- **Continuous Target Watchlists & Diff Alerts (`/research`)**: Schedule recurring sweeps or click **`Check now`** to detect new subdomains, newly opened ports, newly reported CVEs, or header grade drops — saved to SQLite and broadcast via WebSocket (`WATCHLIST_DIFF_ALERT`).
- **Isolated Investigation Dossiers & Multi-Format Exports**: Run isolated multi-domain investigations (`/detective`) with 7 separated intelligence buckets (`Evidence`, `Domains`, `Entities`, `Contacts`, `Assets & Data`, `Security`, `OSINT & HydraDB`) and export dossiers as **JSON**, **Markdown**, **STIX 2.1**, **CSV**, or standalone **HTML Report**, plus tenant **Audit Log CSV/JSON**.

---

## Real-World SPYDER Investigation Playbooks

1. **Person → Company → Infrastructure Trace**:
   - Paste a GitHub profile URL or `@handle` into **Full Target Sweep** (`2 hops`) on `/detective`.
   - SPYDER checks 16 developer/package registries, fetches public GitHub orgs & commit emails, reconnoiters their linked website (`crt.sh`, RDAP, DNS, TLS, headers), resolves subdomains to IPs + Shodan ports/CVEs, and maps everything into **Knowledge Graph** (`/graph`).
2. **Domain / Organization Attack-Surface Recon + Contact Harvesting**:
   - Open an isolated investigation case on `/detective` (cross-domain enabled) or use **Domain & Subdomains** + **OSINT Dorks**.
   - Harvest `mailto:` emails, `tel:` phone numbers, social handles, JS `/api/` routes, S3/GCS bucket links, `robots.txt` hidden admin paths, and historical Wayback endpoints — then click **Pivot Contacts** to scan discovered emails & handles automatically.
3. **Continuous Target Monitoring**:
   - Add target domains/IPs under `/research` Watchlists. Click **`Check now`** for a baseline snapshot; future checks automatically alert when new subdomains, ports, or CVEs appear.

---

## How People, Numbers, Emails & Infrastructure Connect in the Graph

```mermaid
flowchart LR
    Seed["Starting Clue - Phone Email Handle Domain IP Wallet"] --> Classify["SPYDER Auto-Classifier"]

    Classify -->|"Handle or GitHub URL"| GH["GitHub Profile Orgs Repos Commit Emails and 16-Site Scan"]
    Classify -->|"Email Address"| EM["Mail Provider Gravatar OpenPGP GitHub Keybase and HIBP"]
    Classify -->|"Phone Number"| PH["E.164 Normalization ITU Region and Messaging Pivots"]
    Classify -->|"Domain or URL"| DOM["CT Subdomains RDAP DoH Wayback TLS and Web Contacts"]
    Classify -->|"IP Crypto or CVE"| NET["Shodan Ports CVEs RDAP BGP Crypto RPC and Threat Intel"]

    GH -->|"Hop 2 Blog and Commit Emails"| DOM
    EM -->|"Hop 2 Domain and Username"| GH
    DOM -->|"Hop 2 Emails Phones and IPs"| NET

    GH --> Graph["Unified HydraDB OpenCypher and SQLite Graph"]
    EM --> Graph
    PH --> Graph
    DOM --> Graph
    NET --> Graph

    Graph --> Path["Trace Shortest Paths and PageRank in Graph UI"]
    Graph --> Correlate["Risk Correlator and STIX CSV HTML Markdown Export"]
```

---

## System Architecture Flow Diagram

```mermaid
flowchart TD
    User["Investigator or Analyst via Web UI or API"] --> Gateway["FastAPI API Gateway"]

    subgraph Acquisition["Dual-Mode Crawler and Extractors"]
        Gateway --> SSRF["SSRF Guard blocking Private IPs and Metadata"]
        SSRF --> Mode{"Crawl Mode"}
        Mode -->|"COMPLIANCE"| Legal["robots.txt noindex Rate Delay and PII Redaction"]
        Mode -->|"UNRESTRICTED or DETECTIVE"| DemoCrawl["Robots Bypass and Cross-Domain Pivot"]
        Legal --> Fetcher["Async HTTP Fetcher with Optional Playwright SPA"]
        DemoCrawl --> Fetcher
        Fetcher --> Parser["Parser extracting Contacts Phones APIs Buckets and JSON-LD"]
    end

    subgraph Intelligence["OSINT Execution and Correlation Engine"]
        Gateway --> Sweep["Multi-Hop Auto-OSINT Sweep"]
        Gateway --> Identity["Holehe Email User-Scanner and Social-Analyzer"]
        Gateway --> Arsenal["753-Tool OSINT Arsenal Dispatcher"]
        Sweep --> Correlator["SpiderFoot-Style Risk Correlator"]
        Identity --> Correlator
        Parser --> Correlator
        Gateway --> Watchlist["Watchlist Monitor Loop and Diff Alerts"]
    end

    subgraph Storage["Persistence Search and Graph Layer"]
        Parser --> Chunker["Semantic Chunker to Hybrid BM25 and Vector Search"]
        Sweep --> Hydra["HydraDB OpenCypher and GraphBLAS Scopes"]
        Correlator --> SQLite["SQLite Persistence for Cases Sweeps Jobs and Schedules"]
        Hydra -.->|"Offline fallback"| NetworkX["Local NetworkX Analytics Cache"]
    end

    Gateway --> Jarvis["J.A.R.V.I.S. AI Agent with Tool-Calling and Deterministic Router"]
    Hydra --> Jarvis
    Chunker --> Jarvis
    Sweep --> Jarvis
    Watchlist --> Telemetry["WebSocket and HTTP Telemetry Bus"]
    Telemetry --> User
```

---

## Auto-OSINT Multi-Hop Target Sweep Flow

```mermaid
sequenceDiagram
    participant UI as SPYDER Detective UI
    participant API as FastAPI Auto-Sweep API
    participant Sweep as Auto-Sweep Engine
    participant Feeds as Passive OSINT Feeds
    participant Graph as HydraDB and SQLite

    UI->>API: POST target with max_hops and sync_to_graph
    API->>Sweep: Classify indicator type and normalize target
    Sweep->>Feeds: Hop 1 parallel scan across infra identity phone crypto or CVE feeds
    Feeds-->>Sweep: Return profiles commit emails subdomains IPs ports and CVEs
    Sweep->>Feeds: Hop 2 and Hop 3 recursive pivots across linked blogs IPs and emails
    Feeds-->>Sweep: Return expanded infrastructure and identity matches
    Sweep->>Sweep: Evaluate risk correlation rules
    Sweep->>Graph: Sync entity triples into isolated sweep namespace and save dossier
    Graph-->>API: Return synced triple count and namespace
    API-->>UI: Render structured dossier correlations dorks and persisted sweep pill
```

---

## How We Integrated HydraDB

HydraDB (`hydra-db/hydradb`) is an object-store-native graph database built on SlateDB, OpenCypher, and SuiteSparse GraphBLAS. SPYDER integrates directly with HydraDB in [`hydradb.py`](apps/api/src/crawlmind_api/graph/hydradb.py), [`store.py`](apps/api/src/crawlmind_api/graph/store.py), [`analytics.py`](apps/api/src/crawlmind_api/graph/analytics.py), and [`detective.py`](apps/api/src/crawlmind_api/agent/detective.py):

```mermaid
flowchart LR
    SPY["SPYDER Sweeps Crawls and Cases"] --> VID["56-bit blake2b Vertex Hashing"]
    VID --> NS["Select X-Graph-Namespace Scope"]
    NS -->|"Global"| DefNS["Default Workspace Namespace"]
    NS -->|"Case or Sweep"| CaseNS["Isolated Detective or Sweep Namespace"]

    DefNS --> Write["Two-Phase OpenCypher HTTP Batch Write"]
    CaseNS --> Write
    Write --> HydraNode["HydraDB graph-node Query API"]

    HydraNode --> ReadPath["GraphBLAS Shortest Path via algo.SPpaths"]
    HydraNode --> ReadDeg["Vertex Degree via algo.degree"]
    HydraNode --> ReadPrefix["Prefix Search via STARTS WITH"]
```

1. **Deterministic 56-bit Addressing (`entity_vertex_id`)**: Hashes entity strings (people, emails, phone numbers, domains, IPs, wallets) into positive integer node IDs while preserving readable `n.name` and `n.kind` properties.
2. **Two-Phase OpenCypher Batch Writes**: Upserts nodes in batches (`<= 1000`) via `UNWIND $rows AS row MERGE`, then links provenance-tagged `LINKED_TO` edges (`predicate`, `confidence`, `source_url`, `case_id`).
3. **Scope Isolation via `X-Graph-Namespace`**: Each investigation (`detective-<case_id>`) and Auto-OSINT sweep (`sweep-<target>`) isolates its triples cleanly while falling back automatically to NetworkX + SQLite when HydraDB is disabled or unreachable.

---

## J.A.R.V.I.S. AI Investigator Flow

```mermaid
flowchart TD
    Cmd["Plain-English Command in J.A.R.V.I.S."] --> KeyCheck{"OpenAI or Gemini Key Configured"}
    KeyCheck -->|"Yes"| FC["Native Function-Calling Agent Loop up to 4 Tool Steps"]
    KeyCheck -->|"No"| DetRouter["Deterministic Intent and Indicator Router"]

    FC --> Tools["Tool Registry including Auto-Sweep IP Recon Username Email Hash Graph and Watchlists"]
    DetRouter --> Sec["SSRF Check and Auto-Dispatch for Domains GitHub IPs CVEs Phones Crypto and Cypher"]

    Tools --> Reply["Grounded Briefing with Execution Trace and Citations"]
    Sec --> Reply
```

---

## Crawl Modes, Legal Controls & Clean Slate

| Mode | Purpose | `robots.txt` & `noindex` | Cross-Domain | Delay | PII Sanitization |
|---|---|---|---|---|---|
| **`COMPLIANCE`** | Ethical public indexing | Enforced | Disabled by default | Adaptive | Enforced (`SSN`, cards, keys masked) |
| **`UNRESTRICTED`** | Open demonstration & QA | Bypassed | Enabled | `0.0s` | Configurable |
| **`DETECTIVE`** | Isolated case harvesting | Configurable (default bypassed) | Bounded by `max_domains` | `0.1s` | Configurable |

- **SSRF Protection**: Always enforced across crawlers, domain/IP recon, and J.A.R.V.I.S. (unless `ALLOW_PRIVATE_IPS=true` is explicitly enabled), blocking `localhost`, RFC 1918 subnets, loopback IPv6, and cloud metadata endpoints (`169.254.169.254`), including HTTP redirects.
- **Clean Slate Architecture (`AUTO_SEED_DEMO = false`)**: SPYDER starts with **0** dummy chunks, **0** fake graph nodes, and **0** dummy jobs. Use **`Purge All Data`** in `/settings` (or `POST /api/v1/workspace/purge`) anytime to wipe all SQLite tables and in-memory stores back to zero.

---

## Web Platform Pages

- **`/` (`SPYDER OSINT & Operations Center`)**: Zero-clutter metrics overview, quick-launch link to OSINT Studio, **Compliant / Unrestricted Crawler**, and bare-domain rules checker.
- **`/detective` (`Detective Mode & OSINT Studio`)**:
  - **Built-In OSINT Execution Workbench** with 10 tabs: `Full Target Sweep` (`1–3` hops + persisted sweep history), `Domain & Subdomains`, `Username Scanner`, `Email (Holehe)`, `IP / ASN / Ports`, `Phone Inspector`, `Crypto Wallet`, `Hash & CVE Intel`, `OSINT Dorks`, and `Smart Cross-Pivot`.
  - **753 Awesome OSINT Arsenal** directory with category filters and 1-click **`Run in SPYDER`** execution.
  - **Isolated Case Management**: Launch multi-domain cases, inspect 7 separated buckets (`Evidence`, `Domains`, `Entities`, `Contacts`, `Assets & Data`, `Security`, `OSINT & HydraDB`), and export in **JSON / Markdown / STIX 2.1 / CSV / HTML**.
- **`/graph` (`Knowledge Graph`)**: Interactive SVG network map with zoom controls (`60%–180%`), degree-aware node selection, PageRank scores, shortest-path finder, 1-hop neighbor explorer, HydraDB sync/status, and **`Run OSINT Sweep on Node →`** jump button.
- **`/jarvis` (`J.A.R.V.I.S. Core`)**: Chat console supporting natural-language sweeps, GitHub URLs, bare domains, IPs, CVEs, Cypher/GQL queries, Hybrid RAG answers, and step-by-step execution traces.
- **`/research` (`Research Writer & Watchlist Monitor`)**: Cited research synthesis plus recurring **Watchlist Schedules** with instant **`Check now`** and **`Recent Exposure Diff Alerts`**.
- **`/search` (`Hybrid Search`)**: RRF hybrid search combining semantic vectors and exact BM25 keywords with topic clustering.
- **`/crawls` (`Crawls & Telemetry`)**: Real-time WebSocket / polling telemetry log and parsed document/contact inspection modal.
- **`/settings` (`Workspaces, Keys & Purge`)**: Browser `X-API-Key` configuration, live connector badges (`LLM`, `HIBP`, `Redis`, `Playwright`, `HydraDB`), **`Purge All Data`** button, and tenant provisioning with **Audit Log CSV/JSON** export.

---

## Repository Structure

```text
CrawlMind/
├── apps/
│   ├── api/
│   │   ├── src/crawlmind_api/
│   │   │   ├── agent/          # osint_sweep.py, osint_tools.py, identity_osint.py, osint_correlator.py, osint_arsenal.py, detective.py, jarvis.py, scheduler.py, workflow.py
│   │   │   ├── core/           # config.py, security.py, storage.py (SQLite 6 tables), telemetry.py, workspace.py
│   │   │   ├── crawler/        # engine.py, fetcher.py (+ optional Playwright), frontier.py, legal.py, multiformat.py, parser.py
│   │   │   ├── graph/          # hydradb.py, store.py, analytics.py, extractor.py
│   │   │   ├── rag/            # chunker.py, embeddings.py, hybrid_search.py, summarizer.py, vector_store.py
│   │   │   ├── routers/        # crawl.py, detective.py, graph.py, health.py, jarvis.py, research.py, schedule.py, search.py, workspace.py, ws.py
│   │   │   └── main.py         # FastAPI app & background monitor lifespan
│   │   └── tests/              # conftest.py (isolated temp DB) + 43 automated pytest tests
│   └── web/
│       ├── app/                # Next.js 14 App Router UI pages
│       ├── components/         # AppShell sidebar & live status banner
│       └── lib/                # Typed API client & target normalizer
├── data/
│   └── osint_arsenal.json      # 753 categorized OSINT tools
├── infra/                      # Docker Compose (includes HydraDB & Redis), Fly, Render, Railway & K8s manifests
└── vercel.json                 # Monorepo Vercel deployment config
```

---

## Local Development, Docker & Vercel Deployment

### 1. Run Locally (Python + Node)
```bash
# Backend (:8000)
pip install -r requirements.txt
cd apps/api
# PowerShell: $env:PYTHONPATH="$PWD\src"
PYTHONPATH=src python -m uvicorn crawlmind_api.main:app --host 127.0.0.1 --port 8000

# Frontend (:3000)
cd apps/web
npm install
npm run build && npm run start
```

### 2. Optional Environment Variables
- `HYDRADB_ENABLED=true`, `HYDRADB_URL=http://127.0.0.1:8443`, `HYDRADB_TOKEN=...` — connect to live HydraDB `graph-node`.
- `OPENAI_API_KEY` or `GEMINI_API_KEY` — enable J.A.R.V.I.S. autonomous multi-step function calling.
- `HIBP_API_KEY` — enable Have I Been Pwned v3 breach lookups in Email OSINT.
- `PLAYWRIGHT_ENABLED=true` — enable optional headless Chromium SPA rendering when `playwright` is installed.
- `REQUIRE_API_KEY=true`, `API_KEY=<secret>` — enforce `X-API-Key` header protection on mutating endpoints.

### 3. Docker Compose (with Live HydraDB + Redis)
```bash
docker compose -f infra/docker-compose.yml up --build
```

### 4. Automated Verification
```bash
PYTHONPATH=apps/api/src pytest apps/api/tests -v
ruff check apps/api/src apps/api/tests
mypy apps/api/src
cd apps/web && npm run typecheck && npm run lint && npm run build
```

---

## Complete REST & WebSocket API Reference

- **Auto-Sweep & Direct In-App OSINT**:
  - `POST /api/v1/detective/osint/auto-sweep` (multi-hop auto-classifying target sweep + HydraDB sync)
  - `GET /api/v1/detective/osint/sweeps` (persisted sweep history)
  - `POST /api/v1/detective/osint/run-tool` (unified runner across all 753 arsenal tools)
  - `POST /api/v1/detective/osint/recon` | `/ip` | `/username` | `/email` | `/phone` | `/crypto` | `/hash` | `/dork` | `/identity-pivot`
  - `GET /api/v1/detective/osint/arsenal`
- **Detective Cases & Exports**:
  - `POST /api/v1/detective/cases`, `GET /api/v1/detective/cases/{case_id}/dossier`, `POST /api/v1/detective/cases/{case_id}/recon`, `POST /api/v1/detective/cases/{case_id}/identity-pivot`, `POST /api/v1/detective/cases/{case_id}/sync-hydradb`
  - `GET /api/v1/detective/cases/{case_id}/export?format=json|md|stix|csv|html`
- **HydraDB & Knowledge Graph**:
  - `GET /api/v1/graph/export`, `GET /api/v1/graph/path`, `GET /api/v1/graph/neighbors`, `GET /api/v1/graph/pagerank`
  - `GET /api/v1/graph/hydradb/status`, `POST /api/v1/graph/hydradb/sync`, `GET /api/v1/graph/hydradb/prefix`, `POST /api/v1/graph/hydradb/query`
- **Watchlist Monitoring & Diff Alerts**:
  - `POST /api/v1/schedule/create`, `GET /api/v1/schedule/jobs`, `POST /api/v1/schedule/run-now/{job_id}`, `GET /api/v1/schedule/alerts`
- **J.A.R.V.I.S., Crawling, Search & Workspace Purge**:
  - `GET /api/v1/jarvis/briefing`, `POST /api/v1/jarvis/command`
  - `POST /api/v1/crawl/start`, `POST /api/v1/crawl/compliance-check`, `WS /ws/crawl/{channel}`
  - `POST /api/v1/search/hybrid`, `POST /api/v1/research/analyze`
  - `POST / DELETE /api/v1/workspace/purge`, `GET /api/v1/workspace/audit-log/{tenant_id}/export?format=csv|json`

---

## License

This repository is licensed under the [MIT License](LICENSE). Clean-room OSINT capabilities are compatible with MIT; curated catalog metadata includes attributions to [`rawfilejson/awesome-osint-arsenal`](https://github.com/rawfilejson/awesome-osint-arsenal) (MIT), [`smicallef/spiderfoot`](https://github.com/smicallef/spiderfoot) (MIT), [`kaifcodec/user-scanner`](https://github.com/kaifcodec/user-scanner) (MIT), with optional runtime plugin support for `megadose/holehe` when installed separately.
