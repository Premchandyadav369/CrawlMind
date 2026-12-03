# CrawlMind Enterprise

### Production-Grade Web Crawling, Legal Compliance, Hybrid RAG, Knowledge Graph & AI Research Infrastructure

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Next.js](https://img.shields.io/badge/next.js-14.2%2B-black.svg)](https://nextjs.org/)
[![FastAPI](https://img.shields.io/badge/fastapi-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Vercel Ready](https://img.shields.io/badge/deploy-vercel-000000.svg)](https://vercel.com)
[![Legal Compliance](https://img.shields.io/badge/compliance-GDPR%20%7C%20CCPA%20%7C%20Robots.txt-emerald.svg)](README.md#legal-compliance--ethics-framework)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**CrawlMind** is an enterprise-grade web intelligence, **HydraDB** Knowledge Graph, and **J.A.R.V.I.S.** autonomous AI research platform. It combines asynchronous crawling with legal compliance ethics (`robots.txt` parser, PII data minimizer, `X-Robots-Tag` inspector), SSRF security boundaries, multi-format document extraction, hybrid vector + sparse BM25 retrieval, distributed OpenCypher/GraphBLAS Knowledge Graph persistence powered by [HydraDB](https://github.com/hydra-db/hydradb), and real-time WebSocket telemetry monitoring.

---

## Table of Contents

1. [Executive Overview](#executive-overview)
2. [Legal Compliance & Ethics Framework](#legal-compliance--ethics-framework)
3. [System Architecture](#system-architecture)
4. [Deep Dive: How CrawlMind Works](#deep-dive-how-crawlmind-works)
5. [Key Features](#key-features)
6. [Repository Structure](#repository-structure)
7. [Step-by-Step Deployment Guides](#step-by-step-deployment-guides)
   - [Deploying to Vercel (Frontend + Serverless API)](#1-deploying-to-vercel-frontend--serverless-api)
   - [Deploying with Docker & Docker Compose](#2-deploying-with-docker--docker-compose)
   - [Deploying to Railway](#3-deploying-to-railway)
   - [Deploying to Render](#4-deploying-to-render)
   - [Deploying to AWS ECS & Kubernetes](#5-deploying-to-aws-ecs--kubernetes)
8. [REST & WebSocket API Specs](#rest--websocket-api-specs)
9. [Enterprise Security & Compliance](#enterprise-security--compliance)
10. [Local Development Guide](#local-development-guide)
11. [Git History & Engineering Discipline](#git-history--engineering-discipline)

---

## Legal Compliance & Ethics Framework

CrawlMind operates strictly within international legal frameworks and privacy regulations (GDPR, CCPA, ePrivacy Directive):

### 1. Automated Robots.txt Parsing & Caching
Before issuing HTTP requests, host domains are evaluated against `robots.txt` (`legal.py`). CrawlMind enforces `Disallow` rules, honors `Crawl-delay` directives, and auto-discovers site sitemaps.

### 2. HTTP & HTML Robots Directive Inspection
Headers (`X-Robots-Tag`) and HTML meta tags (`<meta name="robots" content="...">`) are parsed in real time. Pages marked `noindex` or `noarchive` are skipped from indexing, and `nofollow` directives prevent link traversal.

### 3. PII Data Minimization (GDPR & CCPA Compliant)
To protect user privacy, extracted document text passes through a **PII Data Minimizer** before entering vector or graph storage. Social Security Numbers (SSNs), credit card patterns, bearer tokens, and credentials are automatically redacted (`[REDACTED-SSN]`, `[REDACTED-CARD]`).

### 4. Adaptive Token Bucket Rate Limiting
To ensure domain politeness and prevent server overload, CrawlMind utilizes an **Adaptive Token-Bucket Rate Limiter** distributing requests politely based on domain capacity.

---

## System Architecture

```mermaid
graph TD
    User[User / Client API] --> Gateway[FastAPI Router / Vercel Serverless Gateway]
    
    subgraph Legal & Crawler Subsystem
        Gateway --> Frontier[URL Frontier & Heap Priority Queue]
        Frontier --> RobotsTxt[Robots.txt & Meta Inspector]
        RobotsTxt --> SSRFGuard[SSRF Protection & RFC1918 Filter]
        SSRFGuard --> RateLimiter[Adaptive Token Bucket Rate Limiter]
        RateLimiter --> Fetcher[Async HTTP Fetcher & Politeness Delay]
        Fetcher --> PIIMinimizer[PII Sanitizer GDPR/CCPA]
        PIIMinimizer --> Parser[HTML / PDF / Metadata Parser]
    end

    subgraph RAG & Knowledge Indexing
        Parser --> Chunker[Semantic Sliding Window Chunker]
        Chunker --> VectorStore[Dense Cosine Vector Store]
        Chunker --> BM25Engine[Sparse BM25 Index]
        Parser --> GraphExtractor[NER & Triplet Extractor]
        GraphExtractor --> HydraDB[HydraDB OpenCypher + GraphBLAS / NetworkX Cache]
    end

    subgraph Hybrid Retrieval & Synthesis
        VectorStore --> RRF[Reciprocal Rank Fusion RRF Engine]
        BM25Engine --> RRF
        RRF --> Jarvis[J.A.R.V.I.S. Cognitive Orchestrator]
        HydraDB --> Jarvis
        Jarvis --> User
    end

    subgraph Observability
        Fetcher --> EventBus[Telemetry Event Bus]
        EventBus --> WS[WebSocket Live Log Stream]
        WS --> UIConsole[Next.js Terminal Console]
    end
```

---

## Deep Dive: How CrawlMind Works

CrawlMind processes web data through a compliant 9-stage pipeline:

### 1. URL Frontier & Priority Queue
Seed URLs are ingested into an in-memory min-heap priority queue (`frontier.py`). Target URLs are normalized (case normalization, scheme validation, fragment removal) and checked against a Bloom filter hash set.

### 2. Legal Pre-Flight Audit (Robots.txt)
Target domains are evaluated against `robots.txt` rules (`legal.py`). Disallowed paths are flagged and skipped from execution.

### 3. SSRF Security Guard
Hostnames are resolved via DNS and inspected (`security.py`). Target IPs in loopback (`127.0.0.1`), RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), or cloud metadata endpoints (`169.254.169.254`) are blocked.

### 4. Adaptive Token-Bucket Fetching
Requests are metered using domain-level token buckets (`rate_limiter`). The crawler uses `httpx.AsyncClient` with user-agent rotation and retry backoff.

### 5. Header & Meta Directives Inspection
HTTP `X-Robots-Tag` and HTML `<meta name="robots">` directives are checked for `noindex` and `nofollow`.

### 6. PII Data Minimization
Extracted document text is processed through `PIIDataMinimizer` to redact sensitive financial, identity, and credential data.

### 7. Semantic Sliding-Window Chunking
Text is split into sliding-window windows (`chunker.py`) with 500-word length and 50-word overlap.

### 8. Dual Indexing & RRF Reranking
Chunks are indexed into parallel Dense Vector and Sparse BM25 engines, combined via Reciprocal Rank Fusion (RRF).

### 9. HydraDB Knowledge Graph & J.A.R.V.I.S. Synthesis
Entity relations are extracted into `(Subject, Predicate, Object)` triples and persisted via two-phase OpenCypher batching into [HydraDB](https://github.com/hydra-db/hydradb) (with SQLite/NetworkX fallback when standalone), enabling GraphBLAS `algo.SPpaths` traversal and grounded J.A.R.V.I.S. synthesis.

---

## Key Features

- **Robots.txt & Ethics Compliance**: Automatic disallow enforcement and crawl-delay respect.
- **GDPR & CCPA PII Sanitizer**: Auto-redaction of SSNs, cards, and auth credentials.
- **Asynchronous Scalability**: Non-blocking Python asyncio pipeline.
- **SSRF Security Boundary**: Comprehensive IPv4/IPv6 and redirect-hop validation preventing internal network probing.
- **HydraDB Graph Backend**: Distributed OpenCypher & GraphBLAS `algo.SPpaths` support via `ghcr.io/hydra-db/hydradb:latest`.
- **J.A.R.V.I.S. Core**: Multi-step command orchestration across crawling, auditing, Hybrid RAG, and graph traversal.
- **Hybrid RAG Engine**: Reciprocal Rank Fusion combining dense semantics and sparse keyword precision.
- **Interactive Knowledge Graph**: Force/radial SVG visualizer displaying PageRank centrality and shortest paths.
- **Vercel Monorepo Native**: Single-repo deployment powering Next.js App Router and Serverless Python API functions.

---

## Step-by-Step Deployment Guides

### 1. Deploying to Vercel (Frontend + Serverless API)

#### Option A: Deploying via Vercel Dashboard (GitHub Integration)

1. **Push your code to GitHub**:
   Ensure your CrawlMind repository is pushed to GitHub: `https://github.com/Premchandyadav369/CrawlMind`.

2. **Import Project into Vercel**:
   - Log into [Vercel Dashboard](https://vercel.com/dashboard).
   - Click **"Add New..."** -> **"Project"**.
   - Select your `Premchandyadav369/CrawlMind` repository.

3. **Configure Framework & Root Settings**:
   - **Framework Preset**: Select `Other` (or `Next.js`).
   - **Root Directory**: Leave blank `./` (Root).

4. **Environment Variables**:

   | Name | Value | Description |
   |---|---|---|
   | `ENVIRONMENT` | `production` | Set environment mode |
   | `API_KEY` | `cm_live_your_secret_key_here` | Master API key header |
   | `ALLOW_PRIVATE_IPS` | `false` | Block SSRF target IP addresses |
   | `NEXT_PUBLIC_API_URL` | `https://your-project.vercel.app` | Base URL for API calls |

5. **Deploy**:
   Click **"Deploy"**. Vercel will build the frontend and deploy the serverless Python functions. Your application will be live at `https://your-project.vercel.app`!

---

## REST & WebSocket API Specs

### Start Crawl Job
```http
POST /api/v1/crawl/start
X-API-Key: cm_live_enterprise_secret_key_2026
Content-Type: application/json

{
  "urls": ["https://docs.python.org/3/"],
  "max_depth": 3,
  "max_pages": 100
}
```

### URL Pre-Flight Legal Audit
```http
POST /api/v1/crawl/compliance-check
Content-Type: application/json

{
  "url": "https://docs.python.org/3/"
}
```

### Hybrid Vector + BM25 Search
```http
POST /api/v1/search/hybrid
Content-Type: application/json

{
  "query": "asyncio crawler SSRF protection",
  "top_k": 10,
  "alpha": 0.5
}
```

---

## License

This repository is licensed under the [MIT License](LICENSE).
