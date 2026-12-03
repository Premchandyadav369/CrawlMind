export interface HydraDBStatusResponse {
  enabled: boolean;
  reachable: boolean;
  backend: string;
  url: string;
  bolt_uri?: string;
  namespace?: string;
  graph_id: string;
  cell_id: string;
  local_edges?: number;
  local_nodes?: number;
  synced_triples_session?: number;
}

export interface HealthResponse {
  status: string;
  project: string;
  version: string;
  environment: string;
  ssrf_guard: boolean;
  ssl_verification: boolean;
  storage_backend: string;
  hydradb?: HydraDBStatusResponse;
}

export interface MetricsResponse {
  system: {
    crawled_urls_total: number;
    extracted_documents_total: number;
    indexed_chunks_total: number;
    knowledge_triples_total: number;
    active_jobs_count: number;
  };
  vector_store_count: number;
  graph_node_count: number;
  graph_edge_count: number;
  total_jobs: number;
  ssrf_guard_enabled: boolean;
  crawl_delay_seconds: number;
}

export interface CrawlJobSummary {
  job_id: string;
  status: string;
  seed_urls: string[];
  max_depth: number;
  max_pages: number;
  pages_crawled: number;
  pages_failed: number;
  pages_skipped_legal: number;
  chunks_indexed: number;
  triples_extracted: number;
  created_at?: number;
  completed_at?: number | null;
}

export interface CrawledDocumentRecord {
  url: string;
  title: string;
  status_code: number;
  duration_ms: number;
  word_count: number;
  chunks_created: number;
  clean_text: string;
  metadata: Record<string, unknown>;
  structured_data?: {
    json_ld?: Record<string, unknown>[];
    tables?: {
      table_index: number;
      headers: string[];
      rows_count: number;
      rows: string[][];
    }[];
  };
  crawled_at: number;
}

export interface ComplianceCheckResponse {
  url: string;
  ssrf_guard: {
    status: string;
    reason: string;
  };
  robots_txt: {
    allowed: boolean;
    reason: string;
    crawl_delay: number | null;
    sitemaps: string[];
  };
  pii_sanitization: string;
}

export interface SearchResultItem {
  chunk_id: string;
  doc_url: string;
  title: string;
  text: string;
  chunk_index: number;
  rrf_score?: number;
  score?: number;
}

export interface TopicCluster {
  topic: string;
  count: number;
  chunks: { chunk_id: string; title: string; url: string }[];
}

export interface ResearchReport {
  query: string;
  summary: string;
  key_findings: string[];
  citations: {
    id: number;
    url: string;
    title: string;
    snippet: string;
    score: number;
  }[];
  entities: string[];
  confidence_score: number;
}

export interface ScheduledJob {
  job_id: string;
  name: string;
  target_url: string;
  cron_expression: string;
  interval_hours: number;
  max_pages: number;
  status: string;
  total_runs: number;
  last_run_at: number | null;
  next_run_at: number;
  history_count: number;
}

export interface GraphExportResponse {
  nodes: { id: string; label: string; type: string; degree: number }[];
  links: { source: string; target: string; predicate: string; confidence: number }[];
  summary: { total_nodes: number; total_edges: number };
}

export interface GraphPathResponse {
  found: boolean;
  reason?: string;
  source?: string;
  target?: string;
  path_length?: number;
  path_nodes?: string[];
  path_edges?: { from: string; to: string; predicate: string }[];
  engine?: string;
}

export interface WorkspaceTenant {
  tenant_id: string;
  name: string;
  tier: string;
  api_keys_count: number;
  pages_crawled_this_month: number;
  chunks_indexed: number;
  audit_events_count: number;
}

export interface TelemetryEvent {
  job_id: string;
  timestamp?: string;
  event_type: string;
  message?: string;
  payload?: Record<string, unknown>;
}

export interface JarvisBriefing {
  status: string;
  cognition_mode: string;
  telemetry: {
    pages_crawled: number;
    indexed_chunks: number;
    graph_nodes: number;
    graph_edges: number;
    active_jobs: number;
    legal_skips: number;
    failed_jobs: number;
    tenants_count: number;
    active_schedules: number;
  };
  top_entities: { entity: string; pagerank: number }[];
  topic_distribution: { topic: string; count: number }[];
  recommendations: string[];
}

export interface JarvisCommandResponse {
  session_id: string;
  intent: string;
  reply: string;
  trace: {
    step: number;
    tool: string;
    status: string;
    duration_ms: number;
    detail: string;
  }[];
  citations: {
    id: number;
    title: string;
    url: string;
    score: number;
    snippet: string;
  }[];
  actions_taken: string[];
}

export interface DetectiveCaseSummary {
  case_id: string;
  title: string;
  notes: string;
  target_urls: string[];
  job_id: string | null;
  status: string;
  pages_crawled: number;
  pages_failed: number;
  discovered_domains: number;
  follow_external_links: boolean;
  ignore_robots: boolean;
  max_depth: number;
  max_pages: number;
  max_domains: number;
  created_at: number;
}

export interface DetectiveDossier {
  case: DetectiveCaseSummary;
  buckets: {
    domains: {
      items: { domain: string; pages_crawled: number; external_refs: number; role: string }[];
      cross_domain_links: { source: string; target: string }[];
    };
    entities: {
      unique_entities: string[];
      triples: {
        subject: string;
        predicate: string;
        object: string;
        confidence: number;
        source_url: string;
      }[];
    };
    contacts: {
      emails: { value: string; source_url: string; domain: string }[];
      phones: { value: string; source_url: string; domain: string }[];
      handles: { value: string; source_url: string; domain: string }[];
      social_profiles: { url: string; source_url: string; domain: string }[];
    };
    assets: {
      files: { url: string; source_url: string }[];
      feeds: { url: string; source_url: string }[];
      script_hosts: { host: string; source_url: string }[];
      json_ld: { source_url: string; schema: Record<string, unknown> }[];
      tables: {
        source_url: string;
        table_index: number;
        headers: string[];
        rows_count: number;
        rows: string[][];
      }[];
    };
    security_signals: {
      url: string;
      domain: string;
      https: boolean;
      status_code: number;
      duration_ms: number;
      robots_allowed: boolean;
      server?: string | null;
      x_powered_by?: string | null;
      hsts: boolean;
      csp: boolean;
      x_robots_tag?: string | null;
    }[];
    evidence: {
      url: string;
      domain: string;
      title: string;
      depth: number;
      word_count: number;
      links_count: number;
      summary: string;
      crawled_at?: number;
    }[];
  };
}

const API_KEY_STORAGE_KEY = 'crawlmind_api_key';

export function getStoredApiKey(): string {
  if (typeof window === 'undefined') return '';
  return window.localStorage.getItem(API_KEY_STORAGE_KEY) || '';
}

export function setStoredApiKey(key: string): void {
  if (typeof window === 'undefined') return;
  if (key.trim()) {
    window.localStorage.setItem(API_KEY_STORAGE_KEY, key.trim());
  } else {
    window.localStorage.removeItem(API_KEY_STORAGE_KEY);
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  if (!headers.has('Content-Type') && init?.body) {
    headers.set('Content-Type', 'application/json');
  }
  const storedKey = getStoredApiKey();
  if (storedKey && !headers.has('X-API-Key')) {
    headers.set('X-API-Key', storedKey);
  }

  const res = await fetch(path, { ...init, headers, cache: 'no-store' });
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { detail: text };
    }
  }

  if (!res.ok) {
    const detail =
      typeof parsed === 'object' && parsed !== null && 'detail' in parsed
        ? String((parsed as { detail: unknown }).detail)
        : `Request failed with HTTP ${res.status}`;
    throw new ApiError(detail, res.status);
  }

  return parsed as T;
}

export function getWebSocketUrl(channel = 'all'): string | null {
  if (typeof window === 'undefined') return null;
  const configured = process.env.NEXT_PUBLIC_WS_URL;
  if (configured) {
    return `${configured.replace(/\/$/, '')}/ws/crawl/${channel}`;
  }
  // In local Next dev/start on :3000 with FastAPI on :8000, connect WebSocket directly to :8000
  const isHttps = window.location.protocol === 'https:';
  const protocol = isHttps ? 'wss:' : 'ws:';
  const host =
    window.location.port === '3000'
      ? `${window.location.hostname}:8000`
      : window.location.host;
  return `${protocol}//${host}/ws/crawl/${channel}`;
}
