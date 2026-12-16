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
  capabilities?: {
    require_api_key: boolean;
    llm_mode: string;
    hibp_configured: boolean;
    intelx_configured: boolean;
    redis_configured: boolean;
    playwright_enabled: boolean;
  };
  hydradb?: HydraDBStatusResponse;
}

export interface WatchlistAlert {
  job_id: string;
  name: string;
  target: string;
  timestamp: number;
  summary: string;
  has_changes: boolean;
}

export interface SweepRecord {
  sweep_id: string;
  created_at: number;
  input: string;
  detected_type: string;
  normalized_target: string;
  max_hops?: number;
  hydradb_namespace: string;
  graph_triples_synced: number;
  correlations: CorrelationFinding[];
  sections: Record<string, unknown>;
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
  mode?: string;
  follow_external_links?: boolean;
  ignore_robots?: boolean;
  skip_pii_redaction?: boolean;
  namespace?: string | null;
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

export interface EntityNeighborsResponse {
  entity: string;
  degree: number;
  neighbors: {
    neighbor: string;
    predicate: string;
    confidence?: number;
    direction?: string;
    source_url?: string;
  }[];
  engine: string;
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

export interface ArsenalTool {
  id: string;
  name: string;
  description: string;
  category: string;
  url: string;
  method?: string;
  tags?: string[];
  spyder_runner?: string;
  spyder_runner_label?: string;
  spyder_placeholder?: string;
}

export interface IpIntelResponse {
  input: string;
  resolved_from?: string | null;
  ip: string;
  reverse_ptr?: string | null;
  shodan_internetdb: {
    ip: string;
    ports?: number[];
    vulns?: string[];
    cpes?: string[];
    hostnames?: string[];
    tags?: string[];
  };
  rdap?: {
    handle?: string | null;
    name?: string | null;
    country?: string | null;
    type?: string | null;
    cidr?: string | null;
  };
  geo_asn?: {
    country?: string;
    regionName?: string;
    city?: string;
    isp?: string;
    org?: string;
    as?: string;
    proxy?: boolean;
    hosting?: boolean;
  };
  open_ports_count: number;
  cve_count: number;
  correlations?: CorrelationFinding[];
}

export interface PhoneInspectResponse {
  input: string;
  valid_length: boolean;
  error?: string;
  e164?: string;
  digits_only?: string;
  country_code?: string | null;
  country_region?: string;
  national_number?: string;
  classification?: string;
  search_formats?: string[];
  messaging_pivots?: { platform: string; target: string }[];
}

export interface CryptoInspectResponse {
  address: string;
  chain: string;
  valid_format: boolean;
  telemetry: Record<string, unknown>;
}

export interface HashCveResponse {
  indicator: string;
  kind: string;
  length?: number;
  possible_algorithms?: string[];
  details?: {
    cvss?: number | string;
    summary?: string;
    published?: string;
    cwe?: string;
    references?: string[];
  };
  threat_intel?: {
    source?: string;
    query_status?: string;
    hits?: Record<string, unknown>[];
  };
}

export interface DorkSuiteResponse {
  target: string;
  domain: string;
  dork_groups: {
    category: string;
    queries: string[];
  }[];
}

export interface RunOsintToolResponse {
  tool_name: string;
  runner: string;
  target: string;
  result: Record<string, unknown>;
}

export interface UsernameScanResponse {
  target: string;
  target_type: string;
  scanned_count: number;
  found_count: number;
  permutations?: string[];
  found_profiles: {
    site: string;
    category: string;
    status: string;
    confidence: string;
    score?: number;
    rating?: string;
    url: string;
    extra: Record<string, unknown>;
  }[];
  pivots: {
    handles: { handle: string; via: string; field?: string }[];
    emails: { email: string; via: string }[];
    domains: { domain: string; via: string; url: string }[];
  };
  recommended_arsenal: ArsenalTool[];
}

export interface EmailScanResponse {
  target: string;
  target_type: string;
  domain: string;
  mail_provider: string;
  is_disposable: boolean;
  is_role_address: boolean;
  registered_count: number;
  checks: {
    service: string;
    exists: boolean;
    url?: string | null;
    source: string;
    extra?: Record<string, unknown>;
  }[];
  pivots: {
    handles: { handle: string; source: string; confidence?: string }[];
    domains: string[];
    emails: string[];
  };
  recommended_arsenal: ArsenalTool[];
}

export interface IdentityPivotResponse {
  seed: string;
  seed_type: string;
  triples_added: number;
  hydradb_namespace: string;
  primary: UsernameScanResponse | EmailScanResponse;
  secondary_pivots: (UsernameScanResponse | EmailScanResponse)[];
}

export interface CorrelationFinding {
  rule_id: string;
  risk: string;
  headline: string;
  explanation: string;
  evidence: string[];
  recommended_tools: string[];
}

export interface OsintArsenalResponse {
  total_catalog_tools: number;
  returned: number;
  categories: { category: string; count: number }[];
  tools: ArsenalTool[];
  capabilities?: {
    builtin_username_platforms: number;
    builtin_email_checks: number;
    external_plugins: {
      holehe_installed: boolean;
      user_scanner_installed: boolean;
    };
  };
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
  skip_pii_redaction?: boolean;
  hydradb_namespace?: string;
  hydradb_enabled?: boolean;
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
      security_grade?: string;
      missing_headers?: string[];
    }[];
    osint?: {
      tech_stack: string[];
      ioc_findings: { kind: string; evidence: string; source_url: string }[];
      recon_reports: {
        target_url: string;
        domain: string;
        http_status?: number | null;
        dns_tls?: {
          host?: string;
          ips?: string[];
          tls?: {
            common_name?: string;
            issuer?: string;
            not_after?: string;
            san_count?: number;
          } | null;
        };
        robots_intelligence?: {
          disallowed_paths: string[];
          sitemaps: string[];
        };
        security_posture?: {
          grade?: string;
          score?: number;
          max_score?: number;
          missing?: string[];
          tech_stack?: string[];
        };
        ct_subdomains?: string[];
        rdap?: {
          registrar?: string | null;
          status?: string[];
          nameservers?: string[];
          registered_at?: string | null;
          expires_at?: string | null;
        };
        dns_doh?: {
          mx?: string[];
          txt?: string[];
          dmarc?: string[];
          spf_present?: boolean;
        };
        security_txt?: {
          found?: boolean;
          url?: string;
          contacts?: string[];
          policies?: string[];
        };
        wayback_snapshots?: { timestamp: string; url: string; status: string }[];
        shodan_internetdb?: {
          ip: string;
          ports?: number[];
          vulns?: string[];
          hostnames?: string[];
          tags?: string[];
        }[];
      }[];
      identity_pivots?: IdentityPivotResponse[];
      correlations?: CorrelationFinding[];
      arsenal_recommendations?: ArsenalTool[];
      hydradb_namespace?: string;
    };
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

const API_KEY_STORAGE_KEY = 'spyder_api_key';

export function normalizeInputTarget(raw: string): string {
  const cleaned = raw.trim();
  if (!cleaned) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned)) return cleaned;
  if (/^(javascript|data|file|vbscript|ftp):/i.test(cleaned)) return cleaned;
  return `https://${cleaned.replace(/^\/+/, '')}`;
}

export function getStoredApiKey(): string {
  if (typeof window === 'undefined') return '';
  return (
    window.localStorage.getItem(API_KEY_STORAGE_KEY) ||
    window.localStorage.getItem('crawlmind_api_key') ||
    ''
  );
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
    window.location.port === '3000' || window.location.port === '3001'
      ? `${window.location.hostname}:8000`
      : window.location.host;
  return `${protocol}//${host}/ws/crawl/${channel}`;
}
