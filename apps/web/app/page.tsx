'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ArrowRight, CheckCircle2, FileCheck, Play, RefreshCw } from 'lucide-react';
import {
  apiFetch,
  ApiError,
  type ComplianceCheckResponse,
  type CrawlJobSummary,
  type MetricsResponse,
} from '../lib/api';

export default function DashboardPage() {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [recentJobs, setRecentJobs] = useState<CrawlJobSummary[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Crawl launcher form state
  const [seedUrl, setSeedUrl] = useState('');
  const [crawlMode, setCrawlMode] = useState<'COMPLIANCE' | 'UNRESTRICTED'>('COMPLIANCE');
  const [skipPiiRedaction, setSkipPiiRedaction] = useState(false);
  const [maxDepth, setMaxDepth] = useState(2);
  const [maxPages, setMaxPages] = useState(15);
  const [runSync, setRunSync] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [launchFeedback, setLaunchFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
    jobId?: string;
  } | null>(null);

  // Compliance check form state
  const [auditUrl, setAuditUrl] = useState('');
  const [auditing, setAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [complianceResult, setComplianceResult] = useState<ComplianceCheckResponse | null>(null);

  const loadDashboardData = useCallback(async () => {
    try {
      const [metricsData, jobsData] = await Promise.all([
        apiFetch<MetricsResponse>('/metrics'),
        apiFetch<CrawlJobSummary[]>('/api/v1/crawl/jobs'),
      ]);
      setMetrics(metricsData);
      setRecentJobs(jobsData.slice(0, 6));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach SPYDER API');
    }
  }, []);

  useEffect(() => {
    loadDashboardData();
    const timer = setInterval(loadDashboardData, 10000);
    return () => clearInterval(timer);
  }, [loadDashboardData]);

  const handleLaunchCrawl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!seedUrl.trim()) return;

    setLaunching(true);
    setLaunchFeedback(null);

    try {
      const isUnrestricted = crawlMode === 'UNRESTRICTED';
      const data = await apiFetch<CrawlJobSummary>('/api/v1/crawl/start', {
        method: 'POST',
        body: JSON.stringify({
          urls: [seedUrl.trim()],
          max_depth: Number(maxDepth),
          max_pages: Number(maxPages),
          run_sync: runSync,
          mode: crawlMode,
          ignore_robots: isUnrestricted,
          follow_external_links: isUnrestricted,
          skip_pii_redaction: isUnrestricted && skipPiiRedaction,
        }),
      });
      setLaunchFeedback({
        type: 'success',
        message: isUnrestricted
          ? `Unrestricted demo crawl ${data.job_id} (${data.status}) started (robots.txt & rate delay bypassed).`
          : `Compliant crawl ${data.job_id} (${data.status}) queued with robots.txt and PII redaction active.`,
        jobId: data.job_id,
      });
      await loadDashboardData();
    } catch (err) {
      const message =
        err instanceof ApiError
          ? err.message
          : 'Failed to connect to crawler API. Verify backend server is running.';
      setLaunchFeedback({ type: 'error', message });
    } finally {
      setLaunching(false);
    }
  };

  const handleAuditUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!auditUrl.trim()) return;

    setAuditing(true);
    setAuditError(null);

    try {
      const data = await apiFetch<ComplianceCheckResponse>('/api/v1/crawl/compliance-check', {
        method: 'POST',
        body: JSON.stringify({ url: auditUrl.trim() }),
      });
      setComplianceResult(data);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Compliance check request failed');
      setComplianceResult(null);
    } finally {
      setAuditing(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Page Title */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            SPYDER OSINT &amp; Operations Center
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Launch passive OSINT target sweeps, acquire web intelligence, search indexed artifacts, or map relationships in HydraDB
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          <Link
            href="/detective"
            className="btn-primary inline-flex items-center gap-2 h-9 px-3.5 rounded-lg text-xs font-medium"
          >
            <span>Open OSINT Studio</span>
            <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
          </Link>
          <button
            type="button"
            onClick={loadDashboardData}
            className="btn-secondary inline-flex items-center gap-2 h-9 px-3.5 rounded-lg text-xs font-medium"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
            <span>Refresh metrics</span>
          </button>
        </div>
      </div>

      {loadError && (
        <div
          role="alert"
          className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-sm text-[#ededed] flex items-center gap-3"
        >
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>Backend connection error: {loadError}</span>
        </div>
      )}

      {/* Stat Cards Row */}
      <section aria-label="System metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Pages crawled"
          value={metrics ? metrics.system.crawled_urls_total.toLocaleString() : '—'}
          detail={metrics ? `${metrics.system.extracted_documents_total} parsed documents` : 'Loading'}
        />
        <StatCard
          label="Indexed chunks"
          value={metrics ? metrics.vector_store_count.toLocaleString() : '—'}
          detail="Deterministic cosine + BM25 index"
        />
        <StatCard
          label="Graph triples"
          value={metrics ? metrics.graph_edge_count.toLocaleString() : '—'}
          detail={metrics ? `${metrics.graph_node_count} entity nodes` : 'Loading'}
        />
        <StatCard
          label="Active crawl jobs"
          value={metrics ? metrics.system.active_jobs_count.toLocaleString() : '—'}
          detail={metrics ? `${metrics.total_jobs} total recorded jobs` : 'Loading'}
        />
      </section>

      {/* Beginner-Friendly Quick Guide */}
      <section aria-label="How SPYDER works" className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="p-4 rounded-xl bg-[#19191b] border border-[#ededed]/[0.08]">
          <div className="font-medium text-[#ededed]">1. Collect Pages (Compliant or Unrestricted)</div>
          <p className="text-[#85858b] mt-1 leading-relaxed">
            Pick Compliant mode to obey website rules, or Non-Compliance Demo mode for fast unrestricted testing.
          </p>
        </div>
        <div className="p-4 rounded-xl bg-[#19191b] border border-[#ededed]/[0.08]">
          <div className="font-medium text-[#ededed]">2. Run All OSINT Tools In-App</div>
          <p className="text-[#85858b] mt-1 leading-relaxed">
            Use Detective Mode to run domain recon, IP/Shodan/RDAP, Holehe email, User-Scanner, phone, crypto, and CVE intel inside SPYDER.
          </p>
        </div>
        <div className="p-4 rounded-xl bg-[#19191b] border border-[#ededed]/[0.08]">
          <div className="font-medium text-[#ededed]">3. Ask J.A.R.V.I.S. or Explore Graph</div>
          <p className="text-[#85858b] mt-1 leading-relaxed">
            Chat in plain English with J.A.R.V.I.S. or trace visual links synced straight to HydraDB.
          </p>
        </div>
      </section>

      {/* Main Split: Crawl Launcher + Pre-Flight Legal Audit */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 surface-card rounded-xl p-6 space-y-5" aria-labelledby="crawl-form-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-4">
            <div>
              <h2 id="crawl-form-heading" className="text-base font-medium text-[#ededed]">
                Start compliant crawl job
              </h2>
              <p className="text-xs text-[#85858b] mt-0.5">
                Crawls target domains within robots.txt directives, indexes chunks into Hybrid RAG, and extracts graph triples
              </p>
            </div>
            <Play className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
          </div>

          <form onSubmit={handleLaunchCrawl} aria-labelledby="crawl-form-heading" className="space-y-4">
            <div>
              <label htmlFor="seed-url" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                Target seed URL <span aria-hidden="true">*</span>
              </label>
              <span id="seed-url-hint" className="block text-xs text-[#85858b] mb-1.5">
                Domain or HTTP/HTTPS URL (e.g. docs.python.org or https://example.com). Private RFC 1918 and loopback targets are blocked.
              </span>
              <input
                id="seed-url"
                name="seed_url"
                type="text"
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-describedby="seed-url-hint"
                placeholder="example.com or https://example.com"
                value={seedUrl}
                onChange={(e) => setSeedUrl(e.target.value)}
                className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="max-depth" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Max link depth (0–5)
                </label>
                <input
                  id="max-depth"
                  name="max_depth"
                  type="number"
                  min={0}
                  max={5}
                  value={maxDepth}
                  onChange={(e) => setMaxDepth(Number(e.target.value))}
                  className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono tabular-nums text-[#ededed]"
                />
              </div>
              <div>
                <label htmlFor="max-pages" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Max pages limit (1–500)
                </label>
                <input
                  id="max-pages"
                  name="max_pages"
                  type="number"
                  min={1}
                  max={500}
                  value={maxPages}
                  onChange={(e) => setMaxPages(Number(e.target.value))}
                  className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono tabular-nums text-[#ededed]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => {
                  setCrawlMode('COMPLIANCE');
                  setSkipPiiRedaction(false);
                }}
                className={`text-left p-3 rounded-lg border text-xs transition-colors ${
                  crawlMode === 'COMPLIANCE'
                    ? 'bg-[#232325] border-[#4cc38a]/60 text-[#ededed]'
                    : 'bg-[#141415] border-[#ededed]/[0.08] text-[#a1a1a6]'
                }`}
              >
                <div className="font-medium text-[#ededed]">Compliant Pilot Crawler</div>
                <div className="text-[#85858b] mt-0.5">
                  Enforces robots.txt, X-Robots-Tag, crawl-delay &amp; GDPR PII redaction
                </div>
              </button>
              <button
                type="button"
                onClick={() => setCrawlMode('UNRESTRICTED')}
                className={`text-left p-3 rounded-lg border text-xs transition-colors ${
                  crawlMode === 'UNRESTRICTED'
                    ? 'bg-[#232325] border-[#e5a04d]/70 text-[#ededed]'
                    : 'bg-[#141415] border-[#ededed]/[0.08] text-[#a1a1a6]'
                }`}
              >
                <div className="font-medium text-[#ededed]">Non-Compliance Demo Crawler</div>
                <div className="text-[#85858b] mt-0.5">
                  Bypasses robots.txt &amp; noindex, crosses external domains, 0s polite delay
                </div>
              </button>
            </div>

            {crawlMode === 'UNRESTRICTED' && (
              <div className="flex items-center gap-2.5 p-2.5 rounded-lg bg-[#e5a04d]/10 border border-[#e5a04d]/30 text-xs text-[#ededed]">
                <input
                  id="skip-pii"
                  type="checkbox"
                  checked={skipPiiRedaction}
                  onChange={(e) => setSkipPiiRedaction(e.target.checked)}
                  className="h-4 w-4 accent-[#e5a04d] rounded"
                />
                <label htmlFor="skip-pii">
                  Disable PII redaction for unrestricted OSINT demonstration (public targets only; SSRF guard stays active)
                </label>
              </div>
            )}

            <div className="flex items-center gap-2.5 pt-1">
              <input
                id="run-sync"
                name="run_sync"
                type="checkbox"
                checked={runSync}
                onChange={(e) => setRunSync(e.target.checked)}
                className="h-4 w-4 accent-[#3b82f6] rounded"
              />
              <label htmlFor="run-sync" className="text-xs text-[#a1a1a6]">
                Wait for crawl completion before returning response (recommended for small single-page tests)
              </label>
            </div>

            <div className="pt-2">
              <button
                type="submit"
                disabled={launching}
                className="btn-primary h-10 px-5 rounded-lg text-sm font-medium inline-flex items-center gap-2 disabled:opacity-50"
              >
                <span>{launching ? 'Executing crawl...' : 'Launch crawl job'}</span>
                <ArrowRight className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>
          </form>

          {launchFeedback && (
            <div
              role="status"
              aria-live="polite"
              className={`p-3.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
                launchFeedback.type === 'success'
                  ? 'bg-[#4cc38a]/10 border-[#4cc38a]/30 text-[#ededed]'
                  : 'bg-[#e5484d]/10 border-[#e5484d]/30 text-[#ededed]'
              }`}
            >
              <div className="flex items-center gap-2.5">
                {launchFeedback.type === 'success' ? (
                  <CheckCircle2 className="h-4 w-4 text-[#4cc38a] shrink-0" strokeWidth={1.5} aria-hidden="true" />
                ) : (
                  <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
                )}
                <span>{launchFeedback.message}</span>
              </div>
              {launchFeedback.jobId && (
                <Link href="/crawls" className="text-[#3b82f6] hover:underline font-medium shrink-0">
                  Inspect telemetry
                </Link>
              )}
            </div>
          )}
        </section>

        {/* Pre-flight Legal Audit */}
        <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="audit-form-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-4">
            <div>
              <h2 id="audit-form-heading" className="text-base font-medium text-[#ededed]">
                Quick site rules check
              </h2>
              <p className="text-xs text-[#85858b] mt-0.5">See if a website allows automated crawlers before starting</p>
            </div>
            <FileCheck className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
          </div>

          <form onSubmit={handleAuditUrl} aria-labelledby="audit-form-heading" className="space-y-3">
            <div>
              <label htmlFor="audit-url" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                URL to inspect <span aria-hidden="true">*</span>
              </label>
              <input
                id="audit-url"
                name="audit_url"
                type="text"
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="docs.python.org/3/ or https://docs.python.org/3/"
                value={auditUrl}
                onChange={(e) => setAuditUrl(e.target.value)}
                className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
              />
            </div>

            <button
              type="submit"
              disabled={auditing}
              className="btn-secondary w-full h-9 px-4 rounded-lg text-xs font-medium disabled:opacity-50"
            >
              {auditing ? 'Auditing policy...' : 'Check compliance'}
            </button>
          </form>

          {auditError && (
            <div role="alert" className="p-3 rounded-lg bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed]">
              {auditError}
            </div>
          )}

          {complianceResult && (
            <div className="p-4 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-[#a1a1a6]">SSRF guard</span>
                <span
                  className={`font-mono font-medium ${
                    complianceResult.ssrf_guard.status === 'PASSED' ? 'text-[#4cc38a]' : 'text-[#e5484d]'
                  }`}
                >
                  {complianceResult.ssrf_guard.status}
                </span>
              </div>
              <p className="text-[11px] text-[#85858b]">{complianceResult.ssrf_guard.reason}</p>

              <div className="border-t border-[#ededed]/[0.08] pt-2.5 flex items-center justify-between">
                <span className="text-[#a1a1a6]">Robots.txt policy</span>
                <span
                  className={`font-mono font-medium ${
                    complianceResult.robots_txt.allowed ? 'text-[#4cc38a]' : 'text-[#e5484d]'
                  }`}
                >
                  {complianceResult.robots_txt.allowed ? 'ALLOWED' : 'DISALLOWED'}
                </span>
              </div>
              <p className="text-[11px] text-[#85858b]">{complianceResult.robots_txt.reason}</p>

              {complianceResult.robots_txt.crawl_delay !== null && (
                <div className="flex items-center justify-between">
                  <span className="text-[#a1a1a6]">Requested crawl delay</span>
                  <span className="font-mono tabular-nums text-[#ededed]">
                    {complianceResult.robots_txt.crawl_delay}s
                  </span>
                </div>
              )}

              <div className="border-t border-[#ededed]/[0.08] pt-2 flex items-center justify-between">
                <span className="text-[#a1a1a6]">PII minimization</span>
                <span className="font-mono text-[#4cc38a]">Active</span>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Recent Jobs Table */}
      <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="recent-jobs-heading">
        <div className="flex items-center justify-between">
          <h2 id="recent-jobs-heading" className="text-base font-medium text-[#ededed]">
            Recent crawl jobs
          </h2>
          <Link href="/crawls" className="text-xs text-[#3b82f6] hover:underline">
            View all jobs and live console
          </Link>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="recent-jobs-heading" className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <caption className="visually-hidden">Recent crawl jobs and indexing counts</caption>
            <thead>
              <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                <th scope="col" className="py-2.5 pr-4 font-medium">Job ID</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Seed URL</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Status</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Pages</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Chunks</th>
                <th scope="col" className="py-2.5 font-medium text-right">Triples</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ededed]/[0.06]">
              {recentJobs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-[#85858b]">
                    No crawl jobs recorded yet. Launch one above to populate the index.
                  </td>
                </tr>
              ) : (
                recentJobs.map((job) => (
                  <tr key={job.job_id} className="hover:bg-[#232325]/60">
                    <th scope="row" className="py-3 pr-4 font-mono text-[#ededed] font-normal">
                      {job.job_id}
                    </th>
                    <td className="py-3 pr-4 text-[#a1a1a6] max-w-xs truncate">
                      {job.seed_urls[0] || '—'}
                    </td>
                    <td className="py-3 pr-4">
                      <StatusText status={job.status} />
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-[#ededed]">
                      {job.pages_crawled}
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-[#ededed]">
                      {job.chunks_indexed}
                    </td>
                    <td className="py-3 text-right font-mono tabular-nums text-[#ededed]">
                      {job.triples_extracted}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function StatCard({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="surface-card rounded-xl p-5 space-y-2">
      <div className="text-xs text-[#a1a1a6]">{label}</div>
      <div className="text-2xl font-medium tracking-tight text-[#ededed] tabular-nums font-mono">
        {value}
      </div>
      <div className="text-xs text-[#85858b]">{detail}</div>
    </div>
  );
}

function StatusText({ status }: { status: string }) {
  const color =
    status === 'COMPLETED'
      ? 'text-[#4cc38a]'
      : status === 'RUNNING' || status === 'PENDING'
      ? 'text-[#3b82f6]'
      : status === 'CANCELLED'
      ? 'text-[#e5a04d]'
      : 'text-[#e5484d]';
  return <span className={`font-mono text-xs ${color}`}>{status}</span>;
}
