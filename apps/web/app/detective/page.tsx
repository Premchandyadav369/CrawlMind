'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Copy,
  Download,
  ExternalLink,
  FolderSearch,
  Globe,
  Play,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  apiFetch,
  type ArsenalTool,
  type DetectiveCaseSummary,
  type DetectiveDossier,
  type IdentityPivotResponse,
  type OsintArsenalResponse,
  type RunOsintToolResponse,
  type SweepRecord,
} from '../../lib/api';

type BucketTab = 'evidence' | 'domains' | 'entities' | 'contacts' | 'assets' | 'security' | 'osint';
type OsintRunnerKey = 'sweep' | 'domain' | 'username' | 'email' | 'ip' | 'phone' | 'crypto' | 'hash' | 'dork' | 'pivot';

const OSINT_RUNNERS: {
  key: OsintRunnerKey;
  label: string;
  placeholder: string;
  example: string;
  description: string;
}[] = [
  {
    key: 'sweep',
    label: 'Full Target Sweep',
    placeholder: 'Any domain, IP, email, @username, GitHub URL, CVE, phone, or wallet',
    example: 'github.com',
    description: 'Auto-classifies your target and runs multi-source passive OSINT + risk correlations + HydraDB graph sync in one sweep',
  },
  {
    key: 'domain',
    label: 'Domain & Subdomains',
    placeholder: 'github.com or https://example.org',
    example: 'github.com',
    description: 'CT subdomains (crt.sh + fallback), RDAP registration, DoH MX/SPF/DMARC, TLS, security headers & Shodan InternetDB',
  },
  {
    key: 'username',
    label: 'Username Scanner',
    placeholder: 'torvalds',
    example: 'torvalds',
    description: 'User-Scanner + Social-Analyzer confidence scoring across GitHub, npm, PyPI, GitLab, Reddit & public profiles',
  },
  {
    key: 'email',
    label: 'Email (Holehe)',
    placeholder: 'security@github.com',
    example: 'security@github.com',
    description: 'Holehe-style registration footprint, MX/SPF verification, PGP keyserver, Gravatar & optional Hudson Rock breach lookup',
  },
  {
    key: 'ip',
    label: 'IP / ASN / Ports',
    placeholder: '1.1.1.1 or domain host',
    example: '1.1.1.1',
    description: 'Public RDAP network allocation, Geo/ASN org, reverse PTR, Shodan InternetDB open ports, CPEs & CVEs',
  },
  {
    key: 'phone',
    label: 'Phone Inspector',
    placeholder: '+14155552671',
    example: '+14155552671',
    description: 'E.164 normalization, country calling code attribution, line format classification & safe messaging pivots',
  },
  {
    key: 'crypto',
    label: 'Crypto Wallet',
    placeholder: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 or bc1...',
    example: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    description: 'BTC / ETH / SOL / TRX / XMR wallet detection + live read-only public blockchain balance & tx count',
  },
  {
    key: 'hash',
    label: 'Hash & CVE Intel',
    placeholder: 'CVE-2024-3094 or SHA-256 / MD5 hash',
    example: 'CVE-2024-3094',
    description: 'Cryptographic hash identification + MalwareBazaar lookup, or live CIRCL CVE severity & description lookup',
  },
  {
    key: 'dork',
    label: 'OSINT Dorks',
    placeholder: 'github.com',
    example: 'github.com',
    description: 'Generates categorized exposed-document, API surface, code leak & CT/archive OSINT dork queries',
  },
  {
    key: 'pivot',
    label: 'Smart Cross-Pivot',
    placeholder: 'octocat or security@github.com',
    example: 'octocat',
    description: 'Auto-runs recursive email/handle discovery and syncs discovered identity edges into SPYDER Graph & HydraDB',
  },
];

export default function DetectivePage() {
  const [cases, setCases] = useState<DetectiveCaseSummary[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [dossier, setDossier] = useState<DetectiveDossier | null>(null);
  const [activeTab, setActiveTab] = useState<BucketTab>('evidence');
  const [error, setError] = useState<string | null>(null);

  // New investigation form
  const [title, setTitle] = useState('');
  const [targetsRaw, setTargetsRaw] = useState('');
  const [notes, setNotes] = useState('');
  const [maxDepth, setMaxDepth] = useState(3);
  const [maxPages, setMaxPages] = useState(25);
  const [maxDomains, setMaxDomains] = useState(12);
  const [followExternal, setFollowExternal] = useState(true);
  const [ignoreRobots, setIgnoreRobots] = useState(true);
  const [skipPii, setSkipPii] = useState(false);
  const [runRecon, setRunRecon] = useState(true);
  const [runSync, setRunSync] = useState(true);
  const [launching, setLaunching] = useState(false);
  const [caseFeedback, setCaseFeedback] = useState<string | null>(null);

  // Unified SPYDER OSINT Workbench + Arsenal Lab
  const [selectedRunner, setSelectedRunner] = useState<OsintRunnerKey>('sweep');
  const [workbenchTarget, setWorkbenchTarget] = useState('');
  const [sweepHops, setSweepHops] = useState(2);
  const [recentSweeps, setRecentSweeps] = useState<SweepRecord[]>([]);
  const [activeArsenalTool, setActiveArsenalTool] = useState<ArsenalTool | null>(null);
  const [runningWorkbench, setRunningWorkbench] = useState(false);
  const [workbenchError, setWorkbenchError] = useState<string | null>(null);
  const [workbenchResult, setWorkbenchResult] = useState<RunOsintToolResponse | null>(null);
  const [copiedQuery, setCopiedQuery] = useState<string | null>(null);

  const [identityTarget, setIdentityTarget] = useState('');
  const [includeHudson, setIncludeHudson] = useState(false);
  const [pivoting, setPivoting] = useState(false);
  const [pivotResult, setPivotResult] = useState<IdentityPivotResponse | null>(null);
  const [arsenalQuery, setArsenalQuery] = useState('');
  const [arsenalCategory, setArsenalCategory] = useState('');
  const [arsenalData, setArsenalData] = useState<OsintArsenalResponse | null>(null);

  const loadCases = useCallback(async () => {
    try {
      const list = await apiFetch<DetectiveCaseSummary[]>('/api/v1/detective/cases');
      setCases(list);
      if (list.length > 0) {
        setSelectedCaseId((prev) => prev || list[0].case_id);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch investigation cases');
    }
  }, []);

  const loadDossier = useCallback(async (caseId: string) => {
    try {
      const data = await apiFetch<DetectiveDossier>(`/api/v1/detective/cases/${caseId}/dossier`);
      setDossier(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load case dossier');
    }
  }, []);

  const loadArsenal = useCallback(async (q = '', category = '') => {
    try {
      const params = new URLSearchParams({ limit: '12' });
      if (q.trim()) params.set('q', q.trim());
      if (category.trim()) params.set('category', category.trim());
      const res = await apiFetch<OsintArsenalResponse>(`/api/v1/detective/osint/arsenal?${params.toString()}`);
      setArsenalData(res);
    } catch {
      // silent if offline
    }
  }, []);

  const loadSweeps = useCallback(async () => {
    try {
      const list = await apiFetch<SweepRecord[]>('/api/v1/detective/osint/sweeps?limit=12');
      setRecentSweeps(list);
    } catch {
      // silent
    }
  }, []);

  useEffect(() => {
    loadCases();
    loadArsenal();
    loadSweeps();
    if (typeof window !== 'undefined') {
      const qTarget = new URLSearchParams(window.location.search).get('target');
      if (qTarget) {
        setSelectedRunner('sweep');
        setWorkbenchTarget(qTarget);
      }
    }
  }, [loadCases, loadArsenal, loadSweeps]);

  useEffect(() => {
    if (!selectedCaseId) return;
    loadDossier(selectedCaseId);
    const timer = setInterval(() => {
      loadDossier(selectedCaseId);
      loadCases();
    }, 3000);
    return () => clearInterval(timer);
  }, [selectedCaseId, loadDossier, loadCases]);

  const handleStartInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetUrls = targetsRaw
      .split(/[\n,]+/)
      .map((u) => u.trim())
      .filter(Boolean);
    if (!title.trim() || targetUrls.length === 0) return;

    setLaunching(true);
    setError(null);
    try {
      const created = await apiFetch<DetectiveDossier>('/api/v1/detective/cases', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim(),
          target_urls: targetUrls,
          notes: notes.trim(),
          follow_external_links: followExternal,
          ignore_robots: ignoreRobots,
          skip_pii_redaction: skipPii,
          run_recon: runRecon,
          max_depth: Number(maxDepth),
          max_pages: Number(maxPages),
          max_domains: Number(maxDomains),
          run_sync: runSync,
        }),
      });
      setTitle('');
      setTargetsRaw('');
      setNotes('');
      setDossier(created);
      setSelectedCaseId(created.case.case_id);
      await loadCases();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start investigation');
    } finally {
      setLaunching(false);
    }
  };

  const handleDeleteCase = async (caseId: string) => {
    try {
      await apiFetch(`/api/v1/detective/cases/${caseId}`, { method: 'DELETE' });
      if (selectedCaseId === caseId) {
        setSelectedCaseId(null);
        setDossier(null);
      }
      await loadCases();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete case');
    }
  };

  const handleRunCaseRecon = async () => {
    if (!selectedCaseId) return;
    setCaseFeedback(null);
    setError(null);
    try {
      const res = await apiFetch<{ dossier: DetectiveDossier }>(
        `/api/v1/detective/cases/${selectedCaseId}/recon`,
        { method: 'POST' }
      );
      setDossier(res.dossier);
      setActiveTab('osint');
      setCaseFeedback('OSINT DNS, TLS & robots recon refreshed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OSINT recon failed');
    }
  };

  const handleSyncCaseHydraDB = async () => {
    if (!selectedCaseId) return;
    setCaseFeedback(null);
    setError(null);
    try {
      const res = await apiFetch<{ namespace: string; synced_triples: number }>(
        `/api/v1/detective/cases/${selectedCaseId}/sync-hydradb`,
        { method: 'POST' }
      );
      setCaseFeedback(`Synced ${res.synced_triples} case triples to HydraDB scope '${res.namespace}'.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'HydraDB case sync unavailable (enable HYDRADB_ENABLED)');
    }
  };

  const handleRunCaseIdentityPivots = async () => {
    if (!selectedCaseId) return;
    setCaseFeedback(null);
    setError(null);
    try {
      const res = await apiFetch<{ pivots: IdentityPivotResponse[]; dossier: DetectiveDossier }>(
        `/api/v1/detective/cases/${selectedCaseId}/identity-pivot`,
        { method: 'POST' }
      );
      setDossier(res.dossier);
      setActiveTab('osint');
      setCaseFeedback(`Executed ${res.pivots.length} Holehe/User-Scanner identity pivot(s) into HydraDB scope.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Identity pivot failed');
    }
  };

  const executeWorkbenchTool = async (
    runnerKey: OsintRunnerKey,
    targetValue: string,
    toolName?: string
  ) => {
    const cleaned = targetValue.trim();
    if (!cleaned) return;
    setRunningWorkbench(true);
    setWorkbenchError(null);
    try {
      const res = await apiFetch<RunOsintToolResponse>('/api/v1/detective/osint/run-tool', {
        method: 'POST',
        body: JSON.stringify({
          runner: runnerKey,
          target: cleaned,
          tool_name: toolName || '',
          sync_to_graph: true,
          include_hudson_rock: includeHudson,
          max_hops: sweepHops,
        }),
      });
      setWorkbenchResult(res);
      if (runnerKey === 'sweep') {
        await loadSweeps();
      }
    } catch (err) {
      setWorkbenchError(err instanceof Error ? err.message : 'OSINT module execution failed');
    } finally {
      setRunningWorkbench(false);
    }
  };

  const handleWorkbenchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await executeWorkbenchTool(selectedRunner, workbenchTarget, activeArsenalTool?.name);
  };

  const handleActivateArsenalTool = (tool: ArsenalTool) => {
    const runner = (tool.spyder_runner as OsintRunnerKey) || 'pivot';
    const runnerMeta = OSINT_RUNNERS.find((r) => r.key === runner) || OSINT_RUNNERS[0];
    setSelectedRunner(runner);
    setActiveArsenalTool(tool);
    setWorkbenchError(null);
    if (!workbenchTarget.trim()) {
      setWorkbenchTarget(tool.spyder_placeholder || runnerMeta.example);
    }
    const el = document.getElementById('osint-workbench');
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleIdentityPivotSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identityTarget.trim()) return;
    setPivoting(true);
    setError(null);
    try {
      const res = await apiFetch<IdentityPivotResponse>('/api/v1/detective/osint/identity-pivot', {
        method: 'POST',
        body: JSON.stringify({
          target: identityTarget.trim(),
          sync_to_graph: true,
          include_hudson_rock: includeHudson,
        }),
      });
      setPivotResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Identity scan failed');
    } finally {
      setPivoting(false);
    }
  };

  const buckets = dossier?.buckets;

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            SPYDER Detective Mode &amp; OSINT Studio
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Execute Domain, IP/Shodan/RDAP, Username, Holehe Email, Phone, Crypto, CVE/Hash, and Dork OSINT directly inside SPYDER, or run isolated multi-domain investigations synced to HydraDB
          </p>
        </div>

        <button
          type="button"
          onClick={() => {
            loadCases();
            if (selectedCaseId) loadDossier(selectedCaseId);
          }}
          className="btn-secondary h-9 px-3.5 rounded-lg text-xs font-medium inline-flex items-center gap-2 self-start sm:self-auto"
        >
          <RefreshCw className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
          <span>Refresh cases</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* SPYDER Interactive All-in-One OSINT Workbench */}
      <section id="osint-workbench" className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="workbench-heading">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#ededed]/[0.08] pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[#3b82f6]" strokeWidth={1.5} aria-hidden="true" />
            <div>
              <h2 id="workbench-heading" className="text-base font-medium text-[#ededed]">
                SPYDER Built-In OSINT Execution Workbench
              </h2>
              <p className="text-xs text-[#85858b]">
                All OSINT scanners run natively inside SPYDER (no external terminal required)
              </p>
            </div>
          </div>
          {activeArsenalTool && (
            <span className="inline-flex items-center gap-2 text-xs font-mono px-2.5 py-1 rounded bg-[#3b82f6]/15 border border-[#3b82f6]/30 text-[#ededed]">
              <Globe className="h-3.5 w-3.5 text-[#3b82f6]" />
              <span>Loaded Arsenal Tool: {activeArsenalTool.name}</span>
              <button
                type="button"
                onClick={() => setActiveArsenalTool(null)}
                className="text-[#85858b] hover:text-[#ededed]"
              >
                ×
              </button>
            </span>
          )}
        </div>

        {/* Runner Selector Tabs */}
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="OSINT Module Runners">
          {OSINT_RUNNERS.map((runner) => {
            const active = selectedRunner === runner.key;
            return (
              <button
                key={runner.key}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => {
                  setSelectedRunner(runner.key);
                  setWorkbenchError(null);
                }}
                className={`h-8 px-3 rounded-lg text-xs font-medium border transition-colors ${
                  active
                    ? 'bg-[#3b82f6] text-white border-[#3b82f6]'
                    : 'bg-[#19191b] text-[#a1a1a6] border-[#ededed]/[0.08] hover:text-[#ededed]'
                }`}
              >
                {runner.label}
              </button>
            );
          })}
        </div>

        <p className="text-xs text-[#a1a1a6]">
          {OSINT_RUNNERS.find((r) => r.key === selectedRunner)?.description}
        </p>

        <form onSubmit={handleWorkbenchSubmit} className="space-y-3">
          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder={OSINT_RUNNERS.find((r) => r.key === selectedRunner)?.placeholder}
              value={workbenchTarget}
              onChange={(e) => setWorkbenchTarget(e.target.value)}
              className="flex-1 h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono text-[#ededed] placeholder-[#85858b]"
            />
            {selectedRunner === 'sweep' && (
              <select
                aria-label="Multi-hop pivot depth"
                value={sweepHops}
                onChange={(e) => setSweepHops(Number(e.target.value))}
                className="h-10 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs font-mono text-[#ededed]"
              >
                <option value={1}>1 hop (Direct)</option>
                <option value={2}>2 hops (Auto-Pivot)</option>
                <option value={3}>3 hops (Deep Pivot)</option>
              </select>
            )}
            <button
              type="button"
              onClick={() => {
                const ex = OSINT_RUNNERS.find((r) => r.key === selectedRunner)?.example || 'github.com';
                setWorkbenchTarget(ex);
                executeWorkbenchTool(selectedRunner, ex, activeArsenalTool?.name);
              }}
              disabled={runningWorkbench}
              className="btn-secondary h-10 px-3.5 rounded-lg text-xs font-medium whitespace-nowrap disabled:opacity-50"
            >
              Try example
            </button>
            <button
              type="submit"
              disabled={runningWorkbench}
              className="btn-primary h-10 px-5 rounded-lg text-xs font-medium inline-flex items-center justify-center gap-2 whitespace-nowrap disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              <span>{runningWorkbench ? 'Running in SPYDER...' : 'Run in SPYDER'}</span>
            </button>
          </div>
        </form>

        {workbenchError && (
          <div role="alert" className="p-3 rounded-lg bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed]">
            {workbenchError}
          </div>
        )}

        {workbenchResult && (
          <div className="p-4 rounded-xl bg-[#141415] border border-[#ededed]/[0.08] space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#ededed]/[0.08] pb-2">
              <div className="font-mono text-[#ededed]">
                <span className="text-[#4cc38a]">{workbenchResult.tool_name}</span> · target{' '}
                <span className="text-[#3b82f6]">{workbenchResult.target}</span>
              </div>
              <span className="text-[11px] font-mono text-[#85858b] uppercase">
                runner: {workbenchResult.runner}
              </span>
            </div>

            {workbenchResult.runner === 'sweep' && (
              <div className="space-y-2.5">
                <div className="flex flex-wrap gap-3 font-mono text-[#a1a1a6]">
                  <span>
                    Detected Type:{' '}
                    <strong className="text-[#ededed] uppercase">
                      {String(workbenchResult.result.detected_type ?? 'unknown')}
                    </strong>
                  </span>
                  <span>
                    Graph Triples Synced:{' '}
                    <strong className="text-[#4cc38a]">
                      +{String(workbenchResult.result.graph_triples_synced ?? 0)}
                    </strong>
                  </span>
                  <span>
                    HydraDB Scope:{' '}
                    <strong className="text-[#3b82f6]">
                      {String(workbenchResult.result.hydradb_namespace ?? 'default')}
                    </strong>
                  </span>
                </div>
                {Boolean((workbenchResult.result.sections as Record<string, unknown> | undefined)?.github_dossier) && (
                  <div className="p-3 rounded-lg bg-[#0f0f10] border border-[#ededed]/[0.06] space-y-1 font-mono text-[#a1a1a6]">
                    {(() => {
                      const gd = (workbenchResult.result.sections as Record<string, Record<string, unknown>>).github_dossier;
                      return (
                        <>
                          <div className="text-[#ededed]">
                            GitHub: {String(gd.name ?? gd.login)} · Repos: {String(gd.public_repos ?? 0)} · Followers: {String(gd.followers ?? 0)}
                          </div>
                          {gd.blog ? <div className="text-[#3b82f6]">Website Pivot: {String(gd.blog)}</div> : null}
                        </>
                      );
                    })()}
                  </div>
                )}
              </div>
            )}

            {workbenchResult.runner === 'domain' && (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-3 font-mono text-[#a1a1a6]">
                  <span>HTTP: {String((workbenchResult.result as Record<string, unknown>).http_status ?? 'N/A')}</span>
                  <span>
                    Header Grade:{' '}
                    <strong className="text-[#4cc38a]">
                      {String(((workbenchResult.result.security_posture as Record<string, unknown>) || {}).grade ?? 'N/A')}
                    </strong>
                  </span>
                  <span>
                    Subdomains: {Array.isArray(workbenchResult.result.ct_subdomains) ? workbenchResult.result.ct_subdomains.length : 0}
                  </span>
                </div>
                {Array.isArray(workbenchResult.result.ct_subdomains) && workbenchResult.result.ct_subdomains.length > 0 && (
                  <div className="font-mono text-[#3b82f6]">
                    {(workbenchResult.result.ct_subdomains as string[]).slice(0, 12).join(', ')}
                  </div>
                )}
              </div>
            )}

            {workbenchResult.runner === 'username' && (
              <div className="flex flex-wrap gap-1.5">
                {((workbenchResult.result.found_profiles as { site: string; url: string; score?: number }[]) || []).map((p) => (
                  <a
                    key={p.site}
                    href={p.url}
                    target="_blank"
                    rel="noreferrer"
                    className="px-2.5 py-1 rounded bg-[#232325] border border-[#ededed]/[0.08] font-mono text-[#3b82f6] hover:underline"
                  >
                    {p.site} {typeof p.score === 'number' ? `(${p.score}%)` : ''}
                  </a>
                ))}
                {(!Array.isArray(workbenchResult.result.found_profiles) || workbenchResult.result.found_profiles.length === 0) && (
                  <span className="text-[#85858b]">No matching public profiles detected.</span>
                )}
              </div>
            )}

            {workbenchResult.runner === 'email' && (
              <div className="space-y-2">
                <div className="font-mono text-[#a1a1a6]">
                  Provider: {String(workbenchResult.result.mail_provider ?? 'unknown')} · Disposable:{' '}
                  {String(workbenchResult.result.is_disposable ?? false)} · Hits:{' '}
                  {String(workbenchResult.result.registered_count ?? 0)}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {((workbenchResult.result.checks as { service: string; exists: boolean }[]) || []).map((c) => (
                    <span
                      key={c.service}
                      className={`px-2 py-1 rounded font-mono border ${
                        c.exists
                          ? 'bg-[#4cc38a]/15 border-[#4cc38a]/35 text-[#4cc38a]'
                          : 'bg-[#232325] border-[#ededed]/[0.06] text-[#85858b]'
                      }`}
                    >
                      {c.service}: {c.exists ? 'FOUND' : 'no'}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {workbenchResult.runner === 'dork' && Array.isArray(workbenchResult.result.dork_groups) && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {(workbenchResult.result.dork_groups as { category: string; queries: string[] }[]).map((grp) => (
                  <div key={grp.category} className="p-3 rounded-lg bg-[#0f0f10] border border-[#ededed]/[0.06] space-y-1.5">
                    <div className="font-medium text-[#ededed]">{grp.category}</div>
                    {grp.queries.map((q) => (
                      <div key={q} className="flex items-center justify-between gap-2 font-mono text-[11px] text-[#a1a1a6]">
                        <span className="truncate">{q}</span>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard?.writeText(q);
                            setCopiedQuery(q);
                          }}
                          className="shrink-0 text-[#3b82f6] hover:underline inline-flex items-center gap-1"
                        >
                          <Copy className="h-3 w-3" />
                          <span>{copiedQuery === q ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            )}

            <pre className="p-3 rounded-lg bg-[#0a0a0b] border border-[#ededed]/[0.06] text-[11px] font-mono text-[#a1a1a6] overflow-x-auto max-h-60">
              {JSON.stringify(workbenchResult.result, null, 2)}
            </pre>
          </div>
        )}

        {recentSweeps.length > 0 && (
          <div className="pt-2 border-t border-[#ededed]/[0.06] space-y-2">
            <div className="text-[11px] font-mono text-[#85858b] uppercase">
              Persisted Sweep Dossiers ({recentSweeps.length})
            </div>
            <div className="flex flex-wrap gap-2">
              {recentSweeps.map((sw) => (
                <button
                  key={sw.sweep_id}
                  type="button"
                  onClick={() =>
                    setWorkbenchResult({
                      tool_name: 'Persisted SPYDER Sweep',
                      runner: 'sweep',
                      target: sw.input,
                      result: sw as unknown as Record<string, unknown>,
                    })
                  }
                  className="px-2.5 py-1 rounded bg-[#19191b] border border-[#ededed]/[0.08] text-xs font-mono text-[#a1a1a6] hover:text-[#ededed]"
                >
                  {sw.input} <span className="text-[#3b82f6]">[{sw.detected_type}]</span> +{sw.graph_triples_synced}
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Top Layout: New Investigation Launcher + Case List */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <section className="lg:col-span-2 surface-card rounded-xl p-6 space-y-4" aria-labelledby="new-case-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-3">
            <div className="flex items-center gap-2">
              <FolderSearch className="h-4 w-4 text-[#3b82f6]" strokeWidth={1.5} aria-hidden="true" />
              <h2 id="new-case-heading" className="text-base font-medium text-[#ededed]">
                Open new investigation case
              </h2>
            </div>
            <span className="text-xs font-mono text-[#85858b]">SSRF protected</span>
          </div>

          <form onSubmit={handleStartInvestigation} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="case-title" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Case title <span aria-hidden="true">*</span>
                </label>
                <input
                  id="case-title"
                  type="text"
                  required
                  placeholder="Domain infrastructure trace"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
                />
              </div>
              <div>
                <label htmlFor="case-notes" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Investigator notes
                </label>
                <input
                  id="case-notes"
                  type="text"
                  placeholder="Scope, hypothesis, or target focus"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
                />
              </div>
            </div>

            <div>
              <label htmlFor="case-targets" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                Target seed URLs (one per line or comma-separated) <span aria-hidden="true">*</span>
              </label>
              <textarea
                id="case-targets"
                rows={2}
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="example.org or https://example.org"
                value={targetsRaw}
                onChange={(e) => setTargetsRaw(e.target.value)}
                className="w-full p-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono text-[#ededed] placeholder-[#85858b]"
              />
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label htmlFor="inv-depth" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Max depth (0–10)
                </label>
                <input
                  id="inv-depth"
                  type="number"
                  min={0}
                  max={10}
                  value={maxDepth}
                  onChange={(e) => setMaxDepth(Number(e.target.value))}
                  className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs font-mono tabular-nums text-[#ededed]"
                />
              </div>
              <div>
                <label htmlFor="inv-pages" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Max pages (1–500)
                </label>
                <input
                  id="inv-pages"
                  type="number"
                  min={1}
                  max={500}
                  value={maxPages}
                  onChange={(e) => setMaxPages(Number(e.target.value))}
                  className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs font-mono tabular-nums text-[#ededed]"
                />
              </div>
              <div>
                <label htmlFor="inv-domains" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                  Max domains (1–50)
                </label>
                <input
                  id="inv-domains"
                  type="number"
                  min={1}
                  max={50}
                  value={maxDomains}
                  onChange={(e) => setMaxDomains(Number(e.target.value))}
                  className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs font-mono tabular-nums text-[#ededed]"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-5 pt-1 text-xs text-[#a1a1a6]">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={followExternal}
                  onChange={(e) => setFollowExternal(e.target.checked)}
                  className="h-4 w-4 accent-[#3b82f6] rounded"
                />
                <span>Cross-domain link pivot</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ignoreRobots}
                  onChange={(e) => setIgnoreRobots(e.target.checked)}
                  className="h-4 w-4 accent-[#3b82f6] rounded"
                />
                <span>Unrestricted demo crawl (override robots.txt)</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={runRecon}
                  onChange={(e) => setRunRecon(e.target.checked)}
                  className="h-4 w-4 accent-[#3b82f6] rounded"
                />
                <span>Passive OSINT recon (DNS/TLS/robots)</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={skipPii}
                  onChange={(e) => setSkipPii(e.target.checked)}
                  className="h-4 w-4 accent-[#e5a04d] rounded"
                />
                <span>Keep unredacted strings (demo)</span>
              </label>

              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={runSync}
                  onChange={(e) => setRunSync(e.target.checked)}
                  className="h-4 w-4 accent-[#3b82f6] rounded"
                />
                <span>Execute synchronously</span>
              </label>
            </div>

            <button
              type="submit"
              disabled={launching}
              className="btn-primary h-10 px-5 rounded-lg text-sm font-medium inline-flex items-center gap-2 disabled:opacity-50"
            >
              <Play className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              <span>{launching ? 'Investigating...' : 'Run investigation'}</span>
            </button>
          </form>
        </section>

        {/* Separated Cases Switcher */}
        <aside className="surface-card rounded-xl p-5 space-y-3" aria-labelledby="cases-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-3">
            <h2 id="cases-heading" className="text-sm font-medium text-[#ededed]">
              Isolated cases ({cases.length})
            </h2>
          </div>

          <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
            {cases.length === 0 ? (
              <p className="text-xs text-[#85858b] py-4">
                No cases yet. Start a new investigation to isolate domains, contacts, entities, and assets.
              </p>
            ) : (
              cases.map((c) => {
                const isSelected = c.case_id === selectedCaseId;
                return (
                  <div
                    key={c.case_id}
                    className={`p-3 rounded-lg border text-xs flex items-start justify-between gap-2 ${
                      isSelected
                        ? 'bg-[#232325] border-[#3b82f6]/60'
                        : 'bg-[#141415] border-[#ededed]/[0.08]'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => setSelectedCaseId(c.case_id)}
                      className="text-left flex-1 min-w-0 space-y-1"
                    >
                      <div className="font-medium text-[#ededed] truncate">{c.title}</div>
                      <div className="font-mono text-[11px] text-[#85858b]">
                        {c.case_id} · {c.status}
                      </div>
                      <div className="font-mono text-[11px] text-[#a1a1a6] tabular-nums">
                        {c.pages_crawled} pages · {c.discovered_domains} domains
                      </div>
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete case ${c.title}`}
                      onClick={() => handleDeleteCase(c.case_id)}
                      className="p-1.5 rounded text-[#85858b] hover:text-[#e5484d]"
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </aside>
      </div>

      {/* Separated Intelligence Dossier Workspace */}
      {dossier && buckets && (
        <section className="surface-card rounded-xl p-6 space-y-6" aria-labelledby="dossier-heading">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#ededed]/[0.08] pb-4">
            <div>
              <h2 id="dossier-heading" className="text-lg font-medium text-[#ededed]">
                Case dossier: {dossier.case.title}
              </h2>
              <p className="text-xs font-mono text-[#85858b] mt-1">
                {dossier.case.case_id} · status {dossier.case.status} · {dossier.case.pages_crawled} crawled ·{' '}
                {buckets.domains.items.length} domains · {buckets.entities.triples.length} triples
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleRunCaseRecon}
                className="btn-secondary h-8 px-3 rounded-lg text-xs"
              >
                Run OSINT Recon
              </button>
              <button
                type="button"
                onClick={handleRunCaseIdentityPivots}
                className="btn-secondary h-8 px-3 rounded-lg text-xs"
              >
                Pivot Contacts
              </button>
              <button
                type="button"
                onClick={handleSyncCaseHydraDB}
                className="btn-secondary h-8 px-3 rounded-lg text-xs"
              >
                Sync Case to HydraDB
              </button>
              <a
                href={`/api/v1/detective/cases/${dossier.case.case_id}/export?format=md`}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary h-8 px-3 rounded-lg text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                <span>Markdown dossier</span>
              </a>
              <a
                href={`/api/v1/detective/cases/${dossier.case.case_id}/export?format=json`}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary h-8 px-3 rounded-lg text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                <span>JSON</span>
              </a>
              <a
                href={`/api/v1/detective/cases/${dossier.case.case_id}/export?format=stix`}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary h-8 px-3 rounded-lg text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5 text-[#3b82f6]" strokeWidth={1.5} aria-hidden="true" />
                <span>STIX 2.1</span>
              </a>
              <a
                href={`/api/v1/detective/cases/${dossier.case.case_id}/export?format=csv`}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary h-8 px-3 rounded-lg text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                <span>CSV</span>
              </a>
              <a
                href={`/api/v1/detective/cases/${dossier.case.case_id}/export?format=html`}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary h-8 px-3 rounded-lg text-xs inline-flex items-center gap-1.5"
              >
                <Download className="h-3.5 w-3.5 text-[#4cc38a]" strokeWidth={1.5} aria-hidden="true" />
                <span>HTML Report</span>
              </a>
            </div>
          </div>

          {caseFeedback && (
            <div className="p-3 rounded-lg bg-[#4cc38a]/10 border border-[#4cc38a]/30 text-xs font-mono text-[#ededed]">
              {caseFeedback}
            </div>
          )}

          {/* Bucket Tabs */}
          <div role="tablist" aria-label="Separated intelligence buckets" className="flex flex-wrap gap-2 border-b border-[#ededed]/[0.08] pb-3">
            {(
              [
                ['evidence', `Evidence (${buckets.evidence.length})`],
                ['domains', `Domains (${buckets.domains.items.length})`],
                ['entities', `Entities (${buckets.entities.unique_entities.length})`],
                [
                  'contacts',
                  `Contacts (${
                    buckets.contacts.emails.length +
                    buckets.contacts.phones.length +
                    buckets.contacts.social_profiles.length
                  })`,
                ],
                [
                  'assets',
                  `Assets & Data (${
                    buckets.assets.files.length +
                    buckets.assets.feeds.length +
                    buckets.assets.json_ld.length +
                    buckets.assets.tables.length
                  })`,
                ],
                ['security', `Security (${buckets.security_signals.length})`],
                [
                  'osint',
                  `OSINT & HydraDB (${
                    (buckets.osint?.recon_reports?.length || 0) +
                    (buckets.osint?.ioc_findings?.length || 0)
                  })`,
                ],
              ] as [BucketTab, string][]
            ).map(([tabKey, label]) => (
              <button
                key={tabKey}
                type="button"
                role="tab"
                aria-selected={activeTab === tabKey}
                onClick={() => setActiveTab(tabKey)}
                className={`h-8 px-3 rounded-lg text-xs font-medium transition-colors ${
                  activeTab === tabKey
                    ? 'bg-[#232325] text-[#ededed] border border-[#3b82f6]/60'
                    : 'text-[#a1a1a6] hover:text-[#ededed] hover:bg-[#232325]/60'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* Tab Panels */}
          {activeTab === 'evidence' && (
            <div className="space-y-3">
              {buckets.evidence.length === 0 ? (
                <p className="text-xs text-[#85858b]">No pages crawled yet for this case.</p>
              ) : (
                buckets.evidence.map((ev, i) => (
                  <article key={i} className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <h3 className="text-sm font-medium text-[#ededed]">{ev.title}</h3>
                        <a
                          href={ev.url}
                          target="_blank"
                          rel="noreferrer"
                          className="text-xs font-mono text-[#3b82f6] hover:underline inline-flex items-center gap-1 mt-0.5"
                        >
                          <span>{ev.url}</span>
                          <ExternalLink className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                        </a>
                      </div>
                      <span className="text-xs font-mono text-[#85858b] tabular-nums shrink-0">
                        Depth {ev.depth} · {ev.word_count} words · {ev.links_count} links
                      </span>
                    </div>
                    <p className="text-xs text-[#a1a1a6] leading-relaxed">{ev.summary}</p>
                  </article>
                ))
              )}
            </div>
          )}

          {activeTab === 'domains' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div tabIndex={0} role="region" aria-label="Discovered domains" className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <caption className="visually-hidden">Discovered and referenced domains</caption>
                  <thead>
                    <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                      <th scope="col" className="py-2 pr-4 font-medium">Domain</th>
                      <th scope="col" className="py-2 pr-4 font-medium">Role</th>
                      <th scope="col" className="py-2 pr-4 font-medium text-right">Crawled</th>
                      <th scope="col" className="py-2 font-medium text-right">Refs</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ededed]/[0.06]">
                    {buckets.domains.items.map((d) => (
                      <tr key={d.domain}>
                        <th scope="row" className="py-2.5 pr-4 font-mono font-normal text-[#ededed]">{d.domain}</th>
                        <td className="py-2.5 pr-4 text-[#a1a1a6]">{d.role}</td>
                        <td className="py-2.5 pr-4 text-right font-mono tabular-nums">{d.pages_crawled}</td>
                        <td className="py-2.5 text-right font-mono tabular-nums">{d.external_refs}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div tabIndex={0} role="region" aria-label="Cross-domain links" className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <caption className="visually-hidden">Cross-domain outbound edges</caption>
                  <thead>
                    <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                      <th scope="col" className="py-2 pr-4 font-medium">Source domain</th>
                      <th scope="col" className="py-2 font-medium">Referenced domain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ededed]/[0.06]">
                    {buckets.domains.cross_domain_links.length === 0 ? (
                      <tr>
                        <td colSpan={2} className="py-4 text-[#85858b]">No cross-domain edges detected.</td>
                      </tr>
                    ) : (
                      buckets.domains.cross_domain_links.map((edge, idx) => (
                        <tr key={idx}>
                          <td className="py-2.5 pr-4 font-mono text-[#ededed]">{edge.source}</td>
                          <td className="py-2.5 font-mono text-[#3b82f6]">{edge.target}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === 'entities' && (
            <div className="space-y-4">
              <div className="flex flex-wrap gap-2">
                {buckets.entities.unique_entities.map((ent) => (
                  <span key={ent} className="px-2.5 py-1 rounded-md bg-[#232325] border border-[#ededed]/[0.08] text-xs font-mono text-[#ededed]">
                    {ent}
                  </span>
                ))}
              </div>

              <div tabIndex={0} role="region" aria-label="Case entity triples" className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <caption className="visually-hidden">Case-scoped entity triples</caption>
                  <thead>
                    <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                      <th scope="col" className="py-2 pr-4 font-medium">Subject</th>
                      <th scope="col" className="py-2 pr-4 font-medium">Predicate</th>
                      <th scope="col" className="py-2 pr-4 font-medium">Object</th>
                      <th scope="col" className="py-2 font-medium">Source URL</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#ededed]/[0.06]">
                    {buckets.entities.triples.map((t, idx) => (
                      <tr key={idx}>
                        <th scope="row" className="py-2.5 pr-4 font-normal text-[#ededed]">{t.subject}</th>
                        <td className="py-2.5 pr-4 font-mono text-[#3b82f6]">{t.predicate}</td>
                        <td className="py-2.5 pr-4 text-[#ededed]">{t.object}</td>
                        <td className="py-2.5 font-mono text-[#85858b] truncate max-w-xs">{t.source_url}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === 'contacts' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">Public emails ({buckets.contacts.emails.length})</h3>
                {buckets.contacts.emails.length === 0 ? (
                  <p className="text-[#85858b]">None discovered.</p>
                ) : (
                  <ul className="space-y-1.5 font-mono">
                    {buckets.contacts.emails.map((e, i) => (
                      <li key={i} className="text-[#ededed]">
                        {e.value} <span className="text-[#85858b]">({e.domain})</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">Social profiles ({buckets.contacts.social_profiles.length})</h3>
                {buckets.contacts.social_profiles.length === 0 ? (
                  <p className="text-[#85858b]">None discovered.</p>
                ) : (
                  <ul className="space-y-1.5 font-mono">
                    {buckets.contacts.social_profiles.map((s, i) => (
                      <li key={i} className="truncate">
                        <a href={s.url} target="_blank" rel="noreferrer" className="text-[#3b82f6] hover:underline">
                          {s.url}
                        </a>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">Handles ({buckets.contacts.handles.length})</h3>
                <p className="font-mono text-[#a1a1a6]">
                  {buckets.contacts.handles.map((h) => h.value).join(', ') || 'None discovered.'}
                </p>
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">Phone links ({buckets.contacts.phones.length})</h3>
                <p className="font-mono text-[#a1a1a6]">
                  {buckets.contacts.phones.map((p) => p.value).join(', ') || 'None discovered.'}
                </p>
              </div>
            </div>
          )}

          {activeTab === 'assets' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">Linked files ({buckets.assets.files.length})</h3>
                {buckets.assets.files.length === 0 ? (
                  <p className="text-[#85858b]">No document assets found.</p>
                ) : (
                  <ul className="space-y-1 font-mono">
                    {buckets.assets.files.map((f, i) => (
                      <li key={i} className="truncate">
                        <a href={f.url} target="_blank" rel="noreferrer" className="text-[#3b82f6] hover:underline">
                          {f.url}
                        </a>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">External script hosts ({buckets.assets.script_hosts.length})</h3>
                <p className="font-mono text-[#a1a1a6]">
                  {Array.from(new Set(buckets.assets.script_hosts.map((s) => s.host))).join(', ') || 'None detected.'}
                </p>
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2 md:col-span-2">
                <h3 className="font-medium text-[#ededed]">
                  Structured data: {buckets.assets.json_ld.length} JSON-LD schemas · {buckets.assets.tables.length} HTML tables
                </h3>
                {buckets.assets.json_ld.slice(0, 3).map((item, i) => (
                  <pre key={i} className="p-3 rounded bg-[#0f0f10] font-mono text-[11px] text-[#a1a1a6] overflow-x-auto">
                    {JSON.stringify(item.schema, null, 2)}
                  </pre>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'security' && (
            <div tabIndex={0} role="region" aria-label="Security headers" className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <caption className="visually-hidden">Target HTTP and security header observations</caption>
                <thead>
                  <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                    <th scope="col" className="py-2 pr-4 font-medium">URL</th>
                    <th scope="col" className="py-2 pr-4 font-medium">Status</th>
                    <th scope="col" className="py-2 pr-4 font-medium">TLS</th>
                    <th scope="col" className="py-2 pr-4 font-medium">HSTS</th>
                    <th scope="col" className="py-2 pr-4 font-medium">CSP</th>
                    <th scope="col" className="py-2 font-medium">Server</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#ededed]/[0.06]">
                  {buckets.security_signals.map((sig, idx) => (
                    <tr key={idx}>
                      <th scope="row" className="py-2.5 pr-4 font-mono font-normal text-[#ededed] max-w-xs truncate">
                        {sig.url}
                      </th>
                      <td className="py-2.5 pr-4 font-mono tabular-nums">{sig.status_code}</td>
                      <td className="py-2.5 pr-4 font-mono">{sig.https ? 'HTTPS' : 'HTTP'}</td>
                      <td className="py-2.5 pr-4 font-mono">{sig.hsts ? 'Yes' : 'No'}</td>
                      <td className="py-2.5 pr-4 font-mono">{sig.csp ? 'Yes' : 'No'}</td>
                      <td className="py-2.5 font-mono text-[#a1a1a6]">{sig.server || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {activeTab === 'osint' && buckets.osint && (
            <div className="space-y-4 text-xs">
              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <span className="text-[#a1a1a6]">Isolated HydraDB Case Namespace: </span>
                  <span className="font-mono text-[#3b82f6]">{buckets.osint.hydradb_namespace || 'default'}</span>
                </div>
                <div>
                  <span className="text-[#a1a1a6]">Detected Tech Stack: </span>
                  <span className="font-mono text-[#ededed]">
                    {buckets.osint.tech_stack.length > 0 ? buckets.osint.tech_stack.join(', ') : 'None observed'}
                  </span>
                </div>
              </div>

              <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <h3 className="font-medium text-[#ededed]">
                  Exposed IOC &amp; secret pattern signals ({buckets.osint.ioc_findings.length})
                </h3>
                {buckets.osint.ioc_findings.length === 0 ? (
                  <p className="text-[#85858b]">No exposed key/IOC patterns detected in crawled text.</p>
                ) : (
                  <ul className="space-y-1.5 font-mono">
                    {buckets.osint.ioc_findings.map((ioc, idx) => (
                      <li key={idx} className="text-[#e5a04d]">
                        [{ioc.kind}] {ioc.evidence} <span className="text-[#85858b]">({ioc.source_url})</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="space-y-3">
                <h3 className="font-medium text-[#ededed]">
                  DNS, TLS &amp; robots.txt infrastructure recon ({buckets.osint.recon_reports.length})
                </h3>
                {buckets.osint.recon_reports.length === 0 ? (
                  <p className="text-[#85858b]">Click &quot;Run OSINT Recon&quot; above to probe DNS, TLS, and robots routes.</p>
                ) : (
                  buckets.osint.recon_reports.map((rep, idx) => (
                    <div key={idx} className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[#ededed]">{rep.domain}</span>
                        <span className="font-mono text-[#4cc38a]">
                          HTTP {rep.http_status ?? 'N/A'} · Security Grade {rep.security_posture?.grade ?? 'N/A'}
                        </span>
                      </div>
                      <div className="font-mono text-[#a1a1a6]">
                        Resolved IPs: {(rep.dns_tls?.ips || []).join(', ') || 'None'}
                      </div>
                      {rep.dns_tls?.tls && (
                        <div className="font-mono text-[#a1a1a6]">
                          TLS Issuer: {rep.dns_tls.tls.issuer || 'Unknown'} · Expires: {rep.dns_tls.tls.not_after || 'N/A'}
                        </div>
                      )}
                      {rep.robots_intelligence && rep.robots_intelligence.disallowed_paths.length > 0 && (
                        <div className="text-[#a1a1a6]">
                          <span className="text-[#ededed]">Disallowed robots.txt routes: </span>
                          <span className="font-mono">
                            {rep.robots_intelligence.disallowed_paths.slice(0, 10).join(', ')}
                          </span>
                        </div>
                      )}
                      {rep.rdap?.registrar && (
                        <div className="font-mono text-[#a1a1a6]">
                          RDAP Registrar: {rep.rdap.registrar}
                          {rep.rdap.registered_at ? ` · Created ${rep.rdap.registered_at.slice(0, 10)}` : ''}
                        </div>
                      )}
                      {rep.dns_doh && (
                        <div className="font-mono text-[#a1a1a6]">
                          Email Auth: SPF={rep.dns_doh.spf_present ? 'Yes' : 'No'} · DMARC={rep.dns_doh.dmarc?.length ? 'Yes' : 'No'} · MX={(rep.dns_doh.mx || []).length}
                        </div>
                      )}
                      {rep.ct_subdomains && rep.ct_subdomains.length > 0 && (
                        <div className="text-[#a1a1a6]">
                          <span className="text-[#ededed]">CT Subdomains ({rep.ct_subdomains.length}): </span>
                          <span className="font-mono text-[#3b82f6]">
                            {rep.ct_subdomains.slice(0, 10).join(', ')}
                          </span>
                        </div>
                      )}
                      {rep.shodan_internetdb && rep.shodan_internetdb.some((s) => (s.ports || []).length > 0 || (s.vulns || []).length > 0) && (
                        <div className="space-y-1 font-mono text-[#a1a1a6]">
                          {rep.shodan_internetdb.map((s) => (
                            <div key={s.ip}>
                              Shodan InternetDB [{s.ip}]: ports={(s.ports || []).join(', ') || 'none'}
                              {s.vulns && s.vulns.length > 0 && (
                                <span className="text-[#e5484d]"> · CVEs={s.vulns.slice(0, 5).join(', ')}</span>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                      {rep.security_txt?.found && (
                        <div className="font-mono text-[#4cc38a]">
                          security.txt: {(rep.security_txt.contacts || []).join(', ')}
                        </div>
                      )}
                      {rep.wayback_snapshots && rep.wayback_snapshots.length > 0 && (
                        <div className="text-[#a1a1a6]">
                          <span className="text-[#ededed]">Wayback snapshots ({rep.wayback_snapshots.length}): </span>
                          <span className="font-mono">
                            {rep.wayback_snapshots.slice(0, 4).map((w) => w.url).join(' · ')}
                          </span>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>

              {buckets.osint.correlations && buckets.osint.correlations.length > 0 && (
                <div className="space-y-2.5">
                  <h3 className="font-medium text-[#ededed]">
                    Automated Risk Correlations ({buckets.osint.correlations.length})
                  </h3>
                  {buckets.osint.correlations.map((corr) => (
                    <div
                      key={corr.rule_id}
                      className={`p-3.5 rounded-lg border space-y-1.5 ${
                        corr.risk === 'HIGH'
                          ? 'bg-[#e5484d]/10 border-[#e5484d]/35'
                          : corr.risk === 'MEDIUM'
                          ? 'bg-[#e5a04d]/10 border-[#e5a04d]/35'
                          : 'bg-[#141415] border-[#ededed]/[0.08]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[#ededed]">{corr.headline}</span>
                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                            corr.risk === 'HIGH'
                              ? 'bg-[#e5484d]/20 text-[#e5484d]'
                              : corr.risk === 'MEDIUM'
                              ? 'bg-[#e5a04d]/20 text-[#e5a04d]'
                              : 'bg-[#3b82f6]/20 text-[#3b82f6]'
                          }`}
                        >
                          {corr.risk}
                        </span>
                      </div>
                      <p className="text-[#a1a1a6] leading-relaxed">{corr.explanation}</p>
                      {corr.evidence.length > 0 && (
                        <div className="text-[11px] font-mono text-[#85858b]">
                          Evidence: {corr.evidence.join(' · ')}
                        </div>
                      )}
                      {corr.recommended_tools.length > 0 && (
                        <div className="text-[11px] text-[#a1a1a6]">
                          Suggested Arsenal tools: <span className="font-mono text-[#3b82f6]">{corr.recommended_tools.join(', ')}</span>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {buckets.osint.identity_pivots && buckets.osint.identity_pivots.length > 0 && (
                <div className="space-y-2">
                  <h3 className="font-medium text-[#ededed]">
                    Case Identity Pivots ({buckets.osint.identity_pivots.length})
                  </h3>
                  {buckets.osint.identity_pivots.map((piv, idx) => (
                    <div key={idx} className="p-3 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] font-mono">
                      <span className="text-[#ededed]">{piv.seed}</span> ({piv.seed_type}) ·{' '}
                      <span className="text-[#4cc38a]">{piv.triples_added} triples synced to HydraDB</span>
                    </div>
                  ))}
                </div>
              )}

              {buckets.osint.arsenal_recommendations && buckets.osint.arsenal_recommendations.length > 0 && (
                <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                  <h3 className="font-medium text-[#ededed]">Recommended OSINT Arsenal Tools for Case Entities</h3>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    {buckets.osint.arsenal_recommendations.slice(0, 6).map((tool) => (
                      <div key={tool.id} className="p-2.5 rounded bg-[#0f0f10] border border-[#ededed]/[0.06]">
                        <div className="font-medium text-[#ededed]">{tool.name}</div>
                        <div className="text-[11px] font-mono text-[#3b82f6]">{tool.category}</div>
                        <div className="text-[11px] text-[#85858b] line-clamp-2 mt-1">{tool.description}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Identity OSINT (Holehe / User-Scanner) & Awesome OSINT Arsenal Lab */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="identity-lab-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-3">
            <div>
              <h2 id="identity-lab-heading" className="text-base font-medium text-[#ededed]">
                Identity OSINT &amp; Cross-Pivot Scanner
              </h2>
              <p className="text-xs text-[#85858b] mt-0.5">
                Username footprinting, Holehe-style email checks &amp; HydraDB identity graph sync
              </p>
            </div>
          </div>

          <form onSubmit={handleIdentityPivotSearch} className="space-y-3">
            <div className="flex gap-2">
              <input
                type="text"
                required
                placeholder="username or email@domain.com"
                value={identityTarget}
                onChange={(e) => setIdentityTarget(e.target.value)}
                className="flex-1 h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono text-[#ededed] placeholder-[#85858b]"
              />
              <button
                type="submit"
                disabled={pivoting}
                className="btn-primary h-10 px-4 rounded-lg text-xs font-medium disabled:opacity-50"
              >
                {pivoting ? 'Scanning...' : 'Pivot Identity'}
              </button>
            </div>

            <label className="inline-flex items-center gap-2 text-xs text-[#a1a1a6] cursor-pointer">
              <input
                type="checkbox"
                checked={includeHudson}
                onChange={(e) => setIncludeHudson(e.target.checked)}
                className="h-4 w-4 accent-[#3b82f6] rounded"
              />
              <span>Include optional Hudson Rock public infostealer check (sends target to third-party API)</span>
            </label>
          </form>

          {pivotResult && (
            <div className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2 text-xs">
              <div className="flex items-center justify-between font-mono">
                <span className="text-[#ededed]">
                  {pivotResult.seed} ({pivotResult.seed_type})
                </span>
                <span className="text-[#4cc38a]">
                  +{pivotResult.triples_added} triples -&gt; {pivotResult.hydradb_namespace}
                </span>
              </div>
              {'found_profiles' in pivotResult.primary ? (
                <div className="space-y-2 pt-1">
                  <div className="flex flex-wrap gap-1.5">
                    {pivotResult.primary.found_profiles.map((p) => (
                      <a
                        key={p.site}
                        href={p.url}
                        target="_blank"
                        rel="noreferrer"
                        className="px-2 py-1 rounded bg-[#232325] border border-[#ededed]/[0.08] font-mono text-[#3b82f6] hover:underline"
                      >
                        {p.site}
                        {typeof p.score === 'number' ? ` (${p.score}% ${p.rating || ''})` : ''}
                      </a>
                    ))}
                    {pivotResult.primary.found_profiles.length === 0 && (
                      <span className="text-[#85858b]">No public profiles matched.</span>
                    )}
                  </div>
                  {pivotResult.primary.permutations && pivotResult.primary.permutations.length > 0 && (
                    <div className="text-[11px] text-[#85858b] font-mono">
                      Related handle ideas: {pivotResult.primary.permutations.join(', ')}
                    </div>
                  )}
                </div>
              ) : (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {pivotResult.primary.checks
                    .filter((c) => c.exists)
                    .map((c) => (
                      <span
                        key={c.service}
                        className="px-2 py-1 rounded bg-[#232325] border border-[#ededed]/[0.08] font-mono text-[#4cc38a]"
                      >
                        {c.service}
                      </span>
                    ))}
                </div>
              )}
            </div>
          )}
        </section>

        <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="arsenal-heading">
          <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-3">
            <div>
              <h2 id="arsenal-heading" className="text-base font-medium text-[#ededed]">
                Awesome OSINT Arsenal ({arsenalData?.total_catalog_tools ?? 753} tools)
              </h2>
              <p className="text-xs text-[#85858b] mt-0.5">
                Searchable intelligence directory + external scanner bridge status
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              placeholder="Filter arsenal (e.g. holehe, username, domain, leak)..."
              value={arsenalQuery}
              onChange={(e) => {
                setArsenalQuery(e.target.value);
                loadArsenal(e.target.value, arsenalCategory);
              }}
              className="flex-1 min-w-[180px] h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed] placeholder-[#85858b]"
            />
            <select
              aria-label="Filter OSINT category"
              value={arsenalCategory}
              onChange={(e) => {
                setArsenalCategory(e.target.value);
                loadArsenal(arsenalQuery, e.target.value);
              }}
              className="h-9 px-2.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed]"
            >
              <option value="">All categories</option>
              {(arsenalData?.categories || []).slice(0, 15).map((cat) => (
                <option key={cat.category} value={cat.category}>
                  {cat.category} ({cat.count})
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-80 overflow-y-auto pr-1 text-xs">
            {(arsenalData?.tools || []).map((tool) => (
              <div key={tool.id} className="p-3 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-[#ededed] truncate">{tool.name}</span>
                  <span className="text-[10px] font-mono text-[#3b82f6] shrink-0">{tool.category}</span>
                </div>
                <p className="text-[11px] text-[#85858b] line-clamp-2">{tool.description}</p>
                <div className="flex items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => handleActivateArsenalTool(tool)}
                    className="btn-secondary h-7 px-2.5 rounded text-[11px] font-medium inline-flex items-center gap-1.5"
                  >
                    <Play className="h-3 w-3 text-[#4cc38a]" strokeWidth={1.5} />
                    <span>Run in SPYDER ({tool.spyder_runner || 'pivot'})</span>
                  </button>
                  {tool.url && (
                    <a
                      href={tool.url}
                      target="_blank"
                      rel="noreferrer"
                      title="Open upstream project"
                      className="text-[11px] font-mono text-[#85858b] hover:text-[#3b82f6] inline-flex items-center gap-1"
                    >
                      <span>Source</span>
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
