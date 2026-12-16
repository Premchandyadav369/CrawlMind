'use client';

import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Building2, CheckCircle2, Eye, EyeOff, Key, Plus, Save, ShieldCheck, Trash2 } from 'lucide-react';
import {
  apiFetch,
  getStoredApiKey,
  setStoredApiKey,
  type HealthResponse,
  type MetricsResponse,
  type WorkspaceTenant,
} from '../../lib/api';

export default function SettingsPage() {
  const [apiKey, setApiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [tenants, setTenants] = useState<WorkspaceTenant[]>([]);
  const [error, setError] = useState<string | null>(null);

  // Create tenant form
  const [tenantName, setTenantName] = useState('');
  const [tenantTier, setTenantTier] = useState('PRO');
  const [provisionedKey, setProvisionedKey] = useState<string | null>(null);
  const [purging, setPurging] = useState(false);
  const [purgeMsg, setPurgeMsg] = useState<string | null>(null);

  const handlePurgeAllData = async () => {
    setPurging(true);
    setPurgeMsg(null);
    setError(null);
    try {
      const res = await apiFetch<{ message: string; removed: Record<string, number> }>('/api/v1/workspace/purge', {
        method: 'POST',
      });
      setPurgeMsg(
        `${res.message} Removed ${res.removed.chunks_removed ?? 0} chunks, ${res.removed.graph_nodes_removed ?? 0} graph nodes, ${res.removed.crawl_jobs_removed ?? 0} jobs, ${res.removed.detective_cases_removed ?? 0} cases.`
      );
      await loadSettingsState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to purge intelligence stores');
    } finally {
      setPurging(false);
    }
  };

  const loadSettingsState = useCallback(async () => {
    try {
      const [h, m, t] = await Promise.all([
        apiFetch<HealthResponse>('/health'),
        apiFetch<MetricsResponse>('/metrics'),
        apiFetch<WorkspaceTenant[]>('/api/v1/workspace/tenants'),
      ]);
      setHealth(h);
      setMetrics(m);
      setTenants(t);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch cluster security metadata');
    }
  }, []);

  useEffect(() => {
    setApiKey(getStoredApiKey());
    loadSettingsState();
  }, [loadSettingsState]);

  const handleSaveApiKey = (e: React.FormEvent) => {
    e.preventDefault();
    setStoredApiKey(apiKey);
    setSavedMsg('Client X-API-Key updated in browser storage.');
    setTimeout(() => setSavedMsg(null), 3500);
  };

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tenantName.trim()) return;
    setError(null);
    try {
      const res = await apiFetch<{ api_key: string }>('/api/v1/workspace/create', {
        method: 'POST',
        body: JSON.stringify({ name: tenantName.trim(), tier: tenantTier }),
      });
      setProvisionedKey(res.api_key);
      setTenantName('');
      await loadSettingsState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create workspace tenant');
    }
  };

  return (
    <div className="space-y-8 max-w-5xl">
      <div className="border-b border-[#ededed]/[0.08] pb-6">
        <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
          API keys, safety &amp; team workspaces
        </h1>
        <p className="text-sm text-[#a1a1a6] mt-1">
          Save your API access key in this browser, review server safety limits, and set up separate workspaces for your team or projects
        </p>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Client API Key Form */}
        <section className="surface-card rounded-xl p-6 space-y-5" aria-labelledby="auth-heading">
          <div className="flex items-center gap-2 border-b border-[#ededed]/[0.08] pb-3">
            <Key className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
            <h2 id="auth-heading" className="text-base font-medium text-[#ededed]">
              Client API authentication
            </h2>
          </div>

          <form onSubmit={handleSaveApiKey} className="space-y-4">
            <div>
              <label htmlFor="x-api-key" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
                X-API-Key header secret
              </label>
              <span id="api-key-hint" className="block text-xs text-[#85858b] mb-2">
                Saved only in your local browser and automatically attached when starting crawls or OSINT scans on protected servers.
              </span>
              <div className="flex gap-2">
                <input
                  id="x-api-key"
                  name="api_key"
                  type={showKey ? 'text' : 'password'}
                  autoComplete="current-password"
                  aria-describedby="api-key-hint"
                  placeholder="cm_live_..."
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  className="flex-1 h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono text-[#ededed]"
                />
                <button
                  type="button"
                  aria-pressed={showKey}
                  aria-label={showKey ? 'Hide API key' : 'Show API key'}
                  onClick={() => setShowKey((s) => !s)}
                  className="btn-secondary h-10 px-3 rounded-lg"
                >
                  {showKey ? (
                    <EyeOff className="h-4 w-4 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                  ) : (
                    <Eye className="h-4 w-4 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            <button type="submit" className="btn-primary h-9 px-4 rounded-lg text-xs font-medium inline-flex items-center gap-2">
              <Save className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              <span>Save key</span>
            </button>

            {savedMsg && (
              <p role="status" className="text-xs text-[#4cc38a] flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                <span>{savedMsg}</span>
              </p>
            )}
          </form>
        </section>

        {/* Server-enforced Security Posture */}
        <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="posture-heading">
          <div className="flex items-center gap-2 border-b border-[#ededed]/[0.08] pb-3">
            <ShieldCheck className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
            <h2 id="posture-heading" className="text-base font-medium text-[#ededed]">
              Server security posture
            </h2>
          </div>

          <dl className="space-y-3 text-xs">
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">SSRF private subnet guard</dt>
              <dd className={`font-mono ${health?.ssrf_guard ? 'text-[#4cc38a]' : 'text-[#e5a04d]'}`}>
                {health ? (health.ssrf_guard ? 'ENFORCED' : 'DISABLED') : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">TLS certificate verification</dt>
              <dd className={`font-mono ${health?.ssl_verification ? 'text-[#4cc38a]' : 'text-[#e5484d]'}`}>
                {health ? (health.ssl_verification ? 'ENABLED' : 'DISABLED') : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">Domain politeness delay</dt>
              <dd className="font-mono tabular-nums text-[#ededed]">
                {metrics ? `${metrics.crawl_delay_seconds}s` : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">HydraDB graph backend</dt>
              <dd
                className={`font-mono ${
                  health?.hydradb?.reachable ? 'text-[#4cc38a]' : 'text-[#ededed]'
                }`}
              >
                {health?.hydradb ? health.hydradb.backend : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">J.A.R.V.I.S. tool-calling engine</dt>
              <dd className="font-mono text-[#4cc38a]">
                {health?.capabilities?.llm_mode || 'deterministic'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-[#ededed]/[0.06]">
              <dt className="text-[#a1a1a6]">Optional intel / scaling connectors</dt>
              <dd className="font-mono text-[#a1a1a6] text-[11px]">
                HIBP={health?.capabilities?.hibp_configured ? 'On' : 'Off'} · Redis=
                {health?.capabilities?.redis_configured ? 'On' : 'Off'} · Playwright=
                {health?.capabilities?.playwright_enabled ? 'On' : 'Off'}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2">
              <dt className="text-[#a1a1a6]">Persistence backend</dt>
              <dd className="font-mono text-[#ededed] truncate max-w-[220px]">
                {health?.storage_backend || '—'}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* Clean Slate Data Purge */}
      <section className="surface-card rounded-xl p-6 space-y-4 border border-[#e5484d]/25" aria-labelledby="purge-heading">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#ededed]/[0.08] pb-3">
          <div className="flex items-center gap-2">
            <Trash2 className="h-4 w-4 text-[#e5484d]" strokeWidth={1.5} aria-hidden="true" />
            <h2 id="purge-heading" className="text-base font-medium text-[#ededed]">
              Clean slate &amp; intelligence purge
            </h2>
          </div>
          <button
            type="button"
            disabled={purging}
            onClick={handlePurgeAllData}
            className="h-9 px-4 rounded-lg bg-[#e5484d]/15 border border-[#e5484d]/40 text-xs font-medium text-[#e5484d] hover:bg-[#e5484d]/25 disabled:opacity-50"
          >
            {purging ? 'Purging all stores...' : 'Purge All Data'}
          </button>
        </div>
        <p className="text-xs text-[#85858b]">
          Permanently wipes all indexed chunks, graph entities/triples, crawl jobs, detective dossiers, schedules, and session caches so SPYDER starts with zero residual data.
        </p>
        {purgeMsg && (
          <p role="status" className="text-xs text-[#4cc38a] flex items-center gap-1.5">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span>{purgeMsg}</span>
          </p>
        )}
      </section>

      {/* Multi-Tenant Workspaces */}
      <section className="surface-card rounded-xl p-6 space-y-5" aria-labelledby="workspaces-heading">
        <div className="flex items-center gap-2 border-b border-[#ededed]/[0.08] pb-3">
          <Building2 className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
          <h2 id="workspaces-heading" className="text-base font-medium text-[#ededed]">
            Multi-tenant workspaces
          </h2>
        </div>

        <form onSubmit={handleCreateTenant} className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
          <div>
            <label htmlFor="tenant-name" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Workspace name
            </label>
            <input
              id="tenant-name"
              type="text"
              required
              placeholder="Security Research Team"
              value={tenantName}
              onChange={(e) => setTenantName(e.target.value)}
              className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed] placeholder-[#85858b]"
            />
          </div>
          <div>
            <label htmlFor="tenant-tier" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Plan tier
            </label>
            <select
              id="tenant-tier"
              value={tenantTier}
              onChange={(e) => setTenantTier(e.target.value)}
              className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed]"
            >
              <option value="FREE">FREE</option>
              <option value="PRO">PRO</option>
              <option value="ENTERPRISE">ENTERPRISE</option>
            </select>
          </div>
          <button
            type="submit"
            className="btn-secondary h-9 px-4 rounded-lg text-xs font-medium inline-flex items-center justify-center gap-1.5"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>Create workspace</span>
          </button>
        </form>

        {provisionedKey && (
          <div role="status" className="p-3.5 rounded-lg bg-[#4cc38a]/10 border border-[#4cc38a]/30 text-xs space-y-1">
            <span className="text-[#ededed] font-medium block">Workspace provisioned</span>
            <span className="font-mono text-[#4cc38a] select-all">{provisionedKey}</span>
          </div>
        )}

        <div tabIndex={0} role="region" aria-labelledby="workspaces-heading" className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <caption className="visually-hidden">Active multi-tenant workspaces</caption>
            <thead>
              <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                <th scope="col" className="py-2.5 pr-4 font-medium">Tenant ID</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Name</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Tier</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">API keys</th>
                <th scope="col" className="py-2.5 font-medium text-right">Audit events</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ededed]/[0.06]">
              {tenants.map((t) => (
                <tr key={t.tenant_id}>
                  <th scope="row" className="py-3 pr-4 font-mono font-normal text-[#ededed]">{t.tenant_id}</th>
                  <td className="py-3 pr-4 text-[#ededed]">{t.name}</td>
                  <td className="py-3 pr-4 font-mono text-[#3b82f6]">{t.tier}</td>
                  <td className="py-3 pr-4 text-right font-mono tabular-nums">{t.api_keys_count}</td>
                  <td className="py-3 text-right font-mono tabular-nums">
                    <span>{t.audit_events_count}</span>{' '}
                    <a
                      href={`/api/v1/workspace/audit-log/${t.tenant_id}/export?format=csv`}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[11px] text-[#3b82f6] hover:underline ml-2"
                    >
                      CSV
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
