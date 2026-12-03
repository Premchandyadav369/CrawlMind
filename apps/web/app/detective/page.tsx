'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Download,
  ExternalLink,
  FolderSearch,
  Play,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { apiFetch, type DetectiveCaseSummary, type DetectiveDossier } from '../../lib/api';

type BucketTab = 'evidence' | 'domains' | 'entities' | 'contacts' | 'assets' | 'security';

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
  const [runSync, setRunSync] = useState(true);
  const [launching, setLaunching] = useState(false);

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

  useEffect(() => {
    loadCases();
  }, [loadCases]);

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

  const buckets = dossier?.buckets;

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            Detective and investigative mode
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Case-isolated unrestricted public crawling separating domains, entities, contacts, assets, and security headers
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
                placeholder="https://example.org"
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

            <div className="flex items-center gap-2">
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
                <span>JSON export</span>
              </a>
            </div>
          </div>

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
        </section>
      )}
    </div>
  );
}
