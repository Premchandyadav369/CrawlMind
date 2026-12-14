'use client';

import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ExternalLink, FileText, Layers, Search } from 'lucide-react';
import { apiFetch, type SearchResultItem, type TopicCluster } from '../../lib/api';

export default function SearchPage() {
  const [query, setQuery] = useState('architecture');
  const [alpha, setAlpha] = useState(0.5);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<SearchResultItem[]>([]);
  const [clusters, setClusters] = useState<TopicCluster[]>([]);
  const [summaries, setSummaries] = useState<Record<string, string>>({});

  const runSearch = useCallback(async (q: string, a: number) => {
    if (!q.trim()) return;
    setSearching(true);
    setError(null);
    try {
      const data = await apiFetch<{ results: SearchResultItem[] }>('/api/v1/search/hybrid', {
        method: 'POST',
        body: JSON.stringify({ query: q.trim(), top_k: 12, alpha: a }),
      });
      setResults(data.results || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Hybrid search request failed');
    } finally {
      setSearching(false);
    }
  }, []);

  const loadTopics = useCallback(async () => {
    try {
      const data = await apiFetch<{ clusters: TopicCluster[] }>('/api/v1/search/topics');
      setClusters(data.clusters || []);
    } catch {
      // ignore passive topic load errors
    }
  }, []);

  useEffect(() => {
    runSearch('architecture', 0.5);
    loadTopics();
  }, [runSearch, loadTopics]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSearch(query, alpha);
  };

  const handleSummarize = async (chunkId: string, text: string) => {
    try {
      const res = await apiFetch<{ summary: string }>('/api/v1/search/summarize', {
        method: 'POST',
        body: JSON.stringify({ text, max_sentences: 2 }),
      });
      setSummaries((prev) => ({ ...prev, [chunkId]: res.summary }));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Summarization failed');
    }
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-[#ededed]/[0.08] pb-6">
        <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
          Smart document search
        </h1>
        <p className="text-sm text-[#a1a1a6] mt-1">
          Search across every crawled page using both exact words and AI concept similarity, then summarize any snippet in one click
        </p>
      </div>

      {/* Semantic Search Landmark */}
      <search>
        <form onSubmit={handleSubmit} className="surface-card rounded-xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="flex-1">
              <label htmlFor="rag-query" className="visually-hidden">
                Search indexed documents
              </label>
              <input
                id="rag-query"
                name="query"
                type="search"
                required
                placeholder="Search indexed chunks"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
              />
            </div>
            <button
              type="submit"
              disabled={searching}
              className="btn-primary h-10 px-5 rounded-lg text-sm font-medium inline-flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <Search className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              <span>{searching ? 'Searching...' : 'Search'}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-3 border-t border-[#ededed]/[0.08] text-xs text-[#a1a1a6]">
            <div className="flex items-center gap-3 w-full max-w-sm">
              <label htmlFor="alpha-slider" className="shrink-0">
                Search style: AI Meaning (0.0) &lt;-&gt; Exact Words (1.0)
              </label>
              <input
                id="alpha-slider"
                type="range"
                min="0"
                max="1"
                step="0.1"
                value={alpha}
                onChange={(e) => setAlpha(parseFloat(e.target.value))}
                className="w-full accent-[#3b82f6]"
              />
            </div>
            <span className="font-mono tabular-nums text-[#ededed]">Alpha: {alpha.toFixed(1)}</span>
          </div>
        </form>
      </search>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Search Results */}
        <section className="lg:col-span-2 space-y-3" aria-labelledby="results-heading">
          <div className="flex items-center justify-between">
            <h2 id="results-heading" className="text-sm font-medium text-[#ededed]">
              Ranked results
            </h2>
            <span className="text-xs font-mono text-[#85858b] tabular-nums">
              {results.length} matches
            </span>
          </div>

          {results.length === 0 ? (
            <div className="surface-card rounded-xl p-6 text-xs text-[#85858b]">
              No matching document chunks found for this query. Crawl a target URL or adjust your query terms.
            </div>
          ) : (
            results.map((item) => (
              <article key={item.chunk_id} className="surface-card rounded-xl p-5 space-y-2.5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-medium text-[#ededed]">{item.title}</h3>
                    <a
                      href={item.doc_url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs font-mono text-[#3b82f6] hover:underline inline-flex items-center gap-1 mt-0.5"
                    >
                      <span>{item.doc_url}</span>
                      <ExternalLink className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                    </a>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-[#4cc38a] shrink-0">
                    RRF {item.rrf_score ?? item.score ?? 0}
                  </span>
                </div>

                <p className="text-xs text-[#a1a1a6] leading-relaxed">{item.text}</p>

                {summaries[item.chunk_id] ? (
                  <div className="p-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] text-xs text-[#ededed]">
                    <span className="text-[#85858b] font-mono block mb-1">Extractive summary</span>
                    {summaries[item.chunk_id]}
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleSummarize(item.chunk_id, item.text)}
                    className="btn-secondary h-7 px-2.5 rounded text-xs inline-flex items-center gap-1.5"
                  >
                    <FileText className="h-3 w-3 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                    <span>Summarize chunk</span>
                  </button>
                )}
              </article>
            ))
          )}
        </section>

        {/* Topic Clusters */}
        <aside className="surface-card rounded-xl p-5 space-y-4 h-fit" aria-labelledby="topics-heading">
          <div className="flex items-center gap-2 border-b border-[#ededed]/[0.08] pb-3">
            <Layers className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
            <h2 id="topics-heading" className="text-sm font-medium text-[#ededed]">
              Topic clusters
            </h2>
          </div>

          {clusters.length === 0 ? (
            <p className="text-xs text-[#85858b]">No clusters indexed yet.</p>
          ) : (
            <div className="space-y-3">
              {clusters.map((cluster) => (
                <div key={cluster.topic} className="p-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.06] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-[#ededed]">{cluster.topic}</span>
                    <span className="font-mono tabular-nums text-[#85858b]">{cluster.count}</span>
                  </div>
                  {cluster.chunks.slice(0, 3).map((chk) => (
                    <button
                      key={chk.chunk_id}
                      type="button"
                      onClick={() => {
                        setQuery(chk.title);
                        runSearch(chk.title, alpha);
                      }}
                      className="block w-full text-left text-[11px] text-[#3b82f6] hover:underline truncate"
                    >
                      {chk.title}
                    </button>
                  ))}
                </div>
              ))}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
