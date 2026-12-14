'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, Eye, RefreshCw, Square, Terminal, Trash2, X } from 'lucide-react';
import {
  apiFetch,
  getWebSocketUrl,
  type CrawledDocumentRecord,
  type CrawlJobSummary,
  type TelemetryEvent,
} from '../../lib/api';

export default function CrawlsPage() {
  const [jobs, setJobs] = useState<CrawlJobSummary[]>([]);
  const [events, setEvents] = useState<TelemetryEvent[]>([]);
  const [levelFilter, setLevelFilter] = useState<string>('ALL');
  const [wsState, setWsState] = useState<'connecting' | 'websocket' | 'polling'>('connecting');
  const [error, setError] = useState<string | null>(null);

  // Document inspector modal
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [inspectedJobId, setInspectedJobId] = useState<string | null>(null);
  const [documents, setDocuments] = useState<CrawledDocumentRecord[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(false);

  const fetchSnapshot = useCallback(async () => {
    try {
      const [jobsData, eventData] = await Promise.all([
        apiFetch<CrawlJobSummary[]>('/api/v1/crawl/jobs'),
        apiFetch<{ events: TelemetryEvent[] }>('/api/v1/crawl/events?job_id=all&limit=60'),
      ]);
      setJobs(jobsData);
      if (eventData.events.length > 0) {
        setEvents(eventData.events);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach crawler telemetry endpoints');
    }
  }, []);

  useEffect(() => {
    fetchSnapshot();

    const wsUrl = getWebSocketUrl('all');
    let ws: WebSocket | null = null;
    if (wsUrl) {
      try {
        ws = new WebSocket(wsUrl);
        ws.onopen = () => setWsState('websocket');
        ws.onmessage = (msg) => {
          try {
            const parsed = JSON.parse(msg.data) as TelemetryEvent;
            setEvents((prev) => [...prev.slice(-99), parsed]);
            if (
              parsed.event_type === 'JOB_STARTED' ||
              parsed.event_type === 'JOB_FINISHED' ||
              parsed.event_type === 'JOB_CANCELLED'
            ) {
              fetchSnapshot();
            }
          } catch {
            // ignore non-JSON frame
          }
        };
        ws.onerror = () => setWsState('polling');
        ws.onclose = () => setWsState('polling');
      } catch {
        setWsState('polling');
      }
    } else {
      setWsState('polling');
    }

    const pollTimer = setInterval(fetchSnapshot, 3000);
    return () => {
      clearInterval(pollTimer);
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
    };
  }, [fetchSnapshot]);

  const handleCancelJob = async (jobId: string) => {
    try {
      await apiFetch(`/api/v1/crawl/cancel/${jobId}`, { method: 'POST' });
      await fetchSnapshot();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel crawl job');
    }
  };

  const handleInspectDocuments = async (jobId: string) => {
    setInspectedJobId(jobId);
    setDocuments([]);
    setLoadingDocs(true);
    dialogRef.current?.showModal();
    try {
      const data = await apiFetch<{ documents: CrawledDocumentRecord[] }>(
        `/api/v1/crawl/jobs/${jobId}/documents`
      );
      setDocuments(data.documents || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load job documents');
    } finally {
      setLoadingDocs(false);
    }
  };

  const filteredEvents = events.filter((ev) => {
    if (levelFilter === 'ALL') return true;
    return ev.event_type.includes(levelFilter);
  });

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            Crawls and live activity log
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Watch crawl jobs run in real time, see whether Compliance or Unrestricted Demo mode was used, and read the extracted page text
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#19191b] border border-[#ededed]/[0.08] text-xs font-mono text-[#a1a1a6]">
            <span
              className={`h-2 w-2 rounded-full ${
                wsState === 'websocket' ? 'bg-[#4cc38a]' : 'bg-[#3b82f6]'
              }`}
              aria-hidden="true"
            />
            <span>{wsState === 'websocket' ? 'WebSocket live' : 'HTTP polling active'}</span>
          </span>
          <button
            type="button"
            onClick={fetchSnapshot}
            className="btn-secondary h-8 px-3 rounded-md text-xs font-medium inline-flex items-center gap-1.5"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
            <span>Sync</span>
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2.5">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* Telemetry Console */}
      <section className="surface-card rounded-xl overflow-hidden" aria-labelledby="console-heading">
        <div className="bg-[#19191b] px-5 py-3 border-b border-[#ededed]/[0.08] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Terminal className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
            <h2 id="console-heading" className="text-sm font-medium text-[#ededed]">
              Telemetry stream
            </h2>
            <span className="text-xs font-mono text-[#85858b] tabular-nums">
              ({filteredEvents.length} events)
            </span>
          </div>

          <div className="flex items-center gap-2">
            <label htmlFor="event-filter" className="visually-hidden">
              Filter telemetry events
            </label>
            <select
              id="event-filter"
              value={levelFilter}
              onChange={(e) => setLevelFilter(e.target.value)}
              className="h-8 px-2.5 rounded-md bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed]"
            >
              <option value="ALL">All events</option>
              <option value="FETCH">Fetch</option>
              <option value="PAGE_PARSED">Parsed</option>
              <option value="LEGAL">Legal / Robots</option>
              <option value="ERROR">Errors</option>
            </select>

            <button
              type="button"
              onClick={() => setEvents([])}
              className="btn-secondary h-8 px-3 rounded-md text-xs inline-flex items-center gap-1.5"
            >
              <Trash2 className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
              <span>Clear console</span>
            </button>
          </div>
        </div>

        <div className="p-5 font-mono text-xs bg-[#0f0f10] space-y-1.5 h-72 overflow-y-auto">
          {filteredEvents.length === 0 ? (
            <div className="text-[#85858b] py-8 text-center">
              No telemetry events recorded yet. Launch a crawl job to stream live events.
            </div>
          ) : (
            filteredEvents.map((ev, idx) => (
              <div
                key={`${ev.timestamp || idx}-${idx}`}
                className="flex items-start gap-3 py-1 px-2 rounded hover:bg-[#19191b]"
              >
                <span className="text-[#85858b] shrink-0 tabular-nums">
                  {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '--:--:--'}
                </span>
                <span className="text-[#3b82f6] shrink-0">{ev.event_type}</span>
                <span className="text-[#a1a1a6] shrink-0">{ev.job_id}</span>
                <span className="text-[#ededed] break-all">
                  {ev.message || (ev.payload ? JSON.stringify(ev.payload) : '')}
                </span>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Crawl Jobs Table */}
      <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="jobs-table-heading">
        <h2 id="jobs-table-heading" className="text-base font-medium text-[#ededed]">
          Crawl job history
        </h2>

        <div tabIndex={0} role="region" aria-labelledby="jobs-table-heading" className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <caption className="visually-hidden">All recorded crawl jobs with actions</caption>
            <thead>
              <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                <th scope="col" className="py-2.5 pr-4 font-medium">Job ID</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Mode</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Seed URL</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Status</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Crawled</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Skipped</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Failed</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Chunks</th>
                <th scope="col" className="py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ededed]/[0.06]">
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-6 text-center text-[#85858b]">
                    No crawl jobs found.
                  </td>
                </tr>
              ) : (
                jobs.map((job) => (
                  <tr key={job.job_id} className="hover:bg-[#232325]/60">
                    <th scope="row" className="py-3 pr-4 font-mono font-normal text-[#ededed]">
                      {job.job_id}
                    </th>
                    <td className="py-3 pr-4 font-mono">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] ${
                          job.mode === 'UNRESTRICTED' || job.mode === 'NON_COMPLIANCE'
                            ? 'bg-[#e5a04d]/15 text-[#e5a04d]'
                            : job.mode === 'DETECTIVE'
                            ? 'bg-[#3b82f6]/15 text-[#3b82f6]'
                            : 'bg-[#4cc38a]/15 text-[#4cc38a]'
                        }`}
                      >
                        {job.mode || 'COMPLIANCE'}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-[#a1a1a6] max-w-xs truncate">
                      {job.seed_urls[0] || '—'}
                    </td>
                    <td className="py-3 pr-4 font-mono">{job.status}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">{job.pages_crawled}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">{job.pages_skipped_legal}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">{job.pages_failed}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">{job.chunks_indexed}</td>
                    <td className="py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleInspectDocuments(job.job_id)}
                          className="btn-secondary h-7 px-2.5 rounded text-xs inline-flex items-center gap-1"
                        >
                          <Eye className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
                          <span>Documents</span>
                        </button>
                        {(job.status === 'RUNNING' || job.status === 'PENDING') && (
                          <button
                            type="button"
                            onClick={() => handleCancelJob(job.job_id)}
                            className="h-7 px-2.5 rounded bg-[#e5484d]/15 border border-[#e5484d]/30 text-[#e5484d] text-xs inline-flex items-center gap-1"
                          >
                            <Square className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                            <span>Stop</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Native Accessible <dialog> for Crawled Document Inspection */}
      <dialog
        ref={dialogRef}
        aria-labelledby="doc-dialog-title"
        className="w-full max-w-3xl rounded-xl bg-[#19191b] border border-[#ededed]/[0.12] text-[#ededed] p-0"
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#ededed]/[0.08]">
          <div>
            <h3 id="doc-dialog-title" className="text-base font-medium text-[#ededed]">
              Extracted documents — {inspectedJobId}
            </h3>
            <p className="text-xs text-[#85858b] mt-0.5">PII-sanitized text and structured metadata</p>
          </div>
          <button
            type="button"
            onClick={() => dialogRef.current?.close()}
            aria-label="Close document inspector"
            className="p-1.5 rounded-lg bg-[#232325] text-[#a1a1a6] hover:text-[#ededed]"
          >
            <X className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
          </button>
        </div>

        <div className="p-6 max-h-[70vh] overflow-y-auto space-y-4">
          {loadingDocs ? (
            <p className="text-xs text-[#85858b]">Loading extracted documents...</p>
          ) : documents.length === 0 ? (
            <p className="text-xs text-[#85858b]">No documents stored for this job yet.</p>
          ) : (
            documents.map((doc, i) => (
              <div key={i} className="p-4 rounded-lg bg-[#141415] border border-[#ededed]/[0.08] space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-sm font-medium text-[#ededed]">{doc.title}</h4>
                  <span className="text-xs font-mono text-[#4cc38a] tabular-nums">
                    HTTP {doc.status_code} · {doc.duration_ms}ms
                  </span>
                </div>
                <a
                  href={doc.url}
                  target="_blank"
                  rel="noreferrer"
                  className="text-xs font-mono text-[#3b82f6] hover:underline block truncate"
                >
                  {doc.url}
                </a>
                <p className="text-xs text-[#a1a1a6] leading-relaxed">
                  {doc.clean_text.slice(0, 500)}
                  {doc.clean_text.length > 500 ? '...' : ''}
                </p>
                <div className="flex flex-wrap gap-3 text-[11px] font-mono text-[#85858b] pt-1">
                  <span>Words: {doc.word_count}</span>
                  <span>Chunks indexed: {doc.chunks_created}</span>
                  {doc.structured_data?.tables && (
                    <span>HTML tables: {doc.structured_data.tables.length}</span>
                  )}
                  {doc.structured_data?.json_ld && (
                    <span>JSON-LD schemas: {doc.structured_data.json_ld.length}</span>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </dialog>
    </div>
  );
}
