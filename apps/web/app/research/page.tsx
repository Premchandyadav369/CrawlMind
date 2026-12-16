'use client';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Bot,
  CalendarClock,
  CheckCircle2,
  ExternalLink,
  Pause,
  Play,
  Plus,
  Trash2,
} from 'lucide-react';
import { apiFetch, type ResearchReport, type ScheduledJob, type WatchlistAlert } from '../../lib/api';

export default function ResearchPage() {
  const [topic, setTopic] = useState('');
  const [maxCitations, setMaxCitations] = useState(5);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ResearchReport | null>(null);

  // Scheduled watchlist monitors & diff alerts
  const [schedules, setSchedules] = useState<ScheduledJob[]>([]);
  const [alerts, setAlerts] = useState<WatchlistAlert[]>([]);
  const [runningJobId, setRunningJobId] = useState<string | null>(null);
  const [schedName, setSchedName] = useState('');
  const [schedUrl, setSchedUrl] = useState('');
  const [schedInterval, setSchedInterval] = useState(24);
  const [schedMessage, setSchedMessage] = useState<string | null>(null);

  const loadSchedules = useCallback(async () => {
    try {
      const [data, alertRes] = await Promise.all([
        apiFetch<ScheduledJob[]>('/api/v1/schedule/jobs'),
        apiFetch<{ alerts: WatchlistAlert[] }>('/api/v1/schedule/alerts'),
      ]);
      setSchedules(data);
      setAlerts(alertRes.alerts || []);
    } catch {
      // handled silently on passive refresh
    }
  }, []);

  const handleRunWatchlistNow = async (job: ScheduledJob) => {
    setRunningJobId(job.job_id);
    setSchedMessage(null);
    try {
      const res = await apiFetch<{ diff: { summary: string } }>(`/api/v1/schedule/run-now/${job.job_id}`, {
        method: 'POST',
      });
      setSchedMessage(`Checked '${job.name}': ${res.diff?.summary || 'Snapshot updated.'}`);
      await loadSchedules();
    } catch (err) {
      setSchedMessage(err instanceof Error ? err.message : 'Watchlist check failed');
    } finally {
      setRunningJobId(null);
    }
  };

  useEffect(() => {
    loadSchedules();
  }, [loadSchedules]);

  const handleResearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!topic.trim()) return;
    setLoading(true);
    setError(null);

    try {
      const data = await apiFetch<ResearchReport>('/api/v1/research/analyze', {
        method: 'POST',
        body: JSON.stringify({ query: topic.trim(), max_citations: Number(maxCitations) }),
      });
      setReport(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Research synthesis request failed');
    } finally {
      setLoading(false);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedName.trim() || !schedUrl.trim()) return;
    setSchedMessage(null);

    try {
      await apiFetch('/api/v1/schedule/create', {
        method: 'POST',
        body: JSON.stringify({
          name: schedName.trim(),
          target_url: schedUrl.trim(),
          interval_hours: Number(schedInterval),
        }),
      });
      setSchedName('');
      setSchedUrl('');
      setSchedMessage('Recurring schedule added.');
      await loadSchedules();
    } catch (err) {
      setSchedMessage(err instanceof Error ? err.message : 'Failed to create schedule');
    }
  };

  const handleToggleSchedule = async (job: ScheduledJob) => {
    const endpoint =
      job.status === 'ACTIVE'
        ? `/api/v1/schedule/pause/${job.job_id}`
        : `/api/v1/schedule/resume/${job.job_id}`;
    await apiFetch(endpoint, { method: 'POST' });
    await loadSchedules();
  };

  const handleDeleteSchedule = async (jobId: string) => {
    await apiFetch(`/api/v1/schedule/jobs/${jobId}`, { method: 'DELETE' });
    await loadSchedules();
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-[#ededed]/[0.08] pb-6">
        <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
          Research writer and auto-scheduler
        </h1>
        <p className="text-sm text-[#a1a1a6] mt-1">
          Ask a question to generate a clean research summary with source links from your crawled pages, or schedule websites to be re-checked automatically
        </p>
      </div>

      {/* Research Synthesis Form */}
      <section className="surface-card rounded-xl p-6 space-y-5" aria-labelledby="research-heading">
        <div className="flex items-center gap-2.5">
          <Bot className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
          <h2 id="research-heading" className="text-base font-medium text-[#ededed]">
            Grounded research synthesis
          </h2>
        </div>

        <form onSubmit={handleResearch} aria-labelledby="research-heading" className="grid grid-cols-1 md:grid-cols-6 gap-4 items-end">
          <div className="md:col-span-4">
            <label htmlFor="research-topic" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Research query <span aria-hidden="true">*</span>
            </label>
            <input
              id="research-topic"
              name="query"
              type="text"
              required
              placeholder="SPYDER hybrid RAG and SSRF protection"
              value={topic}
              onChange={(e) => setTopic(e.target.value)}
              className="w-full h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
            />
          </div>

          <div>
            <label htmlFor="max-citations" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Citations
            </label>
            <input
              id="max-citations"
              name="max_citations"
              type="number"
              min={1}
              max={15}
              value={maxCitations}
              onChange={(e) => setMaxCitations(Number(e.target.value))}
              className="w-full h-10 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm font-mono tabular-nums text-[#ededed]"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="btn-primary h-10 px-4 rounded-lg text-sm font-medium disabled:opacity-50"
          >
            {loading ? 'Synthesizing...' : 'Run analysis'}
          </button>
        </form>

        {error && (
          <div role="alert" className="p-3.5 rounded-lg bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
            <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <div className="pt-4 border-t border-[#ededed]/[0.08] space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-medium text-[#ededed]">Synthesis: {report.query}</h3>
              <span className="text-xs font-mono text-[#4cc38a] tabular-nums">
                Confidence {(report.confidence_score * 100).toFixed(0)}%
              </span>
            </div>

            <div className="p-4 rounded-lg bg-[#232325] border border-[#ededed]/[0.08]">
              <h4 className="text-xs font-medium text-[#a1a1a6] mb-2">Executive summary</h4>
              <p className="text-sm text-[#ededed] leading-relaxed">{report.summary}</p>
            </div>

            {report.key_findings.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-medium text-[#a1a1a6]">Key findings</h4>
                <ul className="space-y-2">
                  {report.key_findings.map((finding, idx) => (
                    <li key={idx} className="flex items-start gap-2.5 text-xs text-[#ededed]">
                      <CheckCircle2 className="h-4 w-4 text-[#4cc38a] shrink-0 mt-0.5" strokeWidth={1.5} aria-hidden="true" />
                      <span>{finding}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {report.entities.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-medium text-[#a1a1a6]">Related graph entities</h4>
                <div className="flex flex-wrap gap-2">
                  {report.entities.map((ent) => (
                    <span
                      key={ent}
                      className="px-2.5 py-1 rounded-md bg-[#232325] border border-[#ededed]/[0.08] text-xs font-mono text-[#ededed]"
                    >
                      {ent}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {report.citations.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-medium text-[#a1a1a6]">Source citations</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {report.citations.map((cit) => (
                    <div key={cit.id} className="p-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-[#ededed] truncate">
                          [{cit.id}] {cit.title}
                        </span>
                        <a
                          href={cit.url}
                          target="_blank"
                          rel="noreferrer"
                          aria-label={`Open source ${cit.title}`}
                          className="text-[#3b82f6] hover:underline shrink-0"
                        >
                          <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        </a>
                      </div>
                      <p className="text-xs text-[#a1a1a6]">{cit.snippet}</p>
                      <span className="text-[11px] font-mono text-[#85858b] tabular-nums block">
                        RRF score: {cit.score}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Recurring Task Scheduler */}
      <section className="surface-card rounded-xl p-6 space-y-5" aria-labelledby="scheduler-heading">
        <div className="flex items-center gap-2.5 border-b border-[#ededed]/[0.08] pb-4">
          <CalendarClock className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
          <h2 id="scheduler-heading" className="text-base font-medium text-[#ededed]">
            Recurring crawl schedules
          </h2>
        </div>

        <form onSubmit={handleCreateSchedule} aria-labelledby="scheduler-heading" className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label htmlFor="sched-name" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Schedule name
            </label>
            <input
              id="sched-name"
              type="text"
              required
              placeholder="Docs sync"
              value={schedName}
              onChange={(e) => setSchedName(e.target.value)}
              className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed] placeholder-[#85858b]"
            />
          </div>
          <div>
            <label htmlFor="sched-url" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Target URL
            </label>
            <input
              id="sched-url"
              type="text"
              required
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="example.com or https://example.com"
              value={schedUrl}
              onChange={(e) => setSchedUrl(e.target.value)}
              className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed] placeholder-[#85858b]"
            />
          </div>
          <div>
            <label htmlFor="sched-interval" className="block text-xs font-medium text-[#a1a1a6] mb-1.5">
              Interval (hours)
            </label>
            <input
              id="sched-interval"
              type="number"
              min={1}
              max={168}
              value={schedInterval}
              onChange={(e) => setSchedInterval(Number(e.target.value))}
              className="w-full h-9 px-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs font-mono tabular-nums text-[#ededed]"
            />
          </div>
          <button
            type="submit"
            className="btn-secondary h-9 px-4 rounded-lg text-xs font-medium inline-flex items-center justify-center gap-1.5"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>Add schedule</span>
          </button>
        </form>

        {schedMessage && (
          <p role="status" className="text-xs text-[#4cc38a]">
            {schedMessage}
          </p>
        )}

        <div tabIndex={0} role="region" aria-labelledby="scheduler-heading" className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <caption className="visually-hidden">Configured recurring crawl schedules</caption>
            <thead>
              <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                <th scope="col" className="py-2.5 pr-4 font-medium">Name</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Target</th>
                <th scope="col" className="py-2.5 pr-4 font-medium">Status</th>
                <th scope="col" className="py-2.5 pr-4 font-medium text-right">Interval</th>
                <th scope="col" className="py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ededed]/[0.06]">
              {schedules.map((job) => (
                <tr key={job.job_id}>
                  <th scope="row" className="py-3 pr-4 font-normal text-[#ededed]">{job.name}</th>
                  <td className="py-3 pr-4 font-mono text-[#a1a1a6] max-w-xs truncate">{job.target_url}</td>
                  <td className="py-3 pr-4 font-mono">
                    <span className={job.status === 'ACTIVE' ? 'text-[#4cc38a]' : 'text-[#e5a04d]'}>
                      {job.status}
                    </span>
                  </td>
                  <td className="py-3 pr-4 text-right font-mono tabular-nums">{job.interval_hours}h</td>
                  <td className="py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        disabled={runningJobId === job.job_id}
                        onClick={() => handleRunWatchlistNow(job)}
                        className="btn-primary h-7 px-2.5 rounded text-[11px] font-medium disabled:opacity-50"
                      >
                        {runningJobId === job.job_id ? 'Checking...' : 'Check now'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleToggleSchedule(job)}
                        aria-label={job.status === 'ACTIVE' ? `Pause ${job.name}` : `Resume ${job.name}`}
                        className="btn-secondary h-7 px-2.5 rounded inline-flex items-center gap-1"
                      >
                        {job.status === 'ACTIVE' ? (
                          <>
                            <Pause className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                            <span>Pause</span>
                          </>
                        ) : (
                          <>
                            <Play className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                            <span>Resume</span>
                          </>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteSchedule(job.job_id)}
                        aria-label={`Delete ${job.name}`}
                        className="h-7 px-2 rounded bg-[#e5484d]/10 border border-[#e5484d]/30 text-[#e5484d]"
                      >
                        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {alerts.length > 0 && (
          <div className="pt-4 border-t border-[#ededed]/[0.08] space-y-2">
            <h3 className="text-xs font-medium text-[#ededed]">
              Recent Exposure Diff Alerts ({alerts.length})
            </h3>
            <div className="space-y-2">
              {alerts.slice(0, 8).map((a, idx) => (
                <div
                  key={`${a.job_id}-${idx}`}
                  className={`p-3 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
                    a.has_changes
                      ? 'bg-[#e5a04d]/10 border-[#e5a04d]/35'
                      : 'bg-[#141415] border-[#ededed]/[0.06]'
                  }`}
                >
                  <div>
                    <span className="font-medium text-[#ededed]">{a.name}</span>{' '}
                    <span className="font-mono text-[#3b82f6]">({a.target})</span>
                    <div className="text-[#a1a1a6] mt-0.5">{a.summary}</div>
                  </div>
                  <span className="text-[11px] font-mono text-[#85858b]">
                    {a.has_changes ? 'DIFF ALERT' : 'BASELINE'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
