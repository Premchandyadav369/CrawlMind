'use client';

import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, ArrowUp, ChevronDown, ChevronRight, Cpu, ExternalLink, RefreshCw } from 'lucide-react';
import { apiFetch, type JarvisBriefing, type JarvisCommandResponse } from '../../lib/api';

interface ChatMessage {
  id: string;
  role: 'user' | 'jarvis';
  text: string;
  response?: JarvisCommandResponse;
}

const QUICK_PROMPTS = [
  'Show cluster status and telemetry briefing',
  'Find relation path between CrawlMind and Docker',
  'Summarize hybrid RAG architecture',
  'Audit https://docs.python.org/3/ for compliance',
];

export default function JarvisPage() {
  const [briefing, setBriefing] = useState<JarvisBriefing | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [command, setCommand] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});

  const loadBriefing = useCallback(async () => {
    try {
      const data = await apiFetch<JarvisBriefing>('/api/v1/jarvis/briefing');
      setBriefing(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach J.A.R.V.I.S. core');
    }
  }, []);

  useEffect(() => {
    loadBriefing();
  }, [loadBriefing]);

  const sendCommand = async (promptText: string) => {
    const clean = promptText.trim();
    if (!clean || running) return;

    const userMsgId = `u_${Date.now()}`;
    setMessages((prev) => [...prev, { id: userMsgId, role: 'user', text: clean }]);
    setCommand('');
    setRunning(true);
    setError(null);

    try {
      const res = await apiFetch<JarvisCommandResponse>('/api/v1/jarvis/command', {
        method: 'POST',
        body: JSON.stringify({
          command: clean,
          session_id: sessionId,
          execute_actions: true,
        }),
      });
      setSessionId(res.session_id);
      const replyId = `j_${Date.now()}`;
      setMessages((prev) => [
        ...prev,
        { id: replyId, role: 'jarvis', text: res.reply, response: res },
      ]);
      await loadBriefing();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Command execution failed');
    } finally {
      setRunning(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await sendCommand(command);
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            J.A.R.V.I.S. intelligence core
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Natural-language multi-tool orchestration across SSRF auditing, live crawling, Hybrid RAG, and graph traversal
          </p>
        </div>

        <button
          type="button"
          onClick={loadBriefing}
          className="btn-secondary h-9 px-3.5 rounded-lg text-xs font-medium inline-flex items-center gap-2 self-start sm:self-auto"
        >
          <RefreshCw className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
          <span>Refresh briefing</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Command Stream Workspace */}
        <section className="lg:col-span-2 surface-card rounded-xl flex flex-col h-[620px]" aria-labelledby="stream-heading">
          <div className="px-5 py-3.5 border-b border-[#ededed]/[0.08] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#3b82f6]" strokeWidth={1.5} aria-hidden="true" />
              <h2 id="stream-heading" className="text-sm font-medium text-[#ededed]">
                Command console
              </h2>
            </div>
            <span className="text-xs font-mono text-[#85858b]">
              {briefing ? briefing.cognition_mode : 'connecting'}
            </span>
          </div>

          <div
            role="log"
            aria-live="polite"
            className="flex-1 overflow-y-auto p-5 space-y-4 bg-[#0f0f10]"
          >
            {messages.length === 0 ? (
              <div className="space-y-4 py-6">
                <p className="text-sm text-[#a1a1a6]">
                  Issue a multi-step command or select a diagnostic prompt below.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {QUICK_PROMPTS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => sendCommand(q)}
                      className="text-left p-3 rounded-lg bg-[#19191b] border border-[#ededed]/[0.08] hover:border-[#3b82f6]/50 text-xs text-[#ededed] transition-colors"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`p-4 rounded-xl text-sm space-y-3 ${
                    msg.role === 'user'
                      ? 'bg-[#232325] border border-[#ededed]/[0.1] ml-8'
                      : 'bg-[#19191b] border border-[#ededed]/[0.08] mr-4'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs font-mono text-[#85858b]">
                    <span>{msg.role === 'user' ? 'Operator' : 'J.A.R.V.I.S.'}</span>
                    {msg.response && (
                      <span className="text-[#3b82f6]">{msg.response.intent}</span>
                    )}
                  </div>

                  <p className="text-[#ededed] text-xs sm:text-sm leading-relaxed whitespace-pre-line">
                    {msg.text}
                  </p>

                  {msg.response && msg.response.trace.length > 0 && (
                    <div className="border-t border-[#ededed]/[0.08] pt-2.5">
                      <button
                        type="button"
                        aria-expanded={!!expandedTraces[msg.id]}
                        onClick={() =>
                          setExpandedTraces((prev) => ({ ...prev, [msg.id]: !prev[msg.id] }))
                        }
                        className="text-xs font-mono text-[#a1a1a6] hover:text-[#ededed] inline-flex items-center gap-1.5"
                      >
                        {expandedTraces[msg.id] ? (
                          <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        )}
                        <span>Execution trace ({msg.response.trace.length} steps)</span>
                      </button>

                      {expandedTraces[msg.id] && (
                        <div className="mt-2 space-y-1.5 font-mono text-[11px]">
                          {msg.response.trace.map((step) => (
                            <div
                              key={step.step}
                              className="p-2 rounded bg-[#0f0f10] border border-[#ededed]/[0.06] flex flex-wrap items-center justify-between gap-2"
                            >
                              <div className="space-x-2">
                                <span className="text-[#85858b]">#{step.step}</span>
                                <span className="text-[#3b82f6]">{step.tool}</span>
                                <span className="text-[#a1a1a6]">{step.detail}</span>
                              </div>
                              <span className="text-[#4cc38a] tabular-nums">
                                {step.status} · {step.duration_ms}ms
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {msg.response && msg.response.citations.length > 0 && (
                    <div className="border-t border-[#ededed]/[0.08] pt-2.5 flex flex-wrap gap-2">
                      {msg.response.citations.map((cit) => (
                        <a
                          key={cit.id}
                          href={cit.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#232325] text-[11px] text-[#3b82f6] hover:underline"
                        >
                          <span>[{cit.id}] {cit.title}</span>
                          <ExternalLink className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                        </a>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form onSubmit={handleSubmit} className="p-4 border-t border-[#ededed]/[0.08] flex gap-2.5 bg-[#19191b]">
            <label htmlFor="jarvis-command" className="visually-hidden">
              Command for J.A.R.V.I.S.
            </label>
            <input
              id="jarvis-command"
              name="command"
              type="text"
              required
              placeholder="Ask or command (e.g. Crawl https://example.com and summarize)"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              className="flex-1 h-10 px-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-sm text-[#ededed] placeholder-[#85858b]"
            />
            <button
              type="submit"
              disabled={running}
              aria-label="Send command"
              className="btn-primary h-10 px-4 rounded-lg text-sm font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
            >
              <ArrowUp className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              <span>{running ? 'Running' : 'Execute'}</span>
            </button>
          </form>
        </section>

        {/* Live Operational Briefing */}
        <aside className="space-y-5" aria-labelledby="briefing-heading">
          <div className="surface-card rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-[#ededed]/[0.08] pb-3">
              <h2 id="briefing-heading" className="text-sm font-medium text-[#ededed]">
                Operational briefing
              </h2>
              <span
                className={`text-xs font-mono ${
                  briefing?.status === 'NOMINAL' ? 'text-[#4cc38a]' : 'text-[#e5a04d]'
                }`}
              >
                {briefing?.status || '—'}
              </span>
            </div>

            {briefing ? (
              <dl className="space-y-2.5 text-xs">
                <div className="flex justify-between">
                  <dt className="text-[#a1a1a6]">Indexed chunks</dt>
                  <dd className="font-mono tabular-nums text-[#ededed]">{briefing.telemetry.indexed_chunks}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-[#a1a1a6]">Graph entities</dt>
                  <dd className="font-mono tabular-nums text-[#ededed]">
                    {briefing.telemetry.graph_nodes} ({briefing.telemetry.graph_edges} edges)
                  </dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-[#a1a1a6]">Active schedules</dt>
                  <dd className="font-mono tabular-nums text-[#ededed]">{briefing.telemetry.active_schedules}</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-[#a1a1a6]">Legal skips</dt>
                  <dd className="font-mono tabular-nums text-[#ededed]">{briefing.telemetry.legal_skips}</dd>
                </div>
              </dl>
            ) : (
              <p className="text-xs text-[#85858b]">Loading briefing...</p>
            )}
          </div>

          {briefing && briefing.top_entities.length > 0 && (
            <div className="surface-card rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-medium text-[#ededed]">Top PageRank entities</h3>
              <ul className="space-y-2 text-xs">
                {briefing.top_entities.map((ent) => (
                  <li key={ent.entity} className="flex items-center justify-between">
                    <span className="text-[#ededed]">{ent.entity}</span>
                    <span className="font-mono tabular-nums text-[#3b82f6]">{ent.pagerank}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {briefing && briefing.recommendations.length > 0 && (
            <div className="surface-card rounded-xl p-5 space-y-2.5">
              <h3 className="text-sm font-medium text-[#ededed]">Advisory notes</h3>
              <ul className="space-y-2 text-xs text-[#a1a1a6]">
                {briefing.recommendations.map((rec, i) => (
                  <li key={i} className="leading-relaxed">
                    {rec}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
