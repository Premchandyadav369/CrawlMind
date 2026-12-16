'use client';

import Link from 'next/link';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, Database, Network, RefreshCw, Route, ZoomIn, ZoomOut } from 'lucide-react';
import {
  apiFetch,
  type EntityNeighborsResponse,
  type GraphExportResponse,
  type GraphPathResponse,
  type HydraDBStatusResponse,
} from '../../lib/api';

export default function GraphPage() {
  const [graph, setGraph] = useState<GraphExportResponse>({
    nodes: [],
    links: [],
    summary: { total_nodes: 0, total_edges: 0 },
  });
  const [pagerank, setPagerank] = useState<Record<string, number>>({});
  const [hydraStatus, setHydraStatus] = useState<HydraDBStatusResponse | null>(null);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [error, setError] = useState<string | null>(null);

  // Path finder
  const [sourceNode, setSourceNode] = useState('');
  const [targetNode, setTargetNode] = useState('');
  const [pathResult, setPathResult] = useState<GraphPathResponse | null>(null);
  const [selectedNeighbors, setSelectedNeighbors] = useState<EntityNeighborsResponse | null>(null);

  // Manual text ingest
  const [ingestText, setIngestText] = useState('');
  const [ingesting, setIngesting] = useState(false);

  const loadGraph = useCallback(async () => {
    try {
      const [graphData, rankData, hydraData] = await Promise.all([
        apiFetch<GraphExportResponse>('/api/v1/graph/export'),
        apiFetch<{ pagerank: Record<string, number> }>('/api/v1/graph/pagerank'),
        apiFetch<HydraDBStatusResponse>('/api/v1/graph/hydradb/status'),
      ]);
      setGraph(graphData);
      setPagerank(rankData.pagerank || {});
      setHydraStatus(hydraData);
      if (graphData.nodes.length > 0) {
        const defaultNode = graphData.nodes[0].id;
        setSelectedNode((prev) => prev || defaultNode);
        setSourceNode((prev) => prev || defaultNode);
        setTargetNode((prev) => prev || graphData.nodes[Math.min(2, graphData.nodes.length - 1)].id);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch knowledge graph');
    }
  }, []);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    if (!selectedNode) return;
    let active = true;
    const params = new URLSearchParams({ entity: selectedNode, limit: '8' });
    apiFetch<EntityNeighborsResponse>(`/api/v1/graph/neighbors?${params.toString()}`)
      .then((res) => {
        if (active) setSelectedNeighbors(res);
      })
      .catch(() => {
        if (active) setSelectedNeighbors(null);
      });
    return () => {
      active = false;
    };
  }, [selectedNode]);

  // Compute deterministic circular/radial coordinates for SVG topology view
  const positionedNodes = useMemo(() => {
    const visible = graph.nodes.slice(0, 24);
    const count = Math.max(1, visible.length);
    const cx = 340;
    const cy = 220;
    const coords: Record<string, { x: number; y: number }> = {};

    visible.forEach((node, idx) => {
      if (idx === 0 && count > 3) {
        coords[node.id] = { x: cx, y: cy };
      } else {
        const ringIdx = count > 3 ? idx - 1 : idx;
        const ringCount = count > 3 ? count - 1 : count;
        const angle = (2 * Math.PI * ringIdx) / ringCount - Math.PI / 2;
        const radius = ringIdx % 2 === 0 ? 170 : 125;
        coords[node.id] = {
          x: Math.round(cx + radius * Math.cos(angle)),
          y: Math.round(cy + radius * Math.sin(angle)),
        };
      }
    });
    return { visible, coords };
  }, [graph.nodes]);

  const handleFindPath = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceNode || !targetNode) return;
    try {
      const params = new URLSearchParams({ source: sourceNode, target: targetNode });
      const res = await apiFetch<GraphPathResponse>(`/api/v1/graph/path?${params.toString()}`);
      setPathResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Path search failed');
    }
  };

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ingestText.trim()) return;
    setIngesting(true);
    try {
      await apiFetch('/api/v1/graph/ingest', {
        method: 'POST',
        body: JSON.stringify({ text: ingestText.trim() }),
      });
      setIngestText('');
      await loadGraph();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to extract triples');
    } finally {
      setIngesting(false);
    }
  };

  const handleSyncHydraDB = async () => {
    setSyncMessage(null);
    setError(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/v1/graph/hydradb/sync', {
        method: 'POST',
      });
      setSyncMessage(res.message);
      await loadGraph();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'HydraDB sync failed');
    }
  };

  const highlightedPathNodes = new Set(pathResult?.path_nodes || []);

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-[#ededed]/[0.08] pb-6">
        <div>
          <h1 className="text-2xl font-medium tracking-tight text-[#ededed]">
            Connections &amp; Knowledge Graph
          </h1>
          <p className="text-sm text-[#a1a1a6] mt-1">
            Explore how people, companies, domains, and tools connect together—stored in HydraDB for fast path finding and 1-hop exploration
          </p>
        </div>

        <button
          type="button"
          onClick={loadGraph}
          className="btn-secondary h-9 px-3.5 rounded-lg text-xs font-medium inline-flex items-center gap-2 self-start sm:self-auto"
        >
          <RefreshCw className="h-3.5 w-3.5 text-[#a1a1a6]" strokeWidth={1.5} aria-hidden="true" />
          <span>Refresh graph</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="p-4 rounded-xl bg-[#e5484d]/10 border border-[#e5484d]/30 text-xs text-[#ededed] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#e5484d] shrink-0" strokeWidth={1.5} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* Top-Level HydraDB Distributed Engine Bar */}
      {hydraStatus && (
        <section
          aria-label="HydraDB engine status"
          className="surface-card rounded-xl p-4 flex flex-wrap items-center justify-between gap-4 text-xs"
        >
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-[#3b82f6]" strokeWidth={1.5} aria-hidden="true" />
              <span className="font-medium text-[#ededed]">HydraDB engine:</span>
              <span
                className={`font-mono ${
                  hydraStatus.reachable
                    ? 'text-[#4cc38a]'
                    : hydraStatus.enabled
                    ? 'text-[#e5a04d]'
                    : 'text-[#a1a1a6]'
                }`}
              >
                {hydraStatus.backend}
              </span>
            </div>
            <span className="font-mono text-[#85858b]">
              graph={hydraStatus.graph_id} · cell={hydraStatus.cell_id}
            </span>
          </div>

          <div className="flex items-center gap-3">
            {syncMessage && <span className="text-[#4cc38a] font-mono">{syncMessage}</span>}
            <button
              type="button"
              onClick={handleSyncHydraDB}
              className="btn-secondary h-8 px-3 rounded-lg text-xs font-medium"
            >
              Sync to HydraDB
            </button>
          </div>
        </section>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* SVG Topology Canvas */}
        <section className="lg:col-span-2 surface-card rounded-xl p-5 space-y-4" aria-labelledby="canvas-heading">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
              <h2 id="canvas-heading" className="text-sm font-medium text-[#ededed]">
                Entity relationship map
              </h2>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-[#85858b] tabular-nums mr-2">
                {graph.summary.total_nodes} nodes · {graph.summary.total_edges} edges
              </span>
              <button
                type="button"
                aria-label="Zoom out graph"
                onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
                className="btn-secondary h-7 w-7 rounded inline-flex items-center justify-center"
              >
                <ZoomOut className="h-3.5 w-3.5 text-[#a1a1a6]" />
              </button>
              <button
                type="button"
                aria-label="Zoom in graph"
                onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
                className="btn-secondary h-7 w-7 rounded inline-flex items-center justify-center"
              >
                <ZoomIn className="h-3.5 w-3.5 text-[#a1a1a6]" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="btn-secondary h-7 px-2 rounded text-[11px] font-mono"
              >
                {Math.round(zoom * 100)}%
              </button>
            </div>
          </div>

          <div className="rounded-lg bg-[#0f0f10] border border-[#ededed]/[0.06] overflow-hidden">
            <svg
              role="img"
              aria-label={`Knowledge graph containing ${graph.summary.total_nodes} nodes and ${graph.summary.total_edges} edges`}
              viewBox="0 0 680 440"
              className="w-full h-[420px] block"
            >
              <defs>
                <marker
                  id="arrow"
                  viewBox="0 0 10 10"
                  refX="18"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#52525b" />
                </marker>
              </defs>
              <g transform={`translate(${340 * (1 - zoom)}, ${220 * (1 - zoom)}) scale(${zoom})`}>

              {graph.links.map((edge, idx) => {
                const p1 = positionedNodes.coords[edge.source];
                const p2 = positionedNodes.coords[edge.target];
                if (!p1 || !p2) return null;
                const isSelected =
                  selectedNode === edge.source ||
                  selectedNode === edge.target ||
                  (highlightedPathNodes.has(edge.source) && highlightedPathNodes.has(edge.target));
                const mx = (p1.x + p2.x) / 2;
                const my = (p1.y + p2.y) / 2;
                return (
                  <g key={`${edge.source}-${edge.target}-${idx}`}>
                    <line
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke={isSelected ? '#3b82f6' : 'rgba(237,237,237,0.14)'}
                      strokeWidth={isSelected ? 1.8 : 1}
                      markerEnd="url(#arrow)"
                    />
                    {isSelected && (
                      <text
                        x={mx}
                        y={my - 4}
                        textAnchor="middle"
                        fill="#a1a1a6"
                        fontSize="10"
                        fontFamily="monospace"
                      >
                        {edge.predicate}
                      </text>
                    )}
                  </g>
                );
              })}

              {positionedNodes.visible.map((node) => {
                const pos = positionedNodes.coords[node.id];
                if (!pos) return null;
                const isActive = selectedNode === node.id || highlightedPathNodes.has(node.id);
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNode(node.id)}
                    className="cursor-pointer"
                  >
                    <circle
                      cx={pos.x}
                      cy={pos.y}
                      r={isActive ? 16 : 12}
                      fill={isActive ? '#3b82f6' : '#232325'}
                      stroke={isActive ? '#ededed' : 'rgba(237,237,237,0.28)'}
                      strokeWidth={1.5}
                    />
                    <text
                      x={pos.x}
                      y={pos.y + 28}
                      textAnchor="middle"
                      fill={isActive ? '#ededed' : '#a1a1a6'}
                      fontSize="11"
                      fontFamily="sans-serif"
                    >
                      {node.label.slice(0, 18)}
                    </text>
                  </g>
                );
              })}
              </g>
            </svg>
          </div>

          {selectedNode && (
            <div className="p-3.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <div>
                  <span className="text-[#85858b]">Selected entity: </span>
                  <span className="font-medium text-[#ededed]">{selectedNode}</span>
                </div>
                <span className="font-mono text-[#4cc38a] tabular-nums">
                  PageRank: {pagerank[selectedNode] ?? '0.0000'}
                </span>
              </div>
              <Link
                href={`/detective?target=${encodeURIComponent(selectedNode)}`}
                className="btn-primary h-7 px-3 rounded text-[11px] font-medium inline-flex items-center"
              >
                Run OSINT Sweep on Node →
              </Link>
            </div>
          )}
        </section>

        {/* Controls: Path Finder + Ingest + Triples List */}
        <div className="space-y-6">
          <section className="surface-card rounded-xl p-5 space-y-4" aria-labelledby="path-heading">
            <div className="flex items-center gap-2 border-b border-[#ededed]/[0.08] pb-3">
              <Route className="h-4 w-4 text-[#85858b]" strokeWidth={1.5} aria-hidden="true" />
              <h2 id="path-heading" className="text-sm font-medium text-[#ededed]">
                Shortest relation path
              </h2>
            </div>

            <form onSubmit={handleFindPath} className="space-y-3 text-xs">
              <div>
                <label htmlFor="path-source" className="block text-[#a1a1a6] mb-1">
                  Source entity
                </label>
                <select
                  id="path-source"
                  value={sourceNode}
                  onChange={(e) => setSourceNode(e.target.value)}
                  className="w-full h-9 px-2.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-[#ededed]"
                >
                  {graph.nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="path-target" className="block text-[#a1a1a6] mb-1">
                  Target entity
                </label>
                <select
                  id="path-target"
                  value={targetNode}
                  onChange={(e) => setTargetNode(e.target.value)}
                  className="w-full h-9 px-2.5 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-[#ededed]"
                >
                  {graph.nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.label}
                    </option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn-secondary w-full h-9 rounded-lg font-medium">
                Trace path
              </button>
            </form>

            {pathResult && (
              <div className="p-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.08] text-xs space-y-1.5">
                {pathResult.found ? (
                  <>
                    <div className="flex items-center justify-between text-[#4cc38a] font-mono">
                      <span>Hops: {pathResult.path_length}</span>
                      {pathResult.engine && <span className="text-[#85858b]">{pathResult.engine}</span>}
                    </div>
                    <div className="text-[#ededed] font-mono">
                      {pathResult.path_nodes?.join(' -> ')}
                    </div>
                  </>
                ) : (
                  <div className="text-[#e5a04d]">{pathResult.reason}</div>
                )}
              </div>
            )}
          </section>

          <section className="surface-card rounded-xl p-5 space-y-3" aria-labelledby="neighbors-heading">
            <div className="flex items-center justify-between">
              <h2 id="neighbors-heading" className="text-sm font-medium text-[#ededed]">
                Connected neighbors (1-hop)
              </h2>
              {selectedNeighbors && (
                <span className="text-[11px] font-mono text-[#85858b]">
                  deg={selectedNeighbors.degree} · {selectedNeighbors.engine}
                </span>
              )}
            </div>
            {selectedNeighbors && selectedNeighbors.neighbors.length > 0 ? (
              <ul className="space-y-1.5 text-xs">
                {selectedNeighbors.neighbors.slice(0, 6).map((nbr, i) => (
                  <li key={i} className="flex items-center justify-between gap-2 font-mono">
                    <span className="text-[#3b82f6] truncate">{nbr.predicate}</span>
                    <span className="text-[#ededed] truncate">{nbr.neighbor}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-[#85858b]">Select a node on the canvas to inspect its edges.</p>
            )}
          </section>

          <section className="surface-card rounded-xl p-5 space-y-3" aria-labelledby="ingest-heading">
            <h2 id="ingest-heading" className="text-sm font-medium text-[#ededed]">
              Extract triples from text
            </h2>
            <form onSubmit={handleIngest} className="space-y-3">
              <label htmlFor="ingest-text" className="visually-hidden">
                Text for triple extraction
              </label>
              <textarea
                id="ingest-text"
                rows={3}
                required
                placeholder="SPYDER integrates HydraDB and runs multi-source OSINT."
                value={ingestText}
                onChange={(e) => setIngestText(e.target.value)}
                className="w-full p-3 rounded-lg bg-[#232325] border border-[#ededed]/[0.1] text-xs text-[#ededed] placeholder-[#85858b]"
              />
              <button
                type="submit"
                disabled={ingesting}
                className="btn-primary w-full h-9 rounded-lg text-xs font-medium disabled:opacity-50"
              >
                {ingesting ? 'Extracting...' : 'Ingest into graph'}
              </button>
            </form>
          </section>
        </div>
      </div>

      {/* Accessible Semantic Table Alternative for Graph Triples */}
      <section className="surface-card rounded-xl p-6 space-y-4" aria-labelledby="triples-table-heading">
        <h2 id="triples-table-heading" className="text-base font-medium text-[#ededed]">
          Extracted relation triples
        </h2>

        <div tabIndex={0} role="region" aria-labelledby="triples-table-heading" className="overflow-x-auto max-h-80">
          <table className="w-full text-left border-collapse text-xs">
            <caption className="visually-hidden">Subject predicate object graph triples</caption>
            <thead>
              <tr className="border-b border-[#ededed]/[0.08] text-[#85858b]">
                <th scope="col" className="py-2 pr-4 font-medium">Subject</th>
                <th scope="col" className="py-2 pr-4 font-medium">Predicate</th>
                <th scope="col" className="py-2 pr-4 font-medium">Object</th>
                <th scope="col" className="py-2 font-medium text-right">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#ededed]/[0.06]">
              {graph.links.map((edge, idx) => (
                <tr key={idx}>
                  <th scope="row" className="py-2.5 pr-4 font-normal text-[#ededed]">{edge.source}</th>
                  <td className="py-2.5 pr-4 font-mono text-[#3b82f6]">{edge.predicate}</td>
                  <td className="py-2.5 pr-4 text-[#ededed]">{edge.target}</td>
                  <td className="py-2.5 text-right font-mono tabular-nums text-[#85858b]">
                    {edge.confidence}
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
