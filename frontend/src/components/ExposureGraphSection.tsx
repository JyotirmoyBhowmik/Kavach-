import { useRef, useState, type PointerEvent } from 'react';
import { GitFork, List, Network, RotateCcw, Search, ZoomIn, ZoomOut } from 'lucide-react';
import {
  clampGraphZoom,
  filterExposurePaths,
  GRAPH_ZOOM_STEP,
  MAX_GRAPH_ZOOM,
  MIN_GRAPH_ZOOM,
} from '../lib/exposureGraphUi';

interface ExposurePathRow {
  id: string;
  chain: string[];
  sources: string;
  confidence: 'high' | 'medium' | 'low';
  toxicReason: string | null;
}

const SAMPLE_NOTICE =
  'Connect your collected topology via POST /api/v1/exposure-graph/analyze to visualize live tenant paths. Every edge displays its source and confidence; no attacks are simulated.';

export function ExposureGraphSection() {
  const [viewMode, setViewMode] = useState<'graph' | 'list'>('list');
  const [confFilter, setConfFilter] = useState<'all' | 'high' | 'medium' | 'low'>('all');
  const [nodeQuery, setNodeQuery] = useState('');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const dragStartRef = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);
  const [rows] = useState<ExposurePathRow[]>([]);

  const filtered = filterExposurePaths(rows, confFilter, nodeQuery);

  const handleResetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    dragStartRef.current = {
      x: event.clientX,
      y: event.clientY,
      panX: pan.x,
      panY: pan.y,
    };
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    const start = dragStartRef.current;
    if (!start) return;
    setPan({
      x: start.panX + (event.clientX - start.x),
      y: start.panY + (event.clientY - start.y),
    });
  };

  const handlePointerUp = (event: PointerEvent<HTMLDivElement>) => {
    dragStartRef.current = null;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <GitFork className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <span>Exposure Graph &amp; Choke-Point Analysis</span>
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Evidence-backed reachability from internet-exposed services to crown-jewel assets, with
            choke-point ranking and toxic-combination alerts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={nodeQuery}
              onChange={(e) => {
                setNodeQuery(e.target.value);
              }}
              placeholder="Filter node, source..."
              aria-label="Search exposure paths and nodes"
              className="w-44 rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
            />
          </div>
          <select
            value={confFilter}
            onChange={(e) => {
              setConfFilter(e.target.value as 'all' | 'high' | 'medium' | 'low');
            }}
            aria-label="Filter by edge confidence"
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="all">All confidence</option>
            <option value="high">High confidence</option>
            <option value="medium">Medium confidence</option>
            <option value="low">Low confidence</option>
          </select>
          <button
            type="button"
            onClick={() => {
              setViewMode('graph');
            }}
            className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 font-medium ${
              viewMode === 'graph'
                ? 'border-slate-900 bg-slate-900 text-white'
                : 'border-slate-300 bg-white text-slate-700'
            }`}
          >
            <Network className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Graph</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setViewMode('list');
            }}
            className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 font-medium ${
              viewMode === 'list'
                ? 'border-slate-900 bg-slate-900 text-white'
                : 'border-slate-300 bg-white text-slate-700'
            }`}
          >
            <List className="h-3.5 w-3.5" aria-hidden="true" />
            <span>List</span>
          </button>
        </div>
      </div>

      <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-600">
        {viewMode === 'graph' && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <span className="font-mono text-[11px] text-slate-500">
              Showing {String(filtered.length)} of {String(rows.length)} path(s) · Drag to pan
            </span>
            <div className="inline-flex items-center gap-1" role="group" aria-label="Graph zoom">
              <button
                type="button"
                aria-label="Zoom out"
                disabled={zoom <= MIN_GRAPH_ZOOM}
                onClick={() => {
                  setZoom((prev) => clampGraphZoom(prev - GRAPH_ZOOM_STEP));
                }}
                className="inline-flex items-center rounded border border-slate-300 bg-white p-1.5 text-slate-700 hover:bg-slate-50 disabled:opacity-40"
              >
                <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <span className="min-w-12 text-center font-mono text-[11px] tabular-nums text-slate-700">
                {String(Math.round(zoom * 100))}%
              </span>
              <button
                type="button"
                aria-label="Zoom in"
                disabled={zoom >= MAX_GRAPH_ZOOM}
                onClick={() => {
                  setZoom((prev) => clampGraphZoom(prev + GRAPH_ZOOM_STEP));
                }}
                className="inline-flex items-center rounded border border-slate-300 bg-white p-1.5 text-slate-700 hover:bg-slate-50 disabled:opacity-40"
              >
                <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={handleResetView}
                className="ml-1 inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                <span>Reset View</span>
              </button>
            </div>
          </div>
        )}

        {viewMode === 'graph' ? (
          filtered.length === 0 ? (
            <div
              role="img"
              aria-label="Exposure graph visualization"
              className="flex min-h-48 items-center justify-center rounded border border-dashed border-slate-300 bg-slate-50 p-6 text-center"
            >
              <p>
                {rows.length > 0
                  ? 'No exposure paths match the current filter.'
                  : SAMPLE_NOTICE}
              </p>
            </div>
          ) : (
            <div
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
              className="cursor-grab overflow-hidden rounded border border-slate-200 bg-slate-50 active:cursor-grabbing"
            >
              <svg
                role="img"
                aria-label="Interactive exposure path graph"
                viewBox={`0 0 720 ${String(Math.max(180, filtered.length * 90 + 40))}`}
                className="w-full select-none"
              >
                <g transform={`translate(${String(pan.x)}, ${String(pan.y)}) scale(${String(zoom)})`}>
                  {filtered.map((row, rIdx) => {
                    const y = 60 + rIdx * 90;
                    const stepX = Math.max(
                      120,
                      Math.floor(600 / Math.max(1, row.chain.length - 1)),
                    );
                    const stroke =
                      row.confidence === 'high'
                        ? '#047857'
                        : row.confidence === 'medium'
                          ? '#b45309'
                          : '#b91c1c';
                    return (
                      <g key={row.id}>
                        {row.chain.map((label, nIdx) => {
                          const x = 60 + nIdx * stepX;
                          return (
                            <g key={`${row.id}-${String(nIdx)}`}>
                              {nIdx > 0 && (
                                <line
                                  x1={x - stepX + 36}
                                  y1={y}
                                  x2={x - 36}
                                  y2={y}
                                  stroke={stroke}
                                  strokeWidth="2"
                                />
                              )}
                              <rect
                                x={x - 42}
                                y={y - 16}
                                width="84"
                                height="32"
                                rx="6"
                                fill="#ffffff"
                                stroke="#334155"
                              />
                              <text x={x} y={y + 4} textAnchor="middle" fontSize="10" fill="#0f172a">
                                {label.slice(0, 14)}
                              </text>
                            </g>
                          );
                        })}
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>
          )
        ) : filtered.length === 0 ? (
          <p className="py-6 text-center">
            {rows.length > 0 ? 'No exposure paths match the current filter.' : SAMPLE_NOTICE}
          </p>
        ) : (
          <table className="min-w-full divide-y divide-slate-200">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="py-2 pr-4 font-medium">Path</th>
                <th className="px-3 py-2 font-medium">Sources</th>
                <th className="px-3 py-2 font-medium">Confidence</th>
                <th className="pl-3 py-2 font-medium">Toxic Combination</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.map((row) => (
                <tr key={row.id}>
                  <td className="py-2 pr-4 font-mono text-slate-900">{row.chain.join(' → ')}</td>
                  <td className="px-3 py-2 font-mono">{row.sources}</td>
                  <td className="px-3 py-2 capitalize">{row.confidence}</td>
                  <td className="pl-3 py-2">{row.toxicReason ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
