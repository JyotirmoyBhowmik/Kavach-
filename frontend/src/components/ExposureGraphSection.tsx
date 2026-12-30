import { useState } from 'react';
import { GitFork, List, Network } from 'lucide-react';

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
  const [rows] = useState<ExposurePathRow[]>([]);

  const filtered = rows.filter((r) => confFilter === 'all' || r.confidence === confFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-900">
            <GitFork className="h-5 w-5 text-slate-700" aria-hidden="true" />
            <span>Exposure Graph &amp; Choke-Point Analysis</span>
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Evidence-backed reachability from internet-exposed services to crown-jewel assets,
            with choke-point ranking and toxic-combination alerts.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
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

      <section className="rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-600">
        {viewMode === 'graph' ? (
          <div
            role="img"
            aria-label="Exposure graph visualization"
            className="flex min-h-48 items-center justify-center rounded border border-dashed border-slate-300 bg-slate-50 p-6 text-center"
          >
            <p>{SAMPLE_NOTICE}</p>
          </div>
        ) : filtered.length === 0 ? (
          <p className="py-6 text-center">{SAMPLE_NOTICE}</p>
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
