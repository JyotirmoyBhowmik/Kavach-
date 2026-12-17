import { useState, type ReactNode } from 'react';
import { BarChart2, Table as TableIcon } from 'lucide-react';

interface ChartPanelProps {
  id: string;
  title: string;
  subtitle?: string;
  headerRight?: ReactNode;
  chart: ReactNode;
  table: ReactNode;
}

export function ChartPanel({ id, title, subtitle, headerRight, chart, table }: ChartPanelProps) {
  const [viewMode, setViewMode] = useState<'chart' | 'table'>('chart');

  return (
    <section
      aria-labelledby={id}
      className="rounded-lg border border-slate-200 bg-white flex flex-col"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 px-5 py-4">
        <div className="min-w-0">
          <h2 id={id} className="text-base font-semibold text-slate-900">
            {title}
          </h2>
          {subtitle && <p className="mt-0.5 text-xs text-slate-600">{subtitle}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {headerRight}
          <div
            role="group"
            aria-label={`${title} display mode`}
            className="inline-flex rounded-md border border-slate-300 bg-slate-50 p-0.5"
          >
            <button
              type="button"
              onClick={() => {
                setViewMode('chart');
              }}
              aria-pressed={viewMode === 'chart'}
              className={`inline-flex min-h-9 items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                viewMode === 'chart'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-700 hover:bg-slate-100'
              }`}
            >
              <BarChart2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Chart</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setViewMode('table');
              }}
              aria-pressed={viewMode === 'table'}
              className={`inline-flex min-h-9 items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                viewMode === 'table'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-700 hover:bg-slate-100'
              }`}
            >
              <TableIcon className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Data Table</span>
            </button>
          </div>
        </div>
      </div>

      <div className="p-5 flex-1">
        {viewMode === 'chart' ? chart : <div className="overflow-x-auto">{table}</div>}
      </div>
    </section>
  );
}
