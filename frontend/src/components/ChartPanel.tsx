import { useState, type ReactNode } from 'react';
import { BarChart2, Download, Table as TableIcon } from 'lucide-react';
import { exportRowsToCsv, slugifyFilename } from '../lib/chartExport';

interface ChartPanelProps {
  id: string;
  title: string;
  subtitle?: string;
  headerRight?: ReactNode;
  exportData?: readonly Record<string, unknown>[];
  chart: ReactNode;
  table: ReactNode;
}

function triggerDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function ChartPanel({
  id,
  title,
  subtitle,
  headerRight,
  exportData,
  chart,
  table,
}: ChartPanelProps) {
  const [viewMode, setViewMode] = useState<'chart' | 'table'>('chart');
  const canExport = exportData !== undefined && exportData.length > 0;
  const baseName = slugifyFilename(title);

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
          {canExport && (
            <div className="inline-flex items-center gap-1" role="group" aria-label={`Export ${title}`}>
              <button
                type="button"
                onClick={() => {
                  triggerDownload(
                    exportRowsToCsv(exportData),
                    `${baseName}.csv`,
                    'text/csv;charset=utf-8;',
                  );
                }}
                aria-label={`Export ${title} as CSV`}
                className="inline-flex min-h-9 items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>CSV</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  triggerDownload(
                    JSON.stringify(exportData, null, 2),
                    `${baseName}.json`,
                    'application/json;charset=utf-8;',
                  );
                }}
                aria-label={`Export ${title} as JSON`}
                className="inline-flex min-h-9 items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>JSON</span>
              </button>
            </div>
          )}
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
