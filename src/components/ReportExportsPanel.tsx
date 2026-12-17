import { Download, FileSpreadsheet } from 'lucide-react';
import type { ReportExportRecord } from '../types/api';

interface ReportExportsPanelProps {
  title: string;
  subtitle?: string;
  reportExports: readonly ReportExportRecord[];
  onSaveCsvSnapshot: () => void;
  onDownload: (reportId: string) => void;
}

export function ReportExportsPanel({
  title,
  subtitle,
  reportExports,
  onSaveCsvSnapshot,
  onDownload,
}: ReportExportsPanelProps) {
  return (
    <section
      aria-labelledby="generated-reports-heading"
      className="rounded-lg border border-slate-200 bg-white"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-6 py-4">
        <div>
          <h2 id="generated-reports-heading" className="text-base font-semibold text-slate-900">
            {title}
          </h2>
          {subtitle && <p className="mt-0.5 text-xs text-slate-600">{subtitle}</p>}
        </div>
        <button
          type="button"
          onClick={onSaveCsvSnapshot}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
        >
          <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Save CSV Snapshot</span>
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th scope="col" className="px-6 py-3">
                Report Title
              </th>
              <th scope="col" className="px-6 py-3">
                Format · Type
              </th>
              <th scope="col" className="px-6 py-3 text-right">
                Size
              </th>
              <th scope="col" className="px-6 py-3">
                Created
              </th>
              <th scope="col" className="px-6 py-3 text-right">
                Download
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {reportExports.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-6 py-5 text-center text-xs text-slate-500">
                  No generated report exports yet. Use Export PDF or Save CSV Snapshot above.
                </td>
              </tr>
            ) : (
              reportExports.map((rep) => (
                <tr key={rep.id} className="hover:bg-slate-50">
                  <td className="px-6 py-3 font-medium text-slate-900">{rep.title}</td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">
                    {rep.format.toUpperCase()} · {rep.report_type}
                  </td>
                  <td className="px-6 py-3 text-right font-mono tabular-nums text-xs text-slate-700">
                    {(rep.size_bytes / 1024).toFixed(1)} KB
                  </td>
                  <td className="px-6 py-3 font-mono text-xs text-slate-600">
                    {new Date(rep.created_at).toLocaleString()}
                  </td>
                  <td className="px-6 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => {
                        onDownload(rep.id);
                      }}
                      className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Download</span>
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
