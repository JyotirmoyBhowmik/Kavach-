import type { ChangeEvent, RefObject } from 'react';
import { Download, Plus, Trash2, Upload } from 'lucide-react';
import type { MappingTemplateRecord } from '../types/api';

interface ConnectorMappingTemplatesPanelProps {
  templates: readonly MappingTemplateRecord[];
  isAdmin: boolean;
  importInputRef: RefObject<HTMLInputElement | null>;
  onImport: (event: ChangeEvent<HTMLInputElement>) => Promise<void>;
  onExport: (templateId: string) => Promise<void>;
  onDelete: (templateId: string, templateName: string) => Promise<void>;
  onNewGenericConnector: () => void;
  formatTimestamp: (iso: string | null) => string;
}

export function ConnectorMappingTemplatesPanel({
  templates,
  isAdmin,
  importInputRef,
  onImport,
  onExport,
  onDelete,
  onNewGenericConnector,
  formatTimestamp,
}: ConnectorMappingTemplatesPanelProps) {
  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Tenant Mapping Templates (Generic Connectors)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Reusable, credential-free JSONPath mapping definitions scoped to this tenant. Export or
            import JSON across environments.
          </p>
        </div>
        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => importInputRef.current?.click()}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Import Template JSON</span>
            </button>
            <input
              ref={importInputRef}
              type="file"
              accept=".json,application/json"
              onChange={(event) => void onImport(event)}
              className="hidden"
            />
            <button
              type="button"
              onClick={onNewGenericConnector}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>New Generic Connector</span>
            </button>
          </div>
        )}
      </div>

      {templates.length === 0 ? (
        <div className="px-6 py-8 text-center text-sm text-slate-600">
          No saved mapping templates yet. Open the Generic Connector builder to save or import a
          reusable template.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th className="px-5 py-2.5">Template</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Vendor Hint</th>
                <th className="px-4 py-2.5">Updated</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {templates.map((tpl) => (
                <tr key={tpl.id} className="hover:bg-slate-50/50">
                  <td className="px-5 py-3">
                    <span className="block font-medium text-slate-900">{tpl.name}</span>
                    {tpl.description && (
                      <span className="block text-[11px] text-slate-500">{tpl.description}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-700">{tpl.mode}</td>
                  <td className="px-4 py-3 text-slate-600">{tpl.vendor_hint ?? '—'}</td>
                  <td className="px-4 py-3 font-mono text-slate-500">
                    {formatTimestamp(tpl.updated_at)}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => void onExport(tpl.id)}
                        className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" />
                        <span>Export</span>
                      </button>
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => void onDelete(tpl.id, tpl.name)}
                          className="inline-flex min-h-7 items-center gap-1 rounded border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                        >
                          <Trash2 className="h-3 w-3" aria-hidden="true" />
                          <span>Delete</span>
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
