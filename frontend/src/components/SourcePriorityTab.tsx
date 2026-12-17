import { ArrowDown, ArrowUp } from 'lucide-react';
import { formatSourceDisplayName } from '../lib/identityDomain';

interface SourcePriorityTabProps {
  priorityDraft: readonly string[];
  canEditPriority: boolean;
  priorityChanged: boolean;
  busy: boolean;
  onMove: (idx: number, direction: 'up' | 'down') => void;
  onSave: () => void;
}

export function SourcePriorityTab({
  priorityDraft,
  canEditPriority,
  priorityChanged,
  busy,
  onMove,
  onSave,
}: SourcePriorityTabProps) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-900">Tenant Source Priority Order</h2>
          <p className="mt-1 text-xs text-slate-600">
            Higher-ranked sources determine canonical severity, display attribution order, and
            exact-timestamp conflict tie-breaks. Findings remain open if any source reports open
            without a strictly newer verified fix, and stale sources never close a finding on their
            own.
          </p>
        </div>
        {canEditPriority && (
          <button
            type="button"
            disabled={busy || !priorityChanged}
            onClick={onSave}
            className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            Save Priority &amp; Reconcile
          </button>
        )}
      </div>

      {!canEditPriority && (
        <p className="text-xs text-slate-500">
          Read-only view. Only tenant administrators can modify source priority order.
        </p>
      )}

      {priorityDraft.length === 0 ? (
        <p className="py-4 text-sm text-slate-500">No source priorities configured yet.</p>
      ) : (
        <ol className="divide-y divide-slate-200 rounded-md border border-slate-200">
          {priorityDraft.map((srcKey, idx) => (
            <li
              key={srcKey}
              className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm"
            >
              <div className="flex items-center gap-3">
                <span className="w-6 font-mono text-xs tabular-nums text-slate-500">
                  #{idx + 1}
                </span>
                <span className="font-medium text-slate-900">
                  {formatSourceDisplayName(srcKey)}
                </span>
                <span className="font-mono text-xs text-slate-500">{srcKey}</span>
              </div>

              {canEditPriority && (
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => {
                      onMove(idx, 'up');
                    }}
                    aria-label={`Move ${formatSourceDisplayName(srcKey)} up`}
                    className="inline-flex h-8 w-8 items-center justify-center rounded border border-slate-200 text-slate-700 hover:bg-slate-50 disabled:opacity-30"
                  >
                    <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === priorityDraft.length - 1}
                    onClick={() => {
                      onMove(idx, 'down');
                    }}
                    aria-label={`Move ${formatSourceDisplayName(srcKey)} down`}
                    className="inline-flex h-8 w-8 items-center justify-center rounded border border-slate-200 text-slate-700 hover:bg-slate-50 disabled:opacity-30"
                  >
                    <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
