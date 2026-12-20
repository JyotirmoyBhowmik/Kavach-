import { GitMerge, Plus, RefreshCw, Upload } from 'lucide-react';
import type { Role } from '../types/api';

interface AssetsHeaderBarProps {
  role: Role;
  loading: boolean;
  allowMutate: boolean;
  pendingIdentityCount: number;
  onRefresh: () => void;
  onOpenIdentity: () => void;
  onOpenImport: () => void;
  onOpenCreate: () => void;
}

export function AssetsHeaderBar({
  role,
  loading,
  allowMutate,
  pendingIdentityCount,
  onRefresh,
  onOpenIdentity,
  onOpenImport,
  onOpenCreate,
}: AssetsHeaderBarProps) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 id="assets-heading" className="text-2xl font-bold tracking-tight text-slate-900">
          Assets Inventory
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          {role === 'admin'
            ? 'Organization-wide inventory with full CRUD, soft-delete, identity resolution, and bulk CSV import.'
            : role === 'auditor'
              ? 'Organization-wide read-only inventory and deduplication view.'
              : role === 'analyst'
                ? 'Scoped to your assigned teams. Create, update, merge/split, or bulk import team assets.'
                : 'Scoped read-only inventory for your assigned remediation teams.'}
        </p>
      </div>

      <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Refresh</span>
        </button>
        <button
          type="button"
          onClick={onOpenIdentity}
          className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
        >
          <GitMerge className="h-4 w-4 shrink-0 text-slate-600" aria-hidden="true" />
          <span>Identity &amp; Dedup</span>
          {pendingIdentityCount > 0 && (
            <span className="font-mono text-xs tabular-nums text-amber-700">
              ({pendingIdentityCount})
            </span>
          )}
        </button>
        {allowMutate && (
          <>
            <button
              type="button"
              onClick={onOpenImport}
              className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
            >
              <Upload className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Import CSV</span>
            </button>
            <button
              type="button"
              onClick={onOpenCreate}
              className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Add Asset</span>
            </button>
          </>
        )}
      </div>
    </div>
  );
}
