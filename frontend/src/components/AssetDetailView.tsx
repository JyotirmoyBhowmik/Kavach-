import { useState } from 'react';
import { ArrowLeft, Globe, Lock, Pencil, Trash2 } from 'lucide-react';
import { formatInventoryFreshness, freshnessTextClass } from '../lib/agentOperations';
import {
  ASSET_ENVIRONMENTS,
  ASSET_TYPES,
  CRITICALITY_LABELS,
  canMutateAssetForTeam,
} from '../lib/assetDomain';
import type { AssetRecord, TeamRecord, UserSummary } from '../types/api';
import { AssetInstalledSoftwarePanel } from './AssetInstalledSoftwarePanel';
import { AssetPatchPlanCard } from './AssetPatchPlanCard';
import { AssetRatingCard } from './AssetRatingCard';

interface AssetDetailViewProps {
  asset: AssetRecord;
  caller: UserSummary;
  team: TeamRecord | undefined;
  onBack: () => void;
  onEdit: () => void;
  onSoftDelete: (assetId: string) => Promise<void>;
}

function formatIsoTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    timeZoneName: 'short',
  });
}

export function AssetDetailView({
  asset,
  caller,
  team,
  onBack,
  onEdit,
  onSoftDelete,
}: AssetDetailViewProps) {
  const canEditOrDelete = canMutateAssetForTeam(caller, asset.owner_team_id);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const typeLabel = ASSET_TYPES.find((t) => t.value === asset.type)?.label ?? asset.type;
  const envLabel =
    ASSET_ENVIRONMENTS.find((e) => e.value === asset.environment)?.label ?? asset.environment;
  const tagEntries = Object.entries(asset.tags);
  const freshness = formatInventoryFreshness(asset.last_inventory_at);

  const handleConfirmDelete = async () => {
    setDeleteError(null);
    setDeleting(true);
    try {
      await onSoftDelete(asset.id);
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : 'Unable to soft-delete asset.');
      setDeleting(false);
    }
  };

  return (
    <section aria-labelledby="asset-detail-heading" className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex min-h-9 items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
          >
            <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Back to Assets</span>
          </button>
          <h1
            id="asset-detail-heading"
            className="mt-2 text-2xl font-bold tracking-tight text-slate-900 break-words"
          >
            {asset.name}
          </h1>
          <p className="mt-1 font-mono text-xs text-slate-500">Asset ID: {asset.id}</p>
        </div>

        {canEditOrDelete && (
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onEdit}
              className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <Pencil className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Edit Asset</span>
            </button>
            {!confirmingDelete && (
              <button
                type="button"
                onClick={() => {
                  setConfirmingDelete(true);
                }}
                className="inline-flex min-h-10 items-center gap-2 rounded-md border border-red-300 bg-white px-4 py-2 text-sm font-medium text-red-700 transition-colors hover:bg-red-50 whitespace-nowrap shrink-0"
              >
                <Trash2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Soft Delete</span>
              </button>
            )}
          </div>
        )}
      </div>

      {confirmingDelete && canEditOrDelete && (
        <div
          role="region"
          aria-label="Confirm soft delete"
          className="rounded-lg border border-red-200 bg-red-50 p-5"
        >
          <h2 className="text-sm font-semibold text-red-900">
            Soft-delete &ldquo;{asset.name}&rdquo;?
          </h2>
          <p className="mt-1 text-sm text-red-800">
            This sets <span className="font-mono">deleted_at</span>, removes the asset from active
            inventory queries, and appends an <span className="font-mono">asset.deleted</span> event
            to the audit log. Historical references remain preserved.
          </p>
          {deleteError && (
            <p role="alert" className="mt-2 text-sm font-medium text-red-900">
              {deleteError}
            </p>
          )}
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={deleting}
              onClick={() => void handleConfirmDelete()}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-red-700 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-red-800 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{deleting ? 'Deleting...' : 'Confirm Soft Delete'}</span>
            </button>
            <button
              type="button"
              disabled={deleting}
              onClick={() => {
                setConfirmingDelete(false);
                setDeleteError(null);
              }}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Key Summary Metrics */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Asset Type</p>
          <p className="mt-1.5 text-base font-semibold text-slate-900">{typeLabel}</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Environment</p>
          <p className="mt-1.5 text-base font-semibold text-slate-900">{envLabel}</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Criticality</p>
          <p
            className={`mt-1.5 text-base font-semibold tabular-nums ${
              asset.criticality >= 4 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {CRITICALITY_LABELS[asset.criticality] ?? `${String(asset.criticality)} / 5`}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Network Exposure
          </p>
          <p className="mt-1.5 inline-flex items-center gap-1.5 text-base font-semibold text-slate-900">
            {asset.internet_exposed ? (
              <>
                <Globe className="h-4 w-4 text-amber-700 shrink-0" aria-hidden="true" />
                <span className="text-amber-800">Internet Exposed</span>
              </>
            ) : (
              <>
                <Lock className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
                <span>Internal Only</span>
              </>
            )}
          </p>
        </div>
      </div>

      {/* Technical Specifications & Ownership */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-lg border border-slate-200 bg-white p-6">
          <h2 className="text-base font-semibold text-slate-900">Technical Attributes</h2>
          <dl className="mt-4 divide-y divide-slate-200 text-sm">
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">Hostname</dt>
              <dd className="sm:col-span-2 font-mono text-slate-900 break-all">
                {asset.hostname ?? 'Not specified'}
              </dd>
            </div>
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">IP Address</dt>
              <dd className="sm:col-span-2 font-mono text-slate-900 tabular-nums">
                {asset.ip ?? 'Not specified'}
              </dd>
            </div>
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">Owner Team</dt>
              <dd className="sm:col-span-2 text-slate-900">
                <span className="font-medium">{team?.name ?? asset.owner_team_id}</span>
                {team && <span className="ml-2 font-mono text-xs text-slate-500">{team.slug}</span>}
              </dd>
            </div>
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">Last Inventory</dt>
              <dd className="sm:col-span-2 tabular-nums">
                <span className={`font-mono font-medium ${freshnessTextClass(freshness.level)}`}>
                  {freshness.label}
                </span>
                {asset.last_inventory_at && (
                  <span className="ml-2 text-xs text-slate-500">
                    {formatIsoTimestamp(asset.last_inventory_at)}
                  </span>
                )}
              </dd>
            </div>
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">Created At</dt>
              <dd className="sm:col-span-2 text-slate-800 tabular-nums">
                {formatIsoTimestamp(asset.created_at)}
              </dd>
            </div>
            <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3 sm:gap-4">
              <dt className="font-medium text-slate-600">Last Updated</dt>
              <dd className="sm:col-span-2 text-slate-800 tabular-nums">
                {formatIsoTimestamp(asset.updated_at)}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Tags</h2>
            <span className="font-mono text-xs text-slate-500 tabular-nums">
              {tagEntries.length} {tagEntries.length === 1 ? 'key' : 'keys'}
            </span>
          </div>
          {tagEntries.length === 0 ? (
            <p className="mt-4 text-sm text-slate-500">No metadata tags assigned to this asset.</p>
          ) : (
            <dl className="mt-4 divide-y divide-slate-200 text-sm">
              {tagEntries.map(([key, value]) => (
                <div key={key} className="flex items-baseline justify-between gap-3 py-2.5">
                  <dt className="font-mono text-xs font-medium text-slate-600 break-all">{key}</dt>
                  <dd className="font-mono text-xs text-slate-900 text-right break-all">{value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      </div>

      <AssetRatingCard asset={asset} />

      <AssetPatchPlanCard asset={asset} />

      <AssetInstalledSoftwarePanel assetId={asset.id} />
    </section>
  );
}
