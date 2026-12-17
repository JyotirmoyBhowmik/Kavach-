import { GitMerge, Scissors } from 'lucide-react';
import { asStringValue } from '../lib/connectorFormHelpers';
import { formatSourceDisplayName } from '../lib/identityDomain';
import type { AssetIdentifierItem, AssetMergeEventRecord, AssetRecord } from '../types/api';

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

interface MergeSplitControlsProps {
  canMergeSplit: boolean;
  busy: boolean;
  activeAssets: readonly AssetRecord[];
  mergeEvents: readonly AssetMergeEventRecord[];
  mergeTargetId: string;
  mergeSourceIds: string[];
  mergeReason: string;
  onMergeTargetChange: (id: string) => void;
  onToggleMergeSource: (id: string) => void;
  onMergeReasonChange: (val: string) => void;
  onSubmitMerge: (e: React.FormEvent) => void;
  splitAssetId: string;
  splitNewName: string;
  splitReason: string;
  splitLoadedIdentifiers: readonly AssetIdentifierItem[];
  splitSelectedIdentIds: string[];
  splitAvailableSources: readonly string[];
  splitSelectedSources: string[];
  onSplitAssetChange: (id: string) => void;
  onSplitNewNameChange: (val: string) => void;
  onSplitReasonChange: (val: string) => void;
  onToggleSplitIdent: (id: string) => void;
  onToggleSplitSource: (src: string) => void;
  onSubmitSplit: (e: React.FormEvent) => void;
}

export function MergeSplitControls({
  canMergeSplit,
  busy,
  activeAssets,
  mergeEvents,
  mergeTargetId,
  mergeSourceIds,
  mergeReason,
  onMergeTargetChange,
  onToggleMergeSource,
  onMergeReasonChange,
  onSubmitMerge,
  splitAssetId,
  splitNewName,
  splitReason,
  splitLoadedIdentifiers,
  splitSelectedIdentIds,
  splitAvailableSources,
  splitSelectedSources,
  onSplitAssetChange,
  onSplitNewNameChange,
  onSplitReasonChange,
  onToggleSplitIdent,
  onToggleSplitSource,
  onSubmitSplit,
}: MergeSplitControlsProps) {
  return (
    <div className="space-y-6">
      {canMergeSplit && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <form
            onSubmit={onSubmitMerge}
            className="space-y-4 rounded-lg border border-slate-200 bg-white p-5"
          >
            <div className="flex items-center gap-2">
              <GitMerge className="h-4 w-4 text-slate-700" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900">Manual Asset Merge</h3>
            </div>
            <p className="text-xs text-slate-600">
              Combine duplicate assets into one surviving canonical asset. Identifiers and findings
              consolidate automatically and source assets are soft-deleted.
            </p>
            <div>
              <label
                htmlFor="merge-target-asset"
                className="block text-xs font-medium text-slate-700"
              >
                Surviving Target Asset
              </label>
              <select
                id="merge-target-asset"
                value={mergeTargetId}
                onChange={(e) => {
                  onMergeTargetChange(e.target.value);
                }}
                className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
              >
                <option value="">Select surviving asset...</option>
                {activeAssets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.ip ?? a.hostname ?? a.environment})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-700">
                Source Asset(s) to Fold Into Target
              </p>
              <div className="mt-1.5 max-h-44 space-y-1.5 overflow-y-auto rounded-md border border-slate-200 p-2.5">
                {activeAssets
                  .filter((a) => a.id !== mergeTargetId)
                  .map((a) => (
                    <label
                      key={a.id}
                      className="flex cursor-pointer items-center gap-2 text-xs text-slate-800"
                    >
                      <input
                        type="checkbox"
                        checked={mergeSourceIds.includes(a.id)}
                        onChange={() => {
                          onToggleMergeSource(a.id);
                        }}
                        className="h-4 w-4 rounded border-slate-300 text-slate-900"
                      />
                      <span className="font-medium">{a.name}</span>
                      <span className="font-mono text-slate-500">{a.ip ?? a.hostname ?? '—'}</span>
                    </label>
                  ))}
              </div>
            </div>
            <div>
              <label htmlFor="merge-reason" className="block text-xs font-medium text-slate-700">
                Audit Reason
              </label>
              <input
                id="merge-reason"
                type="text"
                value={mergeReason}
                onChange={(e) => {
                  onMergeReasonChange(e.target.value);
                }}
                placeholder="e.g. Same EC2 host reported by Tenable and CrowdStrike"
                className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
              />
            </div>
            <button
              type="submit"
              disabled={busy || !mergeTargetId || mergeSourceIds.length === 0}
              className="inline-flex min-h-9 items-center gap-2 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <GitMerge className="h-3.5 w-3.5" aria-hidden="true" />
              Merge Selected Assets
            </button>
          </form>

          <form
            onSubmit={onSubmitSplit}
            className="space-y-4 rounded-lg border border-slate-200 bg-white p-5"
          >
            <div className="flex items-center gap-2">
              <Scissors className="h-4 w-4 text-slate-700" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900">Manual Asset Split</h3>
            </div>
            <p className="text-xs text-slate-600">
              Separate an over-merged asset by moving selected identifiers and/or finding sources
              onto a new canonical asset record.
            </p>
            <div>
              <label
                htmlFor="split-source-asset"
                className="block text-xs font-medium text-slate-700"
              >
                Asset to Split
              </label>
              <select
                id="split-source-asset"
                value={splitAssetId}
                onChange={(e) => {
                  onSplitAssetChange(e.target.value);
                }}
                className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900"
              >
                <option value="">Select asset...</option>
                {activeAssets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.ip ?? a.hostname ?? a.environment})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="split-new-name" className="block text-xs font-medium text-slate-700">
                New Asset Name
              </label>
              <input
                id="split-new-name"
                type="text"
                value={splitNewName}
                onChange={(e) => {
                  onSplitNewNameChange(e.target.value);
                }}
                placeholder="e.g. edge-api-gateway-02"
                className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
              />
            </div>

            {splitAssetId && (
              <div className="space-y-3">
                <div>
                  <p className="text-xs font-medium text-slate-700">Identifiers to Move</p>
                  <div className="mt-1 max-h-32 space-y-1.5 overflow-y-auto rounded-md border border-slate-200 p-2.5 text-xs">
                    {splitLoadedIdentifiers.length === 0 ? (
                      <p className="text-slate-500">No identifiers recorded for this asset.</p>
                    ) : (
                      splitLoadedIdentifiers.map((ident) => (
                        <label
                          key={ident.id}
                          className="flex cursor-pointer items-center gap-2 text-slate-800"
                        >
                          <input
                            type="checkbox"
                            checked={splitSelectedIdentIds.includes(ident.id)}
                            onChange={() => {
                              onToggleSplitIdent(ident.id);
                            }}
                            className="h-4 w-4 rounded border-slate-300 text-slate-900"
                          />
                          <span className="font-mono text-slate-500">{ident.kind}</span>
                          <span className="truncate font-mono">{ident.value}</span>
                        </label>
                      ))
                    )}
                  </div>
                </div>

                {splitAvailableSources.length > 0 && (
                  <div>
                    <p className="text-xs font-medium text-slate-700">Finding Sources to Move</p>
                    <div className="mt-1 flex flex-wrap gap-3 rounded-md border border-slate-200 p-2.5 text-xs">
                      {splitAvailableSources.map((src) => (
                        <label
                          key={src}
                          className="flex cursor-pointer items-center gap-1.5 text-slate-800"
                        >
                          <input
                            type="checkbox"
                            checked={splitSelectedSources.includes(src)}
                            onChange={() => {
                              onToggleSplitSource(src);
                            }}
                            className="h-4 w-4 rounded border-slate-300 text-slate-900"
                          />
                          <span>{formatSourceDisplayName(src)}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            <div>
              <label htmlFor="split-reason" className="block text-xs font-medium text-slate-700">
                Audit Reason
              </label>
              <input
                id="split-reason"
                type="text"
                value={splitReason}
                onChange={(e) => {
                  onSplitReasonChange(e.target.value);
                }}
                placeholder="e.g. IP reassigned after autoscaling replacement"
                className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
              />
            </div>

            <button
              type="submit"
              disabled={
                busy ||
                !splitAssetId ||
                !splitNewName.trim() ||
                (splitSelectedIdentIds.length === 0 && splitSelectedSources.length === 0)
              }
              className="inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-900 bg-white px-4 py-1.5 text-xs font-medium text-slate-900 hover:bg-slate-50 disabled:opacity-50"
            >
              <Scissors className="h-3.5 w-3.5" aria-hidden="true" />
              Split Into New Asset
            </button>
          </form>
        </div>
      )}

      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-slate-900">Asset Merge &amp; Split Lineage</h3>
        </div>
        {mergeEvents.length === 0 ? (
          <p className="px-5 py-6 text-sm text-slate-500">No merge or split events yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Action
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Assets
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Performed By
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Reason
                  </th>
                  <th scope="col" className="px-4 py-2.5 font-semibold">
                    Timestamp
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {mergeEvents.map((ev) => {
                  const srcName = asStringValue(ev.details.source_asset_name, ev.source_asset_id);
                  const tgtName = asStringValue(
                    ev.details.target_asset_name ?? ev.details.new_asset_name,
                    ev.target_asset_id,
                  );
                  return (
                    <tr key={ev.id}>
                      <td className="px-4 py-2.5 font-mono uppercase text-slate-900">
                        {ev.action}
                      </td>
                      <td className="px-4 py-2.5 text-slate-800">
                        {srcName} → {tgtName}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600">
                        {ev.performed_by_email ?? 'system'}
                      </td>
                      <td className="px-4 py-2.5 text-slate-600">{ev.reason ?? '—'}</td>
                      <td className="px-4 py-2.5 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                        {formatDateTime(ev.created_at)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
