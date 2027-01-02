import { useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, Globe, Lock, Trash2 } from 'lucide-react';
import { formatInventoryFreshness, freshnessTextClass } from '../lib/agentOperations';
import { ASSET_TYPES, canMutateAssetForTeam, type AssetQueryResult } from '../lib/assetDomain';
import {
  loadHiddenColumns,
  saveHiddenColumns,
  toggleHiddenColumn,
  type OptionalColumnDef,
} from '../lib/columnVisibility';
import {
  densityCellClass,
  loadTableDensity,
  saveTableDensity,
  type TableDensity,
} from '../lib/tableDensity';
import type { AssetSortField, SortDirection, TeamRecord, UserSummary } from '../types/api';
import { TableViewControls } from './TableViewControls';

const ASSETS_COLS_KEY = 'kavach.assetsTable.hiddenCols.v1';
const ASSETS_OPTIONAL_COLS: readonly OptionalColumnDef[] = [
  { id: 'type', label: 'Type' },
  { id: 'host_ip', label: 'Host / IP' },
  { id: 'env', label: 'Env' },
  { id: 'crit', label: 'Crit' },
  { id: 'exposure', label: 'Exposure' },
  { id: 'team', label: 'Owner Team' },
  { id: 'inventory', label: 'Last Inventory' },
];

interface AssetsTableProps {
  user: UserSummary;
  loading: boolean;
  queryResult: AssetQueryResult;
  teamMap: ReadonlyMap<string, TeamRecord>;
  sortBy: AssetSortField;
  sortDir: SortDirection;
  pageSize: number;
  selectedIds: string[];
  bulkDeleting: boolean;
  onToggleSelect: (assetId: string) => void;
  onToggleSelectAllVisible: () => void;
  onBulkDelete: () => void;
  onSortToggle: (field: AssetSortField) => void;
  onViewAsset: (assetId: string) => void;
  onEditAsset: (assetId: string) => void;
  onPageSizeChange: (nextSize: number) => void;
  onPageChange: (nextPage: number) => void;
}

export function AssetsTable({
  user,
  loading,
  queryResult,
  teamMap,
  sortBy,
  sortDir,
  pageSize,
  selectedIds,
  bulkDeleting,
  onToggleSelect,
  onToggleSelectAllVisible,
  onBulkDelete,
  onSortToggle,
  onViewAsset,
  onEditAsset,
  onPageSizeChange,
  onPageChange,
}: AssetsTableProps) {
  const [density, setDensity] = useState<TableDensity>(() => loadTableDensity());
  const [hiddenCols, setHiddenCols] = useState<string[]>(() => loadHiddenColumns(ASSETS_COLS_KEY));
  const cellPad = densityCellClass(density);
  const showCol = (id: string) => !hiddenCols.includes(id);

  const handleDensityChange = (next: TableDensity) => {
    setDensity(next);
    saveTableDensity(next);
  };

  const handleToggleCol = (id: string) => {
    setHiddenCols((prev) => {
      const next = toggleHiddenColumn(prev, id);
      saveHiddenColumns(ASSETS_COLS_KEY, next);
      return next;
    });
  };

  const handleResetCols = () => {
    setHiddenCols([]);
    saveHiddenColumns(ASSETS_COLS_KEY, []);
  };

  const renderSortIcon = (field: AssetSortField) => {
    if (sortBy !== field)
      return <ArrowUpDown className="h-3.5 w-3.5 text-slate-400 shrink-0" aria-hidden="true" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3.5 w-3.5 text-slate-900 shrink-0" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3.5 w-3.5 text-slate-900 shrink-0" aria-hidden="true" />
    );
  };

  const getAriaSort = (field: AssetSortField): 'ascending' | 'descending' | 'none' => {
    if (sortBy !== field) return 'none';
    return sortDir === 'asc' ? 'ascending' : 'descending';
  };

  const startIndex =
    queryResult.total === 0 ? 0 : (queryResult.page - 1) * queryResult.pageSize + 1;
  const endIndex = Math.min(queryResult.page * queryResult.pageSize, queryResult.total);
  const mutableVisible = queryResult.items.filter((a) =>
    canMutateAssetForTeam(user, a.owner_team_id),
  );
  const allMutableSelected =
    mutableVisible.length > 0 && mutableVisible.every((a) => selectedIds.includes(a.id));

  return (
    <div className="space-y-3">
      {selectedIds.length > 0 && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs">
          <span className="font-medium text-slate-800">{selectedIds.length} asset(s) selected</span>
          <button
            type="button"
            disabled={bulkDeleting}
            onClick={onBulkDelete}
            className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-red-200 bg-red-50 px-3 py-1 font-medium text-red-800 hover:bg-red-100 disabled:opacity-50"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{bulkDeleting ? 'Deleting…' : 'Soft-Delete Selected'}</span>
          </button>
        </div>
      )}

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-white px-4 py-2 text-xs text-slate-500">
          <span className="font-mono tabular-nums">
            Showing {String(startIndex)}–{String(endIndex)} of {String(queryResult.total)}
          </span>
          <TableViewControls
            density={density}
            onDensityChange={handleDensityChange}
            columns={ASSETS_OPTIONAL_COLS}
            hiddenColumns={hiddenCols}
            onToggleColumn={handleToggleCol}
            onResetColumns={handleResetCols}
          />
        </div>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th scope="col" className="w-10 px-3 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all visible editable assets"
                    disabled={mutableVisible.length === 0}
                    checked={allMutableSelected}
                    onChange={onToggleSelectAllVisible}
                    className="h-4 w-4 rounded border-slate-300"
                  />
                </th>
                <th scope="col" aria-sort={getAriaSort('name')} className="px-3 py-3">
                  <button
                    type="button"
                    onClick={() => {
                      onSortToggle('name');
                    }}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Asset</span>
                    {renderSortIcon('name')}
                  </button>
                </th>
                {showCol('type') && (
                  <th scope="col" aria-sort={getAriaSort('type')} className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => {
                        onSortToggle('type');
                      }}
                      className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                    >
                      <span>Type</span>
                      {renderSortIcon('type')}
                    </button>
                  </th>
                )}
                {showCol('host_ip') && (
                  <th scope="col" className="px-3 py-3 whitespace-nowrap">
                    Host / IP
                  </th>
                )}
                {showCol('env') && (
                  <th scope="col" aria-sort={getAriaSort('environment')} className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => {
                        onSortToggle('environment');
                      }}
                      className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                    >
                      <span>Env</span>
                      {renderSortIcon('environment')}
                    </button>
                  </th>
                )}
                {showCol('crit') && (
                  <th scope="col" aria-sort={getAriaSort('criticality')} className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => {
                        onSortToggle('criticality');
                      }}
                      className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                    >
                      <span>Crit</span>
                      {renderSortIcon('criticality')}
                    </button>
                  </th>
                )}
                {showCol('exposure') && (
                  <th scope="col" aria-sort={getAriaSort('internet_exposed')} className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => {
                        onSortToggle('internet_exposed');
                      }}
                      className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                    >
                      <span>Exposure</span>
                      {renderSortIcon('internet_exposed')}
                    </button>
                  </th>
                )}
                {showCol('team') && (
                  <th scope="col" className="px-3 py-3 whitespace-nowrap">
                    Owner Team
                  </th>
                )}
                {showCol('inventory') && (
                  <th scope="col" className="px-3 py-3 whitespace-nowrap">
                    Last Inventory
                  </th>
                )}
                <th scope="col" className="px-3 py-3 text-right whitespace-nowrap">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {loading && queryResult.items.length === 0 ? (
                <tr>
                  <td colSpan={10} className="px-4 py-10 text-center text-sm text-slate-500">
                    Loading asset inventory…
                  </td>
                </tr>
              ) : queryResult.items.length === 0 ? (
                <tr>
                  <td colSpan={10} className="px-4 py-10 text-center text-sm text-slate-500">
                    No active assets match your current filters.
                  </td>
                </tr>
              ) : (
                queryResult.items.map((asset) => {
                  const team = teamMap.get(asset.owner_team_id);
                  const canEditRow = canMutateAssetForTeam(user, asset.owner_team_id);
                  const typeLabel =
                    ASSET_TYPES.find((t) => t.value === asset.type)?.label ?? asset.type;
                  const tagCount = Object.keys(asset.tags).length;
                  const freshness = formatInventoryFreshness(asset.last_inventory_at);

                  return (
                    <tr key={asset.id} className="hover:bg-slate-50/70">
                      <td className={cellPad}>
                        <input
                          type="checkbox"
                          aria-label={`Select asset ${asset.name}`}
                          disabled={!canEditRow}
                          checked={selectedIds.includes(asset.id)}
                          onChange={() => {
                            onToggleSelect(asset.id);
                          }}
                          className="h-4 w-4 rounded border-slate-300 disabled:opacity-40"
                        />
                      </td>
                      <td className={cellPad}>
                        <button
                          type="button"
                          onClick={() => {
                            onViewAsset(asset.id);
                          }}
                          className="text-left font-medium text-slate-900 hover:underline"
                        >
                          {asset.name}
                        </button>
                        {tagCount > 0 && (
                          <p className="mt-0.5 font-mono text-xs text-slate-500">
                            {Object.entries(asset.tags)
                              .slice(0, 2)
                              .map(([k, v]) => `${k}=${v}`)
                              .join(' · ')}
                            {tagCount > 2 ? ` +${String(tagCount - 2)}` : ''}
                          </p>
                        )}
                      </td>
                      {showCol('type') && (
                        <td className={`${cellPad} text-xs text-slate-700 whitespace-nowrap`}>
                          {typeLabel}
                        </td>
                      )}
                      {showCol('host_ip') && (
                        <td className={`${cellPad} font-mono text-xs text-slate-700`}>
                          <div
                            className="truncate max-w-[200px]"
                            title={asset.hostname ?? undefined}
                          >
                            {asset.hostname ?? '—'}
                          </div>
                          <div className="text-slate-500 tabular-nums">{asset.ip ?? '—'}</div>
                        </td>
                      )}
                      {showCol('env') && (
                        <td
                          className={`${cellPad} font-mono text-xs font-medium text-slate-800 whitespace-nowrap`}
                        >
                          {asset.environment}
                        </td>
                      )}
                      {showCol('crit') && (
                        <td
                          className={`${cellPad} font-mono text-xs font-semibold tabular-nums whitespace-nowrap`}
                        >
                          <span
                            className={asset.criticality >= 4 ? 'text-red-700' : 'text-slate-800'}
                          >
                            {asset.criticality}/5
                          </span>
                        </td>
                      )}
                      {showCol('exposure') && (
                        <td className={`${cellPad} text-xs whitespace-nowrap`}>
                          {asset.internet_exposed ? (
                            <span className="inline-flex items-center gap-1 font-medium text-amber-800">
                              <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>Exposed</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-slate-600">
                              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>Internal</span>
                            </span>
                          )}
                        </td>
                      )}
                      {showCol('team') && (
                        <td className={`${cellPad} text-xs text-slate-700 whitespace-nowrap`}>
                          {team?.name ?? asset.owner_team_id}
                        </td>
                      )}
                      {showCol('inventory') && (
                        <td
                          className={`${cellPad} font-mono text-xs tabular-nums whitespace-nowrap ${freshnessTextClass(freshness.level)}`}
                          title={freshness.title}
                        >
                          {freshness.label}
                        </td>
                      )}
                      <td className={`${cellPad} text-right whitespace-nowrap`}>
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              onViewAsset(asset.id);
                            }}
                            className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            View
                          </button>
                          {canEditRow && (
                            <button
                              type="button"
                              onClick={() => {
                                onEditAsset(asset.id);
                              }}
                              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Edit
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
          <div className="flex items-center gap-3">
            <span className="tabular-nums">
              Showing {startIndex}–{endIndex} of {queryResult.total} assets
            </span>
            <select
              aria-label="Rows per page"
              value={pageSize}
              onChange={(e) => {
                onPageSizeChange(Number(e.target.value));
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800"
            >
              <option value={5}>5 / page</option>
              <option value={10}>10 / page</option>
              <option value={25}>25 / page</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span className="tabular-nums">
              Page {queryResult.page} of {queryResult.totalPages}
            </span>
            <button
              type="button"
              disabled={queryResult.page <= 1}
              onClick={() => {
                onPageChange(Math.max(1, queryResult.page - 1));
              }}
              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={queryResult.page >= queryResult.totalPages}
              onClick={() => {
                onPageChange(Math.min(queryResult.totalPages, queryResult.page + 1));
              }}
              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
