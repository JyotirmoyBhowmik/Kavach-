import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  canMutateAssetForTeam,
  canMutateAssets,
  filterVisibleAssets,
  queryAssets,
} from '../lib/assetDomain';
import {
  getShareableFilterUrl,
  readAssetFiltersFromSearch,
  syncUrlQuerySilently,
  writeAssetFiltersToSearch,
} from '../lib/filterUrlSync';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  AssetEnvironment,
  AssetFormValues,
  AssetSortField,
  AssetType,
  CsvImportResult,
  SortDirection,
} from '../types/api';
import { AssetSectionSubViews, type AssetSubView } from './AssetSectionSubViews';
import { AssetsFilterBar } from './AssetsFilterBar';
import { AssetsHeaderBar } from './AssetsHeaderBar';
import { AssetsSummaryCards } from './AssetsSummaryCards';
import { AssetsTable } from './AssetsTable';
import { FleetCoverageCard } from './FleetCoverageCard';

export function AssetsSection() {
  const {
    user,
    teams,
    assets,
    matchCandidates,
    deduplicatedFindings,
    refreshAssets,
    refreshTeams,
    getAssetDetail,
    createAsset,
    updateAsset,
    softDeleteAsset,
    bulkDeleteAssets,
    importAssetsCsv,
  } = useAuth();

  const [subView, setSubView] = useState<AssetSubView>('list');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const [initialUrlFilters] = useState(() => readAssetFiltersFromSearch(window.location.search));
  const [search, setSearch] = useState(initialUrlFilters.search);
  const [typeFilter, setTypeFilter] = useState<AssetType | 'all'>(initialUrlFilters.type);
  const [envFilter, setEnvFilter] = useState<AssetEnvironment | 'all'>(initialUrlFilters.env);
  const [critFilter, setCritFilter] = useState<number | 'all'>(initialUrlFilters.crit);
  const [exposureFilter, setExposureFilter] = useState<'all' | 'exposed' | 'internal'>(
    initialUrlFilters.exposure,
  );
  const [teamFilter, setTeamFilter] = useState<string>(initialUrlFilters.team);
  const [sortBy, setSortBy] = useState<AssetSortField>('updated_at');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  useEffect(() => {
    const nextSearch = writeAssetFiltersToSearch(window.location.search, {
      search,
      type: typeFilter,
      env: envFilter,
      crit: critFilter,
      exposure: exposureFilter,
      team: teamFilter,
    });
    syncUrlQuerySilently(nextSearch);
  }, [search, typeFilter, envFilter, critFilter, exposureFilter, teamFilter]);

  const handleCopyShareLink = useCallback(async () => {
    const nextSearch = writeAssetFiltersToSearch(window.location.search, {
      search,
      type: typeFilter,
      env: envFilter,
      crit: critFilter,
      exposure: exposureFilter,
      team: teamFilter,
    });
    syncUrlQuerySilently(nextSearch);
    try {
      await navigator.clipboard.writeText(getShareableFilterUrl(nextSearch));
      setStatusBanner('Copied shareable assets filter URL to clipboard.');
    } catch {
      setError('Unable to copy filter link to clipboard.');
    }
  }, [search, typeFilter, envFilter, critFilter, exposureFilter, teamFilter]);

  const loadInventory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      await Promise.all([refreshAssets(), refreshTeams()]);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshAssets, refreshTeams]);

  useEffect(() => {
    void loadInventory();
  }, [loadInventory]);

  const teamMap = useMemo(() => new Map(teams.map((t) => [t.id, t])), [teams]);
  const visibleAssets = useMemo(
    () => (user ? filterVisibleAssets(user, assets) : []),
    [assets, user],
  );
  const visibleTeams = useMemo(() => {
    if (!user) return [];
    if (user.role === 'admin' || user.role === 'auditor') return teams;
    const allowed = new Set(user.team_ids);
    return teams.filter((team) => allowed.has(team.id));
  }, [teams, user]);

  const queryResult = useMemo(
    () =>
      queryAssets(visibleAssets, {
        search,
        type: typeFilter,
        environment: envFilter,
        criticality: critFilter,
        internetExposed: exposureFilter,
        ownerTeamId: teamFilter,
        sortBy,
        sortDir,
        page,
        pageSize,
      }),
    [
      critFilter,
      envFilter,
      exposureFilter,
      page,
      pageSize,
      search,
      sortBy,
      sortDir,
      teamFilter,
      typeFilter,
      visibleAssets,
    ],
  );

  const selectedAsset = useMemo(
    () => visibleAssets.find((a) => a.id === selectedAssetId) ?? null,
    [selectedAssetId, visibleAssets],
  );

  if (!user) return null;

  const allowMutate = canMutateAssets(user.role);
  const hasActiveFilters =
    Boolean(search.trim()) ||
    typeFilter !== 'all' ||
    envFilter !== 'all' ||
    critFilter !== 'all' ||
    exposureFilter !== 'all' ||
    teamFilter !== 'all';

  const openAssetDetail = (assetId: string) => {
    setSelectedAssetId(assetId);
    setStatusBanner(null);
    setSubView('detail');
    void getAssetDetail(assetId).catch((err: unknown) => {
      setError(extractApiErrorMessage(err));
    });
  };

  const handleSortToggle = (field: AssetSortField) => {
    setPage(1);
    if (sortBy === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(field);
      setSortDir(field === 'criticality' || field === 'updated_at' ? 'desc' : 'asc');
    }
  };

  const handleResetFilters = () => {
    setSearch('');
    setTypeFilter('all');
    setEnvFilter('all');
    setCritFilter('all');
    setExposureFilter('all');
    setTeamFilter('all');
    setPage(1);
  };

  const handleBulkDelete = async () => {
    if (selectedIds.length === 0) return;
    setBulkDeleting(true);
    setError(null);
    setStatusBanner(null);
    try {
      const res = await bulkDeleteAssets(selectedIds);
      const blocked = res.blocked_ids ?? [];
      setSelectedIds([]);
      if (blocked.length > 0) {
        setError(
          `Blocked ${String(blocked.length)} asset(s) with active agents (decommission attached agents before deleting). Soft-deleted ${String(res.deleted_count)} asset(s).`,
        );
      } else {
        setStatusBanner(`Soft-deleted ${String(res.deleted_count)} asset(s).`);
      }
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setBulkDeleting(false);
    }
  };

  const handleCreateSubmit = async (values: AssetFormValues) => {
    const created = await createAsset(values);
    setSelectedAssetId(created.id);
    setStatusBanner(`Asset "${created.name}" created and logged to the audit trail.`);
    setSubView('list');
    setPage(1);
  };

  const handleEditSubmit = async (values: AssetFormValues) => {
    if (!selectedAsset) return;
    const updated = await updateAsset(selectedAsset.id, values);
    setStatusBanner(`Asset "${updated.name}" updated and change diff logged.`);
    setSubView('detail');
  };

  const handleSoftDelete = async (assetId: string) => {
    const targetName = selectedAsset?.name ?? 'Asset';
    await softDeleteAsset(assetId);
    setSelectedAssetId(null);
    setStatusBanner(`Asset "${targetName}" soft-deleted and removed from active inventory.`);
    setSubView('list');
  };

  const handleImportComplete = (result: CsvImportResult) => {
    setStatusBanner(
      `CSV import completed: ${String(result.created_count)} asset(s) added, ${String(result.failed_count)} row(s) skipped.`,
    );
    setSubView('list');
    setPage(1);
  };

  if (subView !== 'list') {
    return (
      <AssetSectionSubViews
        subView={subView}
        user={user}
        teams={teams}
        assets={assets}
        selectedAsset={selectedAsset}
        teamMap={teamMap}
        statusBanner={statusBanner}
        onDismissBanner={() => {
          setStatusBanner(null);
        }}
        onSetSubView={setSubView}
        onCreateSubmit={handleCreateSubmit}
        onEditSubmit={handleEditSubmit}
        onSoftDelete={handleSoftDelete}
        onImportCsv={importAssetsCsv}
        onImportComplete={handleImportComplete}
      />
    );
  }

  const prodCount = visibleAssets.filter((a) => a.environment === 'prod').length;
  const exposedCount = visibleAssets.filter((a) => a.internet_exposed).length;
  const highCritCount = visibleAssets.filter((a) => a.criticality >= 4).length;
  const pendingIdentityCount =
    matchCandidates.filter((c) => c.status === 'pending').length +
    deduplicatedFindings.filter((f) => f.has_source_conflict).length;

  return (
    <section aria-labelledby="assets-heading" className="space-y-6">
      <AssetsHeaderBar
        role={user.role}
        loading={loading}
        allowMutate={allowMutate}
        pendingIdentityCount={pendingIdentityCount}
        onRefresh={() => void loadInventory()}
        onOpenIdentity={() => {
          setSubView('identity');
        }}
        onOpenImport={() => {
          setStatusBanner(null);
          setSubView('import');
        }}
        onOpenCreate={() => {
          setStatusBanner(null);
          setSubView('create');
        }}
      />

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {statusBanner && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <span>{statusBanner}</span>
          <button
            type="button"
            onClick={() => {
              setStatusBanner(null);
            }}
            className="text-xs font-medium text-emerald-800 underline"
          >
            Dismiss
          </button>
        </div>
      )}

      <AssetsSummaryCards
        visibleCount={visibleAssets.length}
        prodCount={prodCount}
        exposedCount={exposedCount}
        highCritCount={highCritCount}
      />

      <FleetCoverageCard />

      <AssetsFilterBar
        search={search}
        typeFilter={typeFilter}
        envFilter={envFilter}
        critFilter={critFilter}
        exposureFilter={exposureFilter}
        teamFilter={teamFilter}
        visibleTeams={visibleTeams}
        hasActiveFilters={hasActiveFilters}
        onSearchChange={(val) => {
          setSearch(val);
          setPage(1);
        }}
        onTypeChange={(val) => {
          setTypeFilter(val);
          setPage(1);
        }}
        onEnvChange={(val) => {
          setEnvFilter(val);
          setPage(1);
        }}
        onCritChange={(val) => {
          setCritFilter(val);
          setPage(1);
        }}
        onExposureChange={(val) => {
          setExposureFilter(val);
          setPage(1);
        }}
        onTeamChange={(val) => {
          setTeamFilter(val);
          setPage(1);
        }}
        onCopyShareLink={handleCopyShareLink}
        onReset={handleResetFilters}
      />

      <AssetsTable
        user={user}
        loading={loading}
        queryResult={queryResult}
        teamMap={teamMap}
        sortBy={sortBy}
        sortDir={sortDir}
        pageSize={pageSize}
        selectedIds={selectedIds}
        bulkDeleting={bulkDeleting}
        onToggleSelect={(id) => {
          setSelectedIds((prev) =>
            prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
          );
        }}
        onToggleSelectAllVisible={() => {
          const mutableIds = queryResult.items
            .filter((a) => canMutateAssetForTeam(user, a.owner_team_id))
            .map((a) => a.id);
          const allSelected =
            mutableIds.length > 0 && mutableIds.every((id) => selectedIds.includes(id));
          setSelectedIds(allSelected ? [] : mutableIds);
        }}
        onBulkDelete={() => void handleBulkDelete()}
        onSortToggle={handleSortToggle}
        onViewAsset={openAssetDetail}
        onEditAsset={(id) => {
          setSelectedAssetId(id);
          setStatusBanner(null);
          setSubView('edit');
        }}
        onPageSizeChange={(size) => {
          setPageSize(size);
          setPage(1);
        }}
        onPageChange={setPage}
      />
    </section>
  );
}
