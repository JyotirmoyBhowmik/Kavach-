import { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  GitMerge,
  Globe,
  Lock,
  Plus,
  RotateCcw,
  Search,
  Upload,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  ASSET_ENVIRONMENTS,
  ASSET_TYPES,
  canMutateAssetForTeam,
  canMutateAssets,
  filterVisibleAssets,
  queryAssets,
} from '../lib/assetDomain';
import type {
  AssetEnvironment,
  AssetFormValues,
  AssetSortField,
  AssetType,
  CsvImportResult,
  SortDirection,
} from '../types/api';
import { AssetCsvImportWizard } from './AssetCsvImportWizard';
import { AssetDetailView } from './AssetDetailView';
import { AssetForm } from './AssetForm';
import { IdentityResolutionPanel } from './IdentityResolutionPanel';

type AssetSubView = 'list' | 'detail' | 'create' | 'edit' | 'import' | 'identity';

export function AssetsSection() {
  const {
    user,
    teams,
    assets,
    matchCandidates,
    deduplicatedFindings,
    createAsset,
    updateAsset,
    softDeleteAsset,
    importAssetsCsv,
  } = useAuth();

  const [subView, setSubView] = useState<AssetSubView>('list');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  // Filter, sort & pagination state
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<AssetType | 'all'>('all');
  const [envFilter, setEnvFilter] = useState<AssetEnvironment | 'all'>('all');
  const [critFilter, setCritFilter] = useState<number | 'all'>('all');
  const [exposureFilter, setExposureFilter] = useState<'all' | 'exposed' | 'internal'>('all');
  const [teamFilter, setTeamFilter] = useState<string | 'all'>('all');
  const [sortBy, setSortBy] = useState<AssetSortField>('updated_at');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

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

  const prodCount = visibleAssets.filter((a) => a.environment === 'prod').length;
  const exposedCount = visibleAssets.filter((a) => a.internet_exposed).length;
  const highCritCount = visibleAssets.filter((a) => a.criticality >= 4).length;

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
      `CSV import completed: ${result.created_count} asset(s) added, ${result.failed_count} row(s) skipped.`,
    );
    setSubView('list');
    setPage(1);
  };

  if (subView === 'create' && allowMutate) {
    return (
      <AssetForm
        mode="create"
        caller={user}
        teams={teams}
        existingAssets={assets}
        onCancel={() => setSubView('list')}
        onSubmit={handleCreateSubmit}
      />
    );
  }

  if (subView === 'edit' && selectedAsset && canMutateAssetForTeam(user, selectedAsset.owner_team_id)) {
    return (
      <AssetForm
        mode="edit"
        caller={user}
        teams={teams}
        existingAssets={assets}
        initialAsset={selectedAsset}
        onCancel={() => setSubView('detail')}
        onSubmit={handleEditSubmit}
      />
    );
  }

  if (subView === 'import' && allowMutate) {
    return (
      <AssetCsvImportWizard
        caller={user}
        teams={teams}
        existingAssets={assets}
        onCancel={() => setSubView('list')}
        onImport={importAssetsCsv}
        onComplete={handleImportComplete}
      />
    );
  }

  if (subView === 'detail' && selectedAsset) {
    return (
      <div className="space-y-4">
        {statusBanner && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
          >
            <span>{statusBanner}</span>
            <button
              type="button"
              onClick={() => setStatusBanner(null)}
              className="text-xs font-medium text-emerald-800 underline hover:text-emerald-950 whitespace-nowrap"
            >
              Dismiss
            </button>
          </div>
        )}
        <AssetDetailView
          asset={selectedAsset}
          caller={user}
          team={teamMap.get(selectedAsset.owner_team_id)}
          onBack={() => setSubView('list')}
          onEdit={() => setSubView('edit')}
          onSoftDelete={handleSoftDelete}
        />
      </div>
    );
  }

  const renderSortIcon = (field: AssetSortField) => {
    if (sortBy !== field) {
      return <ArrowUpDown className="h-3.5 w-3.5 text-slate-400 shrink-0" aria-hidden="true" />;
    }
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

  const startIndex = queryResult.total === 0 ? 0 : (queryResult.page - 1) * queryResult.pageSize + 1;
  const endIndex = Math.min(queryResult.page * queryResult.pageSize, queryResult.total);

  const pendingIdentityCount =
    matchCandidates.filter((c) => c.status === 'pending').length +
    deduplicatedFindings.filter((f) => f.has_source_conflict).length;

  if (subView === 'identity') {
    return (
      <section aria-labelledby="identity-resolution-heading" className="space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1
              id="identity-resolution-heading"
              className="text-2xl font-bold tracking-tight text-slate-900"
            >
              Identity Resolution &amp; Deduplication
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Review low-confidence asset matches, merge or split hosts with audit history,
              inspect cross-source finding conflicts, and configure source priority.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSubView('list')}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Back to Inventory
            </button>
          </div>
        </div>
        <IdentityResolutionPanel />
      </section>
    );
  }

  return (
    <section aria-labelledby="assets-heading" className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 id="assets-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Assets Inventory
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {user.role === 'admin'
              ? 'Organization-wide inventory with full CRUD, soft-delete, identity resolution, and bulk CSV import.'
              : user.role === 'auditor'
                ? 'Organization-wide read-only inventory and deduplication view for compliance inspection.'
                : user.role === 'analyst'
                  ? 'Scoped to your assigned teams. Create, update, merge/split, or bulk import team assets.'
                  : 'Scoped read-only inventory for your assigned remediation teams.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => setSubView('identity')}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap"
          >
            <GitMerge className="h-4 w-4 shrink-0 text-slate-600" aria-hidden="true" />
            Identity &amp; Dedup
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
              onClick={() => {
                setStatusBanner(null);
                setSubView('import');
              }}
              className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Import CSV</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setStatusBanner(null);
                setSubView('create');
              }}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Plus className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Add Asset</span>
            </button>
            </>
          )}
        </div>
      </div>

      {statusBanner && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <span>{statusBanner}</span>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-xs font-medium text-emerald-800 underline hover:text-emerald-950 whitespace-nowrap"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Summary KPI Row */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Visible Assets
          </p>
          <p className="mt-1.5 text-2xl font-bold text-slate-900 tabular-nums">
            {visibleAssets.length}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">Production</p>
          <p className="mt-1.5 text-2xl font-bold text-slate-900 tabular-nums">{prodCount}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Internet Exposed
          </p>
          <p className="mt-1.5 text-2xl font-bold text-amber-800 tabular-nums">{exposedCount}</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-500">
            Criticality 4–5
          </p>
          <p className="mt-1.5 text-2xl font-bold text-red-700 tabular-nums">{highCritCount}</p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-6">
          <div className="lg:col-span-2">
            <label htmlFor="asset-search" className="block text-xs font-medium text-slate-600">
              Search
            </label>
            <div className="relative mt-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="asset-search"
                type="search"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Name, hostname, IP, or tag..."
                className="block w-full min-h-9 rounded-md border border-slate-300 bg-white pl-9 pr-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
              />
            </div>
          </div>

          <div>
            <label htmlFor="filter-type" className="block text-xs font-medium text-slate-600">
              Type
            </label>
            <select
              id="filter-type"
              value={typeFilter}
              onChange={(e) => {
                setTypeFilter(e.target.value as AssetType | 'all');
                setPage(1);
              }}
              className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="all">All Types</option>
              {ASSET_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="filter-env" className="block text-xs font-medium text-slate-600">
              Environment
            </label>
            <select
              id="filter-env"
              value={envFilter}
              onChange={(e) => {
                setEnvFilter(e.target.value as AssetEnvironment | 'all');
                setPage(1);
              }}
              className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="all">All Envs</option>
              {ASSET_ENVIRONMENTS.map((e) => (
                <option key={e.value} value={e.value}>
                  {e.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="filter-crit" className="block text-xs font-medium text-slate-600">
              Criticality
            </label>
            <select
              id="filter-crit"
              value={critFilter === 'all' ? 'all' : String(critFilter)}
              onChange={(e) => {
                setCritFilter(e.target.value === 'all' ? 'all' : Number(e.target.value));
                setPage(1);
              }}
              className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="all">Any Level</option>
              <option value="5">5 · Mission Critical</option>
              <option value="4">4 · High</option>
              <option value="3">3 · Moderate</option>
              <option value="2">2 · Low</option>
              <option value="1">1 · Minimal</option>
            </select>
          </div>

          <div>
            <label htmlFor="filter-exposure" className="block text-xs font-medium text-slate-600">
              Exposure
            </label>
            <select
              id="filter-exposure"
              value={exposureFilter}
              onChange={(e) => {
                setExposureFilter(e.target.value as 'all' | 'exposed' | 'internal');
                setPage(1);
              }}
              className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="all">All Exposure</option>
              <option value="exposed">Internet Exposed</option>
              <option value="internal">Internal Only</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
          <div className="flex flex-wrap items-center gap-3">
            <label htmlFor="filter-team" className="text-xs font-medium text-slate-600">
              Owner Team:
            </label>
            <select
              id="filter-team"
              value={teamFilter}
              onChange={(e) => {
                setTeamFilter(e.target.value);
                setPage(1);
              }}
              className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="all">All Permitted Teams</option>
              {visibleTeams.map((team) => (
                <option key={team.id} value={team.id}>
                  {team.name}
                </option>
              ))}
            </select>
          </div>

          {hasActiveFilters && (
            <button
              type="button"
              onClick={handleResetFilters}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Reset Filters</span>
            </button>
          )}
        </div>
      </div>

      {/* Assets Table */}
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th scope="col" aria-sort={getAriaSort('name')} className="px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleSortToggle('name')}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Asset</span>
                    {renderSortIcon('name')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('type')} className="px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleSortToggle('type')}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Type</span>
                    {renderSortIcon('type')}
                  </button>
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Host / IP
                </th>
                <th scope="col" aria-sort={getAriaSort('environment')} className="px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleSortToggle('environment')}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Env</span>
                    {renderSortIcon('environment')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('criticality')} className="px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleSortToggle('criticality')}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Crit</span>
                    {renderSortIcon('criticality')}
                  </button>
                </th>
                <th scope="col" aria-sort={getAriaSort('internet_exposed')} className="px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleSortToggle('internet_exposed')}
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-600 hover:text-slate-900 whitespace-nowrap"
                  >
                    <span>Exposure</span>
                    {renderSortIcon('internet_exposed')}
                  </button>
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Owner Team
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {queryResult.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-sm text-slate-500">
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

                  return (
                    <tr key={asset.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedAssetId(asset.id);
                            setStatusBanner(null);
                            setSubView('detail');
                          }}
                          className="text-left font-medium text-slate-900 hover:underline focus:outline-none focus:underline"
                        >
                          {asset.name}
                        </button>
                        {tagCount > 0 && (
                          <p className="mt-0.5 font-mono text-xs text-slate-500">
                            {Object.entries(asset.tags)
                              .slice(0, 2)
                              .map(([k, v]) => `${k}=${v}`)
                              .join(' · ')}
                            {tagCount > 2 ? ` +${tagCount - 2}` : ''}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-700 whitespace-nowrap">
                        {typeLabel}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700">
                        <div className="truncate max-w-[200px]" title={asset.hostname ?? undefined}>
                          {asset.hostname ?? '—'}
                        </div>
                        <div className="text-slate-500 tabular-nums">{asset.ip ?? '—'}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs font-medium text-slate-800 whitespace-nowrap">
                        {asset.environment}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs font-semibold tabular-nums whitespace-nowrap">
                        <span
                          className={
                            asset.criticality >= 4 ? 'text-red-700' : 'text-slate-800'
                          }
                        >
                          {asset.criticality}/5
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs whitespace-nowrap">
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
                      <td className="px-4 py-3 text-xs text-slate-700 whitespace-nowrap">
                        {team?.name ?? asset.owner_team_id}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedAssetId(asset.id);
                              setStatusBanner(null);
                              setSubView('detail');
                            }}
                            className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                          >
                            View
                          </button>
                          {canEditRow && (
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedAssetId(asset.id);
                                setStatusBanner(null);
                                setSubView('edit');
                              }}
                              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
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

        {/* Pagination Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
          <div className="flex items-center gap-3">
            <span className="tabular-nums">
              Showing {startIndex}–{endIndex} of {queryResult.total} assets
            </span>
            <label htmlFor="assets-page-size" className="sr-only">
              Rows per page
            </label>
            <select
              id="assets-page-size"
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setPage(1);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 focus:border-slate-900 focus:outline-none"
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
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={queryResult.page >= queryResult.totalPages}
              onClick={() => setPage((p) => Math.min(queryResult.totalPages, p + 1))}
              className="inline-flex min-h-8 items-center rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
