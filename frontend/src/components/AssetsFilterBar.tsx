import { useState } from 'react';
import { Check, Link2, RotateCcw, Search } from 'lucide-react';
import { ASSET_ENVIRONMENTS, ASSET_TYPES } from '../lib/assetDomain';
import type { AssetEnvironment, AssetType, TeamRecord } from '../types/api';

interface AssetsFilterBarProps {
  search: string;
  typeFilter: AssetType | 'all';
  envFilter: AssetEnvironment | 'all';
  critFilter: number | 'all';
  exposureFilter: 'all' | 'exposed' | 'internal';
  teamFilter: string;
  visibleTeams: readonly TeamRecord[];
  hasActiveFilters: boolean;
  onSearchChange: (val: string) => void;
  onTypeChange: (val: AssetType | 'all') => void;
  onEnvChange: (val: AssetEnvironment | 'all') => void;
  onCritChange: (val: number | 'all') => void;
  onExposureChange: (val: 'all' | 'exposed' | 'internal') => void;
  onTeamChange: (val: string) => void;
  onCopyShareLink?: () => Promise<void>;
  onReset: () => void;
}

export function AssetsFilterBar({
  search,
  typeFilter,
  envFilter,
  critFilter,
  exposureFilter,
  teamFilter,
  visibleTeams,
  hasActiveFilters,
  onSearchChange,
  onTypeChange,
  onEnvChange,
  onCritChange,
  onExposureChange,
  onTeamChange,
  onCopyShareLink,
  onReset,
}: AssetsFilterBarProps) {
  const [linkCopied, setLinkCopied] = useState(false);

  const handleCopyLink = async () => {
    if (!onCopyShareLink) return;
    await onCopyShareLink();
    setLinkCopied(true);
    window.setTimeout(() => {
      setLinkCopied(false);
    }, 2000);
  };

  return (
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
                onSearchChange(e.target.value);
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
              onTypeChange(e.target.value as AssetType | 'all');
            }}
            className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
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
              onEnvChange(e.target.value as AssetEnvironment | 'all');
            }}
            className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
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
              onCritChange(e.target.value === 'all' ? 'all' : Number(e.target.value));
            }}
            className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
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
              onExposureChange(e.target.value as 'all' | 'exposed' | 'internal');
            }}
            className="mt-1 block w-full min-h-9 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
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
              onTeamChange(e.target.value);
            }}
            className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900"
          >
            <option value="all">All Permitted Teams</option>
            {visibleTeams.map((team) => (
              <option key={team.id} value={team.id}>
                {team.name}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2">
          {onCopyShareLink && (
            <button
              type="button"
              onClick={() => void handleCopyLink()}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              {linkCopied ? (
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" aria-hidden="true" />
              ) : (
                <Link2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{linkCopied ? 'Link Copied' : 'Copy Link'}</span>
            </button>
          )}
          {hasActiveFilters && (
            <button
              type="button"
              onClick={onReset}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Reset Filters</span>
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
