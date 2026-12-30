import { useCallback, useEffect, useMemo, useState } from 'react';
import { Package, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { getAssetAgentInventoryApi } from '../api/agentsApi';
import { useAuth } from '../context/AuthContext';
import { filterAssetPackages } from '../lib/agentDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { AssetAgentInventory } from '../types/api';

interface AssetInstalledSoftwarePanelProps {
  assetId: string;
}

type InventoryTab = 'packages' | 'ports' | 'checks';

export function AssetInstalledSoftwarePanel({ assetId }: AssetInstalledSoftwarePanelProps) {
  const { apiClient } = useAuth();
  const [inventory, setInventory] = useState<AssetAgentInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<InventoryTab>('packages');
  const [search, setSearch] = useState('');
  const [ecosystem, setEcosystem] = useState('all');

  const fetchInventory = useCallback(async () => {
    setLoading(true);
    setErrorMessage(null);
    try {
      const data = await getAssetAgentInventoryApi(apiClient, assetId, { package_limit: 500 });
      setInventory(data);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, assetId]);

  useEffect(() => {
    void fetchInventory();
  }, [fetchInventory]);

  const ecosystems = useMemo(() => {
    if (!inventory) return [];
    return Array.from(new Set(inventory.packages.map((p) => p.ecosystem))).sort();
  }, [inventory]);

  const filteredPackages = useMemo(
    () => (inventory ? filterAssetPackages(inventory.packages, search, ecosystem) : []),
    [ecosystem, inventory, search],
  );

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Package className="h-5 w-5 text-slate-700" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Installed Software &amp; Endpoint Inventory
            </h2>
            <p className="text-xs text-slate-500">
              Collected by read-only Kavach endpoint agents (
              {String(inventory?.packages_total ?? 0)} packages ·{' '}
              {String(inventory?.ports_total ?? 0)} ports ·{' '}
              {String(inventory?.config_results_total ?? 0)} checks)
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={() => void fetchInventory()}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>{loading ? 'Loading...' : 'Refresh Inventory'}</span>
        </button>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="mt-4 rounded-md border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-800"
        >
          {errorMessage}
        </div>
      )}

      {inventory?.latest_snapshot && (
        <div className="mt-4 grid grid-cols-1 gap-3 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-4">
          <div>
            <span className="font-medium text-slate-500">Snapshot Seq</span>
            <p className="font-mono text-slate-900 tabular-nums">
              #{String(inventory.latest_snapshot.sequence)} (
              {inventory.latest_snapshot.snapshot_kind})
            </p>
          </div>
          <div>
            <span className="font-medium text-slate-500">Operating System</span>
            <p className="text-slate-900">
              {typeof inventory.latest_snapshot.os_info['name'] === 'string'
                ? inventory.latest_snapshot.os_info['name']
                : 'Unknown'}{' '}
              {typeof inventory.latest_snapshot.os_info['version'] === 'string'
                ? inventory.latest_snapshot.os_info['version']
                : ''}
            </p>
          </div>
          <div>
            <span className="font-medium text-slate-500">Kernel Release</span>
            <p className="font-mono text-slate-900">
              {typeof inventory.latest_snapshot.kernel_info['release'] === 'string'
                ? inventory.latest_snapshot.kernel_info['release']
                : '—'}
            </p>
          </div>
          <div>
            <span className="font-medium text-slate-500">State Digest</span>
            <p className="font-mono text-slate-700">
              {inventory.latest_snapshot.state_hash.slice(0, 16)}…
            </p>
          </div>
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div role="tablist" aria-label="Asset agent inventory tabs" className="flex gap-1.5">
          {(
            [
              {
                id: 'packages',
                label: `Installed Packages (${String(inventory?.packages_total ?? 0)})`,
              },
              { id: 'ports', label: `Listening Ports (${String(inventory?.ports_total ?? 0)})` },
              {
                id: 'checks',
                label: `Config Checks (${String(inventory?.config_results_total ?? 0)})`,
              },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              onClick={() => {
                setActiveTab(tab.id);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === tab.id
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {activeTab === 'packages' && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                }}
                aria-label="Filter installed packages"
                placeholder="Search package or version..."
                className="w-full sm:w-56 rounded-md border border-slate-300 py-1.5 pr-3 pl-8 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
            <select
              aria-label="Filter by ecosystem"
              value={ecosystem}
              onChange={(e) => {
                setEcosystem(e.target.value);
              }}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            >
              <option value="all">All ecosystems</option>
              {ecosystems.map((eco) => (
                <option key={eco} value={eco}>
                  {eco}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {loading && !inventory ? (
        <p className="py-6 text-center text-sm text-slate-500">Loading endpoint inventory...</p>
      ) : !inventory ||
        (inventory.packages.length === 0 &&
          inventory.listening_ports.length === 0 &&
          inventory.config_results.length === 0) ? (
        <div className="py-8 text-center text-sm text-slate-500">
          No endpoint agent has reported installed software or listening ports for this asset yet.
        </div>
      ) : activeTab === 'packages' ? (
        <div className="mt-3 max-h-96 overflow-auto">
          {filteredPackages.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No packages match your current search filter.
            </p>
          ) : (
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold uppercase text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2">
                    Package
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Ecosystem
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Version
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Arch / Source
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredPackages.map((pkg) => (
                  <tr key={pkg.id}>
                    <td className="px-3 py-2 font-mono font-medium text-slate-900">{pkg.name}</td>
                    <td className="px-3 py-2 uppercase text-slate-600">{pkg.ecosystem}</td>
                    <td className="px-3 py-2 font-mono text-slate-800">{pkg.version}</td>
                    <td className="px-3 py-2 font-mono text-slate-500">
                      {pkg.arch} · {pkg.source}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ) : activeTab === 'ports' ? (
        <div className="mt-3 max-h-80 overflow-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2">
                  Protocol / Port
                </th>
                <th scope="col" className="px-3 py-2">
                  Bind Address
                </th>
                <th scope="col" className="px-3 py-2">
                  Process
                </th>
                <th scope="col" className="px-3 py-2">
                  Exposure
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {inventory.listening_ports.map((lp) => (
                <tr key={lp.id}>
                  <td className="px-3 py-2 font-mono font-medium text-slate-900">
                    {lp.protocol.toUpperCase()}/{String(lp.port)}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700">{lp.bind_address}</td>
                  <td className="px-3 py-2 font-mono text-slate-700">{lp.process_name ?? '—'}</td>
                  <td className="px-3 py-2 text-slate-700">
                    {lp.loopback_only ? 'Loopback only' : 'Network interface'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="mt-3 max-h-80 overflow-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 font-semibold uppercase text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2">
                  Check
                </th>
                <th scope="col" className="px-3 py-2">
                  Benchmark
                </th>
                <th scope="col" className="px-3 py-2">
                  Status
                </th>
                <th scope="col" className="px-3 py-2">
                  Observed
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {inventory.config_results.map((chk) => (
                <tr key={chk.id}>
                  <td className="px-3 py-2">
                    <p className="font-medium text-slate-900">{chk.title}</p>
                    <p className="font-mono text-slate-500">{chk.check_id}</p>
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-600">{chk.benchmark}</td>
                  <td className="px-3 py-2">
                    <span className="inline-flex items-center gap-1 font-medium text-slate-800">
                      <ShieldCheck className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                      {chk.status}
                    </span>
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-600">
                    {chk.observed_summary ?? '—'}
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
