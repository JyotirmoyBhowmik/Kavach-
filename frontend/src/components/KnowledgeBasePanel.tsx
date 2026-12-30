import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Database, RefreshCw, Save, X } from 'lucide-react';
import {
  acknowledgeKbAlertApi,
  getKbConfigApi,
  getKbFreshnessApi,
  getKbSyncStatusApi,
  importKbSeedBundleApi,
  listKbAlertsApi,
  pruneKbApi,
  triggerKbSyncApi,
  updateKbConfigApi,
} from '../api/kbApi';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  KbFreshnessResponse,
  KbIngestionConfig,
  KbSource,
  KbSyncAlert,
  KbSyncState,
} from '../types/kb';
import { KbFreshnessView } from './KbFreshnessView';

const ALL_SOURCES: readonly { id: KbSource; label: string }[] = [
  { id: 'osv', label: 'OSV' },
  { id: 'nvd', label: 'NVD 2.0' },
  { id: 'cisa_kev', label: 'CISA KEV' },
  { id: 'epss', label: 'FIRST EPSS' },
  { id: 'debian', label: 'Debian Tracker' },
  { id: 'ubuntu', label: 'Ubuntu OVAL' },
  { id: 'redhat', label: 'Red Hat CSAF' },
  { id: 'rocky', label: 'Rocky CSAF' },
  { id: 'alpine', label: 'Alpine SecDB' },
  { id: 'msrc', label: 'Microsoft MSRC' },
];

interface KnowledgeBasePanelProps {
  isAdmin: boolean;
  onClose: () => void;
}

export function KnowledgeBasePanel({ isAdmin, onClose }: KnowledgeBasePanelProps) {
  const { apiClient } = useAuth();
  const [activeTab, setActiveTab] = useState<'freshness' | 'config'>('freshness');
  const [config, setConfig] = useState<KbIngestionConfig | null>(null);
  const [freshness, setFreshness] = useState<KbFreshnessResponse | null>(null);
  const [states, setStates] = useState<KbSyncState[]>([]);
  const [alerts, setAlerts] = useState<KbSyncAlert[]>([]);
  const [ecosystemsInput, setEcosystemsInput] = useState('');
  const [distrosInput, setDistrosInput] = useState('');
  const [autoDiscover, setAutoDiscover] = useState(true);
  const [pruneUnused, setPruneUnused] = useState(true);
  const [enabledSources, setEnabledSources] = useState<KbSource[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isSaving, setIsSaving] = useState(false);
  const [isSyncing, setIsSyncing] = useState(false);
  const [syncProgress, setSyncProgress] = useState<string | null>(null);
  const [isSeeding, setIsSeeding] = useState(false);
  const [isPruning, setIsPruning] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loadKb = useCallback(async () => {
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const [cfgRes, statesRes, alertsRes, freshRes] = await Promise.all([
        getKbConfigApi(apiClient),
        getKbSyncStatusApi(apiClient),
        listKbAlertsApi(apiClient),
        getKbFreshnessApi(apiClient).catch(() => null),
      ]);
      setConfig(cfgRes);
      setFreshness(freshRes);
      setStates(statesRes);
      setAlerts(alertsRes.items.filter((a) => a.status !== 'resolved'));
      setAutoDiscover(cfgRes.auto_discover_from_inventory);
      setPruneUnused(cfgRes.prune_unused_ranges);
      setEnabledSources(cfgRes.enabled_sources as KbSource[]);
      setEcosystemsInput(cfgRes.configured_ecosystems.join(', '));
      setDistrosInput(cfgRes.configured_distros.join(', '));
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsLoading(false);
    }
  }, [apiClient]);

  useEffect(() => {
    void loadKb();
  }, [loadKb]);

  const toggleSource = (src: KbSource) => {
    setEnabledSources((prev) =>
      prev.includes(src) ? prev.filter((item) => item !== src) : [...prev, src],
    );
  };

  const handleSave = async () => {
    setErrorMessage(null);
    setFeedback(null);
    setIsSaving(true);
    try {
      const updated = await updateKbConfigApi(apiClient, {
        auto_discover_from_inventory: autoDiscover,
        enabled_sources: enabledSources,
        configured_ecosystems: ecosystemsInput
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        configured_distros: distrosInput
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        prune_unused_ranges: pruneUnused,
        epss_store_all: config?.epss_store_all ?? false,
        source_intervals_hours: config?.source_intervals_hours ?? {},
      });
      setConfig(updated);
      setFeedback('Saved vulnerability KB scope and source configuration.');
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSaving(false);
    }
  };

  const handleLoadSeedBundle = async () => {
    setErrorMessage(null);
    setFeedback(null);
    setIsSeeding(true);
    try {
      const res = await importKbSeedBundleApi(apiClient);
      setFeedback(
        `Seed bundle ${res.bundle_version} loaded (${String(res.advisories_upserted)} advisories upserted, ${String(res.epss_scores_applied)} EPSS scores applied).`,
      );
      await loadKb();
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSeeding(false);
    }
  };

  const handleSyncNow = async () => {
    setErrorMessage(null);
    setFeedback(null);
    setIsSyncing(true);
    const sourcesToSync: KbSource[] =
      enabledSources.length > 0 ? enabledSources : (['nvd'] as KbSource[]);
    let totalTargets = 0;
    let totalUpserted = 0;
    const failedSources: string[] = [];
    try {
      for (const [i, src] of sourcesToSync.entries()) {
        setSyncProgress(`Syncing ${src} (${String(i + 1)}/${String(sourcesToSync.length)})…`);
        try {
          const steps = await triggerKbSyncApi(apiClient, {
            sources: [src],
            force: true,
            prune_unused: pruneUnused,
          });
          totalTargets += steps.length;
          totalUpserted += steps.reduce((acc, s) => acc + s.items_upserted, 0);
          for (const step of steps) {
            if (step.status === 'failed') {
              failedSources.push(`${step.feed_key}: ${step.error_message ?? 'failed'}`);
            }
          }
        } catch (err: unknown) {
          failedSources.push(`${src}: ${extractApiErrorMessage(err)}`);
        }
      }
      setFeedback(
        `KB sync finished (${String(totalTargets)} targets processed, ${String(totalUpserted)} advisories updated).`,
      );
      if (failedSources.length > 0) {
        setErrorMessage(`Some feeds did not complete: ${failedSources.join(' · ')}`);
      }
      await loadKb();
    } finally {
      setSyncProgress(null);
      setIsSyncing(false);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    setErrorMessage(null);
    try {
      await acknowledgeKbAlertApi(apiClient, alertId);
      await loadKb();
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    }
  };

  const handlePrune = async () => {
    setErrorMessage(null);
    setFeedback(null);
    setIsPruning(true);
    try {
      const res = await pruneKbApi(apiClient);
      setFeedback(
        `Pruned ${String(res.unused_ranges_pruned)} unused ranges, ${String(res.rejected_pruned)} rejected, ` +
          `${String(res.superseded_pruned)} superseded, and ${String(res.orphaned_pruned)} orphaned records.`,
      );
      await loadKb();
    } catch (err: unknown) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsPruning(false);
    }
  };

  return (
    <section
      aria-label="Vulnerability Knowledge Base Feeds and Scope"
      className="rounded-lg border border-slate-200 bg-white p-5 space-y-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div className="flex items-center gap-2.5">
          <Database className="h-5 w-5 text-slate-700" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Vulnerability Knowledge Base Feeds &amp; Active Scope
            </h2>
            <p className="text-xs text-slate-600">
              Ingests only ecosystems and OS distributions detected in tenant inventory or pinned
              below.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {isAdmin && (
            <>
              <button
                type="button"
                disabled={isSeeding || isSyncing}
                onClick={() => void handleLoadSeedBundle()}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                <Database className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isSeeding ? 'Loading Seed...' : 'Load Seed Bundle'}</span>
              </button>
              <button
                type="button"
                disabled={isSyncing || isSeeding}
                onClick={() => void handleSyncNow()}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${isSyncing ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>{isSyncing ? (syncProgress ?? 'Syncing KB...') : 'Sync KB Now'}</span>
              </button>
            </>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Knowledge Base panel"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{feedback}</span>
        </div>
      )}
      {errorMessage && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      )}

      {alerts.length > 0 && (
        <div className="space-y-2">
          {alerts.map((alert) => (
            <div
              key={alert.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
            >
              <div>
                <span className="font-semibold">{alert.feed_key}</span> · {alert.message}
              </div>
              {isAdmin && alert.status === 'open' && (
                <button
                  type="button"
                  onClick={() => void handleAckAlert(alert.id)}
                  className="rounded border border-amber-400 bg-white px-2.5 py-1 text-xs font-medium text-amber-900 hover:bg-amber-100"
                >
                  Acknowledge
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      <div
        role="tablist"
        aria-label="Knowledge Base views"
        className="flex items-center gap-2 border-b border-slate-200 pb-2"
      >
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'freshness'}
          onClick={() => {
            setActiveTab('freshness');
          }}
          className={`rounded-md px-3 py-1.5 text-xs font-medium ${
            activeTab === 'freshness'
              ? 'bg-slate-900 text-white'
              : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
          }`}
        >
          Freshness &amp; Storage
          {freshness && freshness.stale_feed_count > 0
            ? ` (${String(freshness.stale_feed_count)} stale)`
            : ''}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'config'}
          onClick={() => {
            setActiveTab('config');
          }}
          className={`rounded-md px-3 py-1.5 text-xs font-medium ${
            activeTab === 'config'
              ? 'bg-slate-900 text-white'
              : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
          }`}
        >
          Scope &amp; Sync Config
        </button>
      </div>

      {activeTab === 'freshness' ? (
        <KbFreshnessView
          freshness={freshness}
          isAdmin={isAdmin}
          isLoading={isLoading}
          isPruning={isPruning}
          onRefresh={() => void loadKb()}
          onPrune={() => void handlePrune()}
        />
      ) : isLoading ? (
        <p className="text-xs text-slate-600">Loading knowledge base state...</p>
      ) : (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="space-y-4">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Storage Scope &amp; Source Configuration
            </h3>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs space-y-1.5">
              <p className="font-medium text-slate-800">Discovered Active Targets:</p>
              <p className="font-mono text-slate-700">
                Ecosystems:{' '}
                {config?.effective_scope.normalized_ecosystems.join(', ') || 'None detected yet'}
              </p>
              <p className="font-mono text-slate-700">
                Distros: {config?.effective_scope.active_distros.join(', ') || 'None detected yet'}
              </p>
            </div>

            <div className="space-y-2">
              <label className="flex items-center gap-2 text-xs text-slate-800">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={autoDiscover}
                  onChange={(e) => {
                    setAutoDiscover(e.target.checked);
                  }}
                />
                <span>Auto-discover ecosystems &amp; distros from tenant inventory</span>
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-800">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={pruneUnused}
                  onChange={(e) => {
                    setPruneUnused(e.target.checked);
                  }}
                />
                <span>Prune package ranges for unused ecosystems/distros</span>
              </label>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs">
                <span className="font-medium text-slate-700">
                  Pinned Ecosystems (comma-separated)
                </span>
                <input
                  type="text"
                  disabled={!isAdmin}
                  value={ecosystemsInput}
                  onChange={(e) => {
                    setEcosystemsInput(e.target.value);
                  }}
                  placeholder="pypi, npm, go"
                  className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                />
              </label>
              <label className="block text-xs">
                <span className="font-medium text-slate-700">Pinned Distros (comma-separated)</span>
                <input
                  type="text"
                  disabled={!isAdmin}
                  value={distrosInput}
                  onChange={(e) => {
                    setDistrosInput(e.target.value);
                  }}
                  placeholder="debian:12, ubuntu:22.04, alpine:3.19"
                  className="mt-1 w-full rounded-md border border-slate-300 px-2.5 py-1.5 font-mono text-xs text-slate-900"
                />
              </label>
            </div>

            <div>
              <span className="block text-xs font-medium text-slate-700 mb-1.5">
                Enabled KB Feeds
              </span>
              <div className="grid grid-cols-2 gap-1.5">
                {ALL_SOURCES.map((src) => (
                  <label key={src.id} className="flex items-center gap-1.5 text-xs text-slate-800">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={enabledSources.includes(src.id)}
                      onChange={() => {
                        toggleSource(src.id);
                      }}
                    />
                    <span>{src.label}</span>
                  </label>
                ))}
              </div>
            </div>

            {isAdmin && (
              <button
                type="button"
                disabled={isSaving}
                onClick={() => void handleSave()}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isSaving ? 'Saving...' : 'Save KB Config'}</span>
              </button>
            )}
          </div>

          <div className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Feed Sync State (ETag / Conditional Status)
            </h3>
            <div className="max-h-72 overflow-y-auto rounded-md border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 text-left font-medium">Feed</th>
                    <th className="px-3 py-2 text-left font-medium">Status</th>
                    <th className="px-3 py-2 text-right font-medium">Upserted</th>
                    <th className="px-3 py-2 text-right font-medium">Failures</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 bg-white">
                  {states.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-3 py-4 text-center text-slate-500">
                        No KB sync runs recorded yet.
                      </td>
                    </tr>
                  ) : (
                    states.map((st) => (
                      <tr key={st.feed_key}>
                        <td className="px-3 py-2 font-mono text-slate-900">{st.feed_key}</td>
                        <td className="px-3 py-2 font-mono text-slate-700">{st.status}</td>
                        <td className="px-3 py-2 text-right tabular-nums text-slate-700">
                          {st.items_upserted}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums text-slate-700">
                          {st.consecutive_failures}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
