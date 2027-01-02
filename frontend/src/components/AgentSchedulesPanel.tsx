import { useState } from 'react';
import { AlertTriangle, CalendarClock, Check, Save } from 'lucide-react';
import {
  computeJitterRangeSeconds,
  formatIntervalLabel,
  validateGroupScheduleUpdate,
} from '../lib/agentOperations';
import { buildHourlyCheckinSlots, detectScheduleOverlaps } from '../lib/scheduleTimeline';
import type { AgentGroupSchedule, AgentGroupScheduleUpdate } from '../types/agentOperations';

interface AgentSchedulesPanelProps {
  schedules: AgentGroupSchedule[];
  isAdmin: boolean;
  onSaveSchedule: (ownerGroupId: string, payload: AgentGroupScheduleUpdate) => Promise<void>;
}

export function AgentSchedulesPanel({
  schedules,
  isAdmin,
  onSaveSchedule,
}: AgentSchedulesPanelProps) {
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [draft, setDraft] = useState<AgentGroupScheduleUpdate | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedGroupId, setSavedGroupId] = useState<string | null>(null);
  const overlapWarnings = detectScheduleOverlaps(schedules);
  const hourlySlots = buildHourlyCheckinSlots(schedules);
  const maxSlot = Math.max(1, ...hourlySlots);

  const startEdit = (row: AgentGroupSchedule) => {
    setError(null);
    setSavedGroupId(null);
    setEditingGroupId(row.owner_group_id);
    setDraft({
      inventory_interval_seconds: row.inventory_interval_seconds,
      snapshot_interval_hours: row.snapshot_interval_hours,
      heartbeat_interval_seconds: row.heartbeat_interval_seconds,
      jitter_percent: row.jitter_percent,
      offline_threshold_seconds: row.offline_threshold_seconds,
      bulk_offline_min_count: row.bulk_offline_min_count,
      bulk_offline_percent: row.bulk_offline_percent,
      enabled: row.enabled,
    });
  };

  const handleSave = async (ownerGroupId: string) => {
    if (!draft) return;
    const validationErr = validateGroupScheduleUpdate(draft);
    if (validationErr) {
      setError(validationErr);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSaveSchedule(ownerGroupId, draft);
      setEditingGroupId(null);
      setDraft(null);
      setSavedGroupId(ownerGroupId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save schedule.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
            <CalendarClock className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <span>Per-Group Inventory Schedules</span>
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Delivered inside the Ed25519-signed config envelope that agents verify on heartbeat.
            Jitter spreads fleet check-ins to prevent thundering herds.
          </p>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800"
        >
          {error}
        </div>
      )}

      {overlapWarnings.length > 0 && (
        <div
          role="status"
          className="space-y-1 rounded-md border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900"
        >
          <p className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>Schedule Overlap Notice</span>
          </p>
          {overlapWarnings.map((w) => (
            <p key={w.intervalSeconds}>{w.message}</p>
          ))}
        </div>
      )}

      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        {schedules.length === 0 ? (
          <p className="p-6 text-center text-sm text-slate-500">
            No owner groups found in this tenant.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold uppercase tracking-wider text-slate-600">
                <tr>
                  <th className="px-4 py-3">Group</th>
                  <th className="px-4 py-3">Inventory Interval</th>
                  <th className="px-4 py-3">Jitter Window</th>
                  <th className="px-4 py-3">Offline Alert</th>
                  <th className="px-4 py-3">Bulk-Offline Trigger</th>
                  <th className="px-4 py-3">Config Ver</th>
                  {isAdmin && <th className="px-4 py-3 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {schedules.map((row) => {
                  const isEditing = editingGroupId === row.owner_group_id && draft !== null;
                  const activeInv = isEditing
                    ? draft.inventory_interval_seconds
                    : row.inventory_interval_seconds;
                  const activeJit = isEditing ? draft.jitter_percent : row.jitter_percent;
                  const jitter = computeJitterRangeSeconds(activeInv, activeJit);

                  return (
                    <tr key={row.owner_group_id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-900">
                          {row.group_name ?? row.owner_group_id}
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          {row.is_custom ? 'Custom signed policy' : 'Tenant default'}
                          {savedGroupId === row.owner_group_id && (
                            <span className="ml-2 inline-flex items-center gap-0.5 font-medium text-emerald-700">
                              <Check className="h-3 w-3" aria-hidden="true" />
                              Saved
                            </span>
                          )}
                        </p>
                      </td>

                      <td className="px-4 py-3 font-mono tabular-nums text-slate-800">
                        {isEditing ? (
                          <select
                            aria-label={`Inventory interval for ${row.group_name ?? row.owner_group_id}`}
                            value={draft.inventory_interval_seconds}
                            onChange={(e) => {
                              setDraft({
                                ...draft,
                                inventory_interval_seconds: Number(e.target.value),
                              });
                            }}
                            className="rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                          >
                            <option value={900}>15m (900s)</option>
                            <option value={3600}>1h (3600s)</option>
                            <option value={14400}>4h (14400s)</option>
                            <option value={21600}>6h (21600s)</option>
                            <option value={43200}>12h (43200s)</option>
                            <option value={86400}>24h (86400s)</option>
                          </select>
                        ) : (
                          <span>
                            {formatIntervalLabel(row.inventory_interval_seconds)} (
                            {row.inventory_interval_seconds}s)
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {isEditing ? (
                          <input
                            type="number"
                            min={0}
                            max={30}
                            aria-label={`Jitter percent for ${row.group_name ?? row.owner_group_id}`}
                            value={draft.jitter_percent}
                            onChange={(e) => {
                              setDraft({ ...draft, jitter_percent: Number(e.target.value) });
                            }}
                            className="w-20 rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                          />
                        ) : (
                          <span>
                            ±{row.jitter_percent}% ({formatIntervalLabel(Math.round(jitter.min))}–
                            {formatIntervalLabel(Math.round(jitter.max))})
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {isEditing ? (
                          <input
                            type="number"
                            min={60}
                            max={3600}
                            step={60}
                            aria-label={`Offline threshold seconds for ${row.group_name ?? row.owner_group_id}`}
                            value={draft.offline_threshold_seconds}
                            onChange={(e) => {
                              setDraft({
                                ...draft,
                                offline_threshold_seconds: Number(e.target.value),
                              });
                            }}
                            className="w-24 rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                          />
                        ) : (
                          <span>{formatIntervalLabel(row.offline_threshold_seconds)}</span>
                        )}
                      </td>

                      <td className="px-4 py-3 font-mono tabular-nums text-slate-700">
                        {isEditing ? (
                          <div className="flex items-center gap-1.5">
                            <input
                              type="number"
                              min={2}
                              max={500}
                              aria-label="Bulk offline min count"
                              value={draft.bulk_offline_min_count}
                              onChange={(e) => {
                                setDraft({
                                  ...draft,
                                  bulk_offline_min_count: Number(e.target.value),
                                });
                              }}
                              className="w-16 rounded border border-slate-300 bg-white px-1.5 py-1 text-xs"
                            />
                            <span>&amp;</span>
                            <input
                              type="number"
                              min={10}
                              max={100}
                              aria-label="Bulk offline percent"
                              value={draft.bulk_offline_percent}
                              onChange={(e) => {
                                setDraft({
                                  ...draft,
                                  bulk_offline_percent: Number(e.target.value),
                                });
                              }}
                              className="w-16 rounded border border-slate-300 bg-white px-1.5 py-1 text-xs"
                            />
                            <span>%</span>
                          </div>
                        ) : (
                          <span>
                            ≥{row.bulk_offline_min_count} agents &amp; ≥{row.bulk_offline_percent}%
                          </span>
                        )}
                      </td>

                      <td className="px-4 py-3 font-mono tabular-nums text-slate-600">
                        v{row.config_version}
                      </td>

                      {isAdmin && (
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          {isEditing ? (
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                disabled={saving}
                                onClick={() => void handleSave(row.owner_group_id)}
                                className="inline-flex items-center gap-1 rounded bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                              >
                                <Save className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>{saving ? 'Saving…' : 'Save'}</span>
                              </button>
                              <button
                                type="button"
                                disabled={saving}
                                onClick={() => {
                                  setEditingGroupId(null);
                                  setDraft(null);
                                  setError(null);
                                }}
                                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                startEdit(row);
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Edit Schedule
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {schedules.some((s) => s.enabled) && (
        <section
          aria-label="24-hour fleet check-in distribution"
          className="rounded-lg border border-slate-200 bg-white p-4 text-xs"
        >
          <div className="mb-3 flex items-center justify-between">
            <h3 className="font-semibold text-slate-900">24-Hour Check-In Distribution (UTC)</h3>
            <span className="font-mono text-[11px] text-slate-500">
              Peak: {String(maxSlot)} group(s)/hr
            </span>
          </div>
          <div className="grid grid-cols-12 gap-1 sm:grid-cols-[repeat(24,minmax(0,1fr))]">
            {hourlySlots.map((count, hour) => {
              const pct = Math.round((count / maxSlot) * 100);
              return (
                <div
                  key={hour}
                  className="flex flex-col items-center gap-1"
                  title={`${String(hour).padStart(2, '0')}:00 — ${String(count)} group(s)`}
                >
                  <div className="flex h-12 w-full items-end overflow-hidden rounded-xs bg-slate-100">
                    <div
                      className={`w-full rounded-xs ${
                        count >= maxSlot && count > 1 ? 'bg-amber-500' : 'bg-slate-700'
                      }`}
                      style={{ height: `${String(count > 0 ? Math.max(12, pct) : 0)}%` }}
                    />
                  </div>
                  <span className="font-mono text-[9px] text-slate-500">
                    {String(hour).padStart(2, '0')}
                  </span>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
