import { X } from 'lucide-react';
import { ALL_COLLECTOR_SCANNERS } from '../lib/collectorDomain';
import type { CollectorFormValues, CollectorRecord, ScannerType, TeamRecord } from '../types/api';

interface CollectorFormModalProps {
  editingCollector: CollectorRecord | null;
  formValues: CollectorFormValues;
  teams: readonly TeamRecord[];
  isSubmitting: boolean;
  onChange: (next: CollectorFormValues) => void;
  onToggleScanner: (scanner: ScannerType) => void;
  onSubmit: (event: React.FormEvent) => void;
  onClose: () => void;
}

export function CollectorFormModal({
  editingCollector,
  formValues,
  teams,
  isSubmitting,
  onChange,
  onToggleScanner,
  onSubmit,
  onClose,
}: CollectorFormModalProps) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={editingCollector ? 'Configure Kavach Collector' : 'Register Kavach Collector'}
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 pb-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              {editingCollector
                ? `Configure ${editingCollector.name}`
                : 'Register Private-Network Collector'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Server signs every configuration update with HMAC-SHA256 before the collector applies
              it.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close collector dialog"
            className="rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={onSubmit} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="collector-name"
                className="block text-xs font-semibold text-slate-700"
              >
                Collector Name
              </label>
              <input
                id="collector-name"
                type="text"
                required
                value={formValues.name}
                onChange={(e) => {
                  onChange({ ...formValues, name: e.target.value });
                }}
                placeholder="e.g. prod-dc-eu-collector-01"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
            <div>
              <label
                htmlFor="collector-owner-group"
                className="block text-xs font-semibold text-slate-700"
              >
                Owner Group
              </label>
              <select
                id="collector-owner-group"
                required
                disabled={Boolean(editingCollector)}
                value={formValues.owner_group_id}
                onChange={(e) => {
                  onChange({ ...formValues, owner_group_id: e.target.value });
                }}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
              >
                {teams.map((team) => (
                  <option key={team.id} value={team.id}>
                    {team.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="collector-rate-limit"
                className="block text-xs font-semibold text-slate-700"
              >
                Per-Collector Rate Limit (req/min)
              </label>
              <input
                id="collector-rate-limit"
                type="number"
                min={1}
                max={1000}
                required
                value={formValues.rate_limit_per_minute}
                onChange={(e) => {
                  onChange({ ...formValues, rate_limit_per_minute: Number(e.target.value) });
                }}
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900"
              />
            </div>
            <div>
              <label
                htmlFor="collector-mtls-pin"
                className="block text-xs font-semibold text-slate-700"
              >
                Optional mTLS Cert SHA-256 Pin
              </label>
              <input
                id="collector-mtls-pin"
                type="text"
                value={formValues.mtls_cert_sha256}
                onChange={(e) => {
                  onChange({ ...formValues, mtls_cert_sha256: e.target.value });
                }}
                placeholder="64-char SHA-256 hex (optional)"
                className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
              />
            </div>
          </div>

          <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-3">
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs font-semibold text-slate-800">
                <input
                  type="checkbox"
                  checked={formValues.watch_enabled}
                  onChange={(e) => {
                    onChange({ ...formValues, watch_enabled: e.target.checked });
                  }}
                  className="rounded border-slate-300"
                />
                <span>Enable Scan Folder Watcher (/watch)</span>
              </label>
              <div className="flex items-center gap-2 text-xs text-slate-600">
                <span>Poll (s):</span>
                <input
                  type="number"
                  min={5}
                  max={300}
                  value={formValues.watch_poll_interval_seconds}
                  onChange={(e) => {
                    onChange({
                      ...formValues,
                      watch_poll_interval_seconds: Number(e.target.value),
                    });
                  }}
                  className="w-20 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              {ALL_COLLECTOR_SCANNERS.map((scanner) => {
                const checked = formValues.allowed_scanners.includes(scanner);
                return (
                  <button
                    key={scanner}
                    type="button"
                    onClick={() => {
                      onToggleScanner(scanner);
                    }}
                    className={`rounded border px-2.5 py-1 text-xs font-mono uppercase ${
                      checked
                        ? 'border-slate-900 bg-slate-900 text-white'
                        : 'border-slate-300 bg-white text-slate-600'
                    }`}
                  >
                    {scanner}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label
              htmlFor="collector-local-jobs"
              className="block text-xs font-semibold text-slate-700"
            >
              Local Private-Network Connector Jobs (JSON array)
            </label>
            <p className="mt-0.5 text-[11px] text-slate-500">
              Reference private scanner credentials via container env var names (
              <code>auth_env_var</code>).
            </p>
            <textarea
              id="collector-local-jobs"
              rows={5}
              value={formValues.local_connectors_json}
              onChange={(e) => {
                onChange({ ...formValues, local_connectors_json: e.target.value });
              }}
              className="mt-1.5 w-full rounded-md border border-slate-300 p-2.5 font-mono text-xs text-slate-900"
            />
          </div>

          <div className="flex justify-end gap-2 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={isSubmitting}
              className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {isSubmitting
                ? 'Saving...'
                : editingCollector
                  ? 'Save & Sign Config'
                  : 'Create & Mint Token'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
