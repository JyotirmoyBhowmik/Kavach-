import { useState, type FormEvent } from 'react';
import { Bookmark, Check, Link2, Search, Trash2 } from 'lucide-react';
import { FILTER_SEVERITIES_LIST, FINDING_STATUS_LABELS } from '../lib/findingDomain';
import type {
  FindingFilterCriteria,
  FindingSavedFilter,
  FindingStatus,
  Severity,
} from '../types/api';

interface FindingFilterBarProps {
  savedFilters: readonly FindingSavedFilter[];
  activePresetId: string | null;
  isAdmin: boolean;
  canShareFilter: boolean;
  currentUserId: string | null;
  searchQuery: string;
  statusFilter: FindingStatus | '';
  severityFilter: Severity | '';
  kevOnly: boolean;
  overdueOnly: boolean;
  unassignedOnly: boolean;
  onSearchChange: (val: string) => void;
  onStatusChange: (val: FindingStatus | '') => void;
  onSeverityChange: (val: Severity | '') => void;
  onKevOnlyChange: (val: boolean) => void;
  onOverdueOnlyChange: (val: boolean) => void;
  onUnassignedOnlyChange: (val: boolean) => void;
  onApplyPreset: (filters: FindingFilterCriteria, presetId: string) => void;
  onDeletePreset: (presetId: string) => Promise<void>;
  onSavePreset: (name: string, isShared: boolean) => Promise<void>;
  onCopyShareLink?: () => Promise<void>;
  onResetAll: () => void;
}

export function FindingFilterBar({
  savedFilters,
  activePresetId,
  isAdmin,
  canShareFilter,
  currentUserId,
  searchQuery,
  statusFilter,
  severityFilter,
  kevOnly,
  overdueOnly,
  unassignedOnly,
  onSearchChange,
  onStatusChange,
  onSeverityChange,
  onKevOnlyChange,
  onOverdueOnlyChange,
  onUnassignedOnlyChange,
  onApplyPreset,
  onDeletePreset,
  onSavePreset,
  onCopyShareLink,
  onResetAll,
}: FindingFilterBarProps) {
  const [showSaveFilterForm, setShowSaveFilterForm] = useState(false);
  const [newFilterName, setNewFilterName] = useState('');
  const [newFilterShared, setNewFilterShared] = useState(false);
  const [linkCopied, setLinkCopied] = useState(false);

  const handleCopyLink = async () => {
    if (!onCopyShareLink) return;
    await onCopyShareLink();
    setLinkCopied(true);
    window.setTimeout(() => {
      setLinkCopied(false);
    }, 2000);
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    await onSavePreset(newFilterName, newFilterShared && canShareFilter);
    setNewFilterName('');
    setNewFilterShared(false);
    setShowSaveFilterForm(false);
  };

  return (
    <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600">
            <Bookmark className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Saved filters:</span>
          </span>
          {savedFilters.map((preset) => {
            const canDelete = isAdmin || preset.owner_user_id === currentUserId;
            const isActive = activePresetId === preset.id;
            return (
              <div
                key={preset.id}
                className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50"
              >
                <button
                  type="button"
                  onClick={() => {
                    onApplyPreset(preset.filters, preset.id);
                  }}
                  className={`whitespace-nowrap px-2.5 py-1 text-xs font-medium ${
                    isActive
                      ? 'rounded-l-md bg-slate-900 text-white'
                      : 'text-slate-700 hover:text-slate-900'
                  }`}
                >
                  {preset.name}
                </button>
                {canDelete && (
                  <button
                    type="button"
                    aria-label={`Delete preset ${preset.name}`}
                    onClick={() => void onDeletePreset(preset.id)}
                    className="px-1.5 py-1 text-slate-400 hover:text-red-700"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          {onCopyShareLink && (
            <button
              type="button"
              onClick={() => void handleCopyLink()}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {linkCopied ? (
                <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
              ) : (
                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{linkCopied ? 'Link Copied' : 'Copy Link'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setShowSaveFilterForm((prev) => !prev);
            }}
            className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <Bookmark className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Save Filter</span>
          </button>
          <button
            type="button"
            onClick={onResetAll}
            className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Reset
          </button>
        </div>
      </div>

      {showSaveFilterForm && (
        <form
          onSubmit={(e) => void handleSave(e)}
          className="flex flex-wrap items-center gap-3 border-t border-slate-200 pt-3"
        >
          <input
            type="text"
            value={newFilterName}
            onChange={(e) => {
              setNewFilterName(e.target.value);
            }}
            placeholder="Preset name (e.g. Overdue Prod KEV)"
            required
            className="min-w-60 flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
          />
          {canShareFilter && (
            <label className="inline-flex items-center gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={newFilterShared}
                onChange={(e) => {
                  setNewFilterShared(e.target.checked);
                }}
                className="rounded border-slate-300"
              />
              <span>Share with tenant</span>
            </label>
          )}
          <button
            type="submit"
            className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            Save Preset
          </button>
        </form>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-6">
        <div className="relative md:col-span-2">
          <Search
            className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => {
              onSearchChange(e.target.value);
            }}
            placeholder="Search CVE, title, asset..."
            aria-label="Search findings"
            className="block w-full rounded-md border border-slate-300 py-2 pl-9 pr-3 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by workflow status"
          value={statusFilter}
          onChange={(e) => {
            onStatusChange(e.target.value as FindingStatus | '');
          }}
          className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
        >
          <option value="">All Statuses</option>
          {Object.entries(FINDING_STATUS_LABELS).map(([k, label]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(e) => {
            onSeverityChange(e.target.value as Severity | '');
          }}
          className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
        >
          <option value="">All Severities</option>
          {FILTER_SEVERITIES_LIST.map((sev) => (
            <option key={sev} value={sev}>
              {sev.toUpperCase()}
            </option>
          ))}
        </select>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700 md:col-span-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => {
                onKevOnlyChange(e.target.checked);
              }}
            />
            <span>KEV Only</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={overdueOnly}
              onChange={(e) => {
                onOverdueOnlyChange(e.target.checked);
              }}
            />
            <span>Overdue SLA</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={unassignedOnly}
              onChange={(e) => {
                onUnassignedOnlyChange(e.target.checked);
              }}
            />
            <span>Unassigned</span>
          </label>
        </div>
      </div>
    </section>
  );
}
