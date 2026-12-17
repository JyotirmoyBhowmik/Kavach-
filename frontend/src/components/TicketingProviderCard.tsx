import { Copy, RotateCw, Ticket, Trash2 } from 'lucide-react';
import type {
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
} from '../types/api';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

interface TicketingProviderCardProps {
  provider: TicketingProvider;
  title: string;
  existing: TicketingIntegration | undefined;
  draft: TicketingIntegrationUpsert;
  canManage: boolean;
  isBusy: boolean;
  projectLabel: string;
  emailLabel: string;
  revealedSecret: string | null;
  onChangeDraft: (next: TicketingIntegrationUpsert) => void;
  onSave: (
    provider: TicketingProvider,
    draft: TicketingIntegrationUpsert,
    rotateSecret: boolean,
  ) => void;
  onDelete: (provider: TicketingProvider) => void;
  onCopy: (label: string, value: string) => void;
}

export function TicketingProviderCard({
  provider,
  title,
  existing,
  draft,
  canManage,
  isBusy,
  projectLabel,
  emailLabel,
  revealedSecret,
  onChangeDraft,
  onSave,
  onDelete,
  onCopy,
}: TicketingProviderCardProps) {
  return (
    <section
      aria-labelledby={`${provider}-heading`}
      className="space-y-5 rounded-lg border border-slate-200 bg-white p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Ticket className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <h2 id={`${provider}-heading`} className="text-base font-semibold text-slate-900">
              {title}
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-600">
            Status:{' '}
            <span
              className={`font-medium ${existing?.is_enabled ? 'text-emerald-700' : 'text-slate-600'}`}
            >
              {existing
                ? existing.is_enabled
                  ? existing.two_way_sync_enabled
                    ? 'Active · Two-Way Sync'
                    : 'Active · Outbound Only'
                  : 'Disabled'
                : 'Not Configured'}
            </span>
            {' · '}Credentials:{' '}
            <span className="font-mono">
              {existing?.credentials_configured ? 'Encrypted at rest' : 'Not stored'}
            </span>
          </p>
        </div>
        {existing && canManage && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={isBusy}
              onClick={() => {
                onSave(provider, draft, true);
              }}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Rotate Webhook Secret</span>
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => {
                onDelete(provider);
              }}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove</span>
            </button>
          </div>
        )}
      </div>

      {revealedSecret && (
        <div
          role="status"
          className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950"
        >
          <p className="font-semibold">
            Inbound webhook HMAC secret (shown once — configure in {title} webhook headers):
          </p>
          <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-slate-900">
            <span className="select-all break-all">{revealedSecret}</span>
            <button
              type="button"
              onClick={() => {
                onCopy('Webhook secret', revealedSecret);
              }}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 px-2.5 py-1 font-sans text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </button>
          </div>
        </div>
      )}

      {existing && (
        <div className="space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-slate-700">Inbound Two-Way Sync Webhook URL</span>
            <button
              type="button"
              onClick={() => {
                onCopy('Inbound webhook URL', existing.inbound_webhook_url);
              }}
              className="inline-flex items-center gap-1 font-medium text-slate-700 hover:text-slate-900"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy URL</span>
            </button>
          </div>
          <code className="block break-all font-mono text-slate-800">
            {existing.inbound_webhook_url}
          </code>
          <p className="font-mono tabular-nums text-slate-500">
            Signing secret prefix: {existing.webhook_secret_prefix ?? 'Configured'} · Last synced:{' '}
            {formatDateTime(existing.last_sync_at)}
          </p>
          {existing.last_error && (
            <p className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-red-800">
              Last sync error: {existing.last_error}
            </p>
          )}
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          onSave(provider, draft, false);
        }}
        className="space-y-4 border-t border-slate-200 pt-4"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`${provider}-name`}
              className="block text-xs font-medium text-slate-700"
            >
              Integration display name
            </label>
            <input
              id={`${provider}-name`}
              type="text"
              disabled={!canManage}
              value={draft.name}
              onChange={(e) => {
                onChangeDraft({ ...draft, name: e.target.value });
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label htmlFor={`${provider}-url`} className="block text-xs font-medium text-slate-700">
              HTTPS Base URL
            </label>
            <input
              id={`${provider}-url`}
              type="url"
              disabled={!canManage}
              value={draft.base_url}
              onChange={(e) => {
                onChangeDraft({ ...draft, base_url: e.target.value });
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-project`}
              className="block text-xs font-medium text-slate-700"
            >
              {projectLabel}
            </label>
            <input
              id={`${provider}-project`}
              type="text"
              disabled={!canManage}
              value={draft.project_or_table}
              onChange={(e) => {
                onChangeDraft({ ...draft, project_or_table: e.target.value });
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-issue-type`}
              className="block text-xs font-medium text-slate-700"
            >
              Default issue / ticket type
            </label>
            <input
              id={`${provider}-issue-type`}
              type="text"
              disabled={!canManage}
              value={draft.default_issue_type}
              onChange={(e) => {
                onChangeDraft({ ...draft, default_issue_type: e.target.value });
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-auth-user`}
              className="block text-xs font-medium text-slate-700"
            >
              {emailLabel}
            </label>
            <input
              id={`${provider}-auth-user`}
              type="text"
              disabled={!canManage}
              value={draft.auth_email_or_username ?? ''}
              onChange={(e) => {
                onChangeDraft({ ...draft, auth_email_or_username: e.target.value });
              }}
              placeholder={provider === 'jira' ? 'secops-bot@company.com' : 'kavach_svc'}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-token`}
              className="block text-xs font-medium text-slate-700"
            >
              API Token / Password (write-only)
            </label>
            <input
              id={`${provider}-token`}
              type="password"
              autoComplete="new-password"
              disabled={!canManage}
              value={draft.api_token_or_password ?? ''}
              onChange={(e) => {
                onChangeDraft({ ...draft, api_token_or_password: e.target.value });
              }}
              placeholder={
                existing?.credentials_configured
                  ? '•••••••• (stored encrypted — enter only to replace)'
                  : 'Enter API token'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700">
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!canManage}
              checked={draft.is_enabled}
              onChange={(e) => {
                onChangeDraft({ ...draft, is_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Integration enabled</span>
          </label>
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!canManage}
              checked={draft.two_way_sync_enabled}
              onChange={(e) => {
                onChangeDraft({ ...draft, two_way_sync_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Two-way webhook status sync</span>
          </label>
          {existing?.credentials_configured && canManage && (
            <label className="inline-flex items-center gap-2 text-red-700">
              <input
                type="checkbox"
                checked={Boolean(draft.clear_api_token)}
                onChange={(e) => {
                  onChangeDraft({ ...draft, clear_api_token: e.target.checked });
                }}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Clear stored credential</span>
            </label>
          )}
        </div>

        {canManage && (
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={isBusy}
              className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              Save {title} Settings
            </button>
          </div>
        )}
      </form>
    </section>
  );
}
