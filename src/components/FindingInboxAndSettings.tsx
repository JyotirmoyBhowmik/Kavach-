import type { FormEvent } from 'react';
import { Check, CheckCircle2, RefreshCw } from 'lucide-react';
import type {
  InAppNotification,
  TenantNotificationChannelUpdate,
  TenantSlaPolicyUpdate,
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

interface FindingInboxTabProps {
  inAppNotifications: readonly InAppNotification[];
  unreadNotificationsCount: number;
  onMarkAllRead: () => Promise<void>;
  onMarkRead: (id: string) => Promise<void>;
  onOpenFinding: (findingId: string) => void;
}

export function FindingInboxTab({
  inAppNotifications,
  unreadNotificationsCount,
  onMarkAllRead,
  onMarkRead,
  onOpenFinding,
}: FindingInboxTabProps) {
  return (
    <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">
            Remediation Alerts ({unreadNotificationsCount} unread)
          </h2>
          <p className="text-xs text-slate-500">
            Real-time notifications for finding assignments, approaching SLAs, breaches, and
            exception expiries.
          </p>
        </div>
        {unreadNotificationsCount > 0 && (
          <button
            type="button"
            onClick={() => void onMarkAllRead()}
            className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <Check className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Mark All Read</span>
          </button>
        )}
      </div>

      {inAppNotifications.length === 0 ? (
        <div className="p-8 text-center text-sm text-slate-500">
          No notifications in your inbox.
        </div>
      ) : (
        <div className="divide-y divide-slate-200">
          {inAppNotifications.map((notif) => (
            <div
              key={notif.id}
              className={`flex flex-wrap items-start justify-between gap-4 px-6 py-4 ${
                notif.read_at ? 'bg-white' : 'bg-slate-50'
              }`}
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span className="font-mono font-semibold text-slate-800">{notif.event_type}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{formatDateTime(notif.created_at)}</span>
                  {!notif.read_at && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-semibold text-slate-900">Unread</span>
                    </>
                  )}
                </div>
                <p className="text-sm font-semibold text-slate-900">{notif.title}</p>
                <p className="text-xs text-slate-600">{notif.body}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                {notif.finding_id && (
                  <button
                    type="button"
                    onClick={() => {
                      if (notif.finding_id) onOpenFinding(notif.finding_id);
                    }}
                    className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                  >
                    Open Finding
                  </button>
                )}
                {!notif.read_at && (
                  <button
                    type="button"
                    onClick={() => void onMarkRead(notif.id)}
                    className="inline-flex min-h-9 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
                  >
                    Mark Read
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

interface FindingAdminSettingsTabProps {
  slaDraft: TenantSlaPolicyUpdate;
  channelDraft: TenantNotificationChannelUpdate;
  slackConfigured: boolean;
  slackMasked: string | null;
  isSavingAdmin: boolean;
  isSweeping: boolean;
  onChangeSlaDraft: (next: TenantSlaPolicyUpdate) => void;
  onChangeChannelDraft: (next: TenantNotificationChannelUpdate) => void;
  onRunSweep: () => Promise<void>;
  onSaveSlaPolicy: (e: FormEvent) => Promise<void>;
  onSaveChannel: (e: FormEvent) => Promise<void>;
  onTestSlack: () => Promise<void>;
}

export function FindingAdminSettingsTab({
  slaDraft,
  channelDraft,
  slackConfigured,
  slackMasked,
  isSavingAdmin,
  isSweeping,
  onChangeSlaDraft,
  onChangeChannelDraft,
  onRunSweep,
  onSaveSlaPolicy,
  onSaveChannel,
  onTestSlack,
}: FindingAdminSettingsTabProps) {
  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">SLA Policy by Severity</h2>
            <p className="text-xs text-slate-500">
              Defaults: Critical 7d · High 30d · Medium 90d · Low 180d. Updating recomputes active
              deadlines.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void onRunSweep()}
            disabled={isSweeping}
            className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${isSweeping ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Sweep SLAs &amp; Expired Exceptions</span>
          </button>
        </div>

        <form onSubmit={(e) => void onSaveSlaPolicy(e)} className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            {(
              [
                ['critical_days', 'Critical (days)', 365],
                ['high_days', 'High (days)', 365],
                ['medium_days', 'Medium (days)', 730],
                ['low_days', 'Low (days)', 1095],
                ['info_days', 'Info (days)', 1095],
                ['approaching_threshold_hours', 'Approaching alert (hours)', 336],
              ] as const
            ).map(([key, label, max]) => (
              <div key={key}>
                <label htmlFor={`sla-${key}`} className="block text-xs font-medium text-slate-700">
                  {label}
                </label>
                <input
                  id={`sla-${key}`}
                  type="number"
                  min={1}
                  max={max}
                  value={slaDraft[key]}
                  onChange={(e) => {
                    onChangeSlaDraft({ ...slaDraft, [key]: Number(e.target.value) });
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums"
                />
              </div>
            ))}
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-700">
            <input
              type="checkbox"
              checked={slaDraft.kev_sla_override}
              onChange={(e) => {
                onChangeSlaDraft({ ...slaDraft, kev_sla_override: e.target.checked });
              }}
            />
            <span>Cap KEV finding SLA deadlines to CISA BOD due date when earlier</span>
          </label>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={isSavingAdmin}
              className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              Save SLA Policy
            </button>
          </div>
        </form>
      </section>

      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">Notification Channels</h2>
          <p className="text-xs text-slate-500">
            Deliver remediation alerts via in-app inbox, SMTP email, and encrypted Slack webhooks.
          </p>
        </div>

        <form onSubmit={(e) => void onSaveChannel(e)} className="space-y-4">
          <div className="flex flex-wrap gap-5 text-xs font-medium text-slate-800">
            {(
              [
                ['in_app_enabled', 'In-App Inbox'],
                ['email_enabled', 'Email (SMTP)'],
                ['slack_enabled', 'Slack Webhook'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={channelDraft[key]}
                  onChange={(e) => {
                    onChangeChannelDraft({ ...channelDraft, [key]: e.target.checked });
                  }}
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <div className="space-y-3 border-t border-slate-200 pt-3">
            <div>
              <label htmlFor="slack-url" className="block text-xs font-medium text-slate-700">
                Slack Incoming Webhook URL (allowlisted https://hooks.slack.com/services/...)
              </label>
              <input
                id="slack-url"
                type="url"
                value={channelDraft.slack_webhook_url ?? ''}
                onChange={(e) => {
                  onChangeChannelDraft({ ...channelDraft, slack_webhook_url: e.target.value });
                }}
                placeholder={
                  slackConfigured
                    ? `Configured (${slackMasked ?? 'masked'})`
                    : 'https://hooks.slack.com/services/T.../B.../...'
                }
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
              />
            </div>
            <div>
              <label htmlFor="slack-label" className="block text-xs font-medium text-slate-700">
                Slack channel label
              </label>
              <input
                id="slack-label"
                type="text"
                value={channelDraft.slack_channel_label ?? ''}
                onChange={(e) => {
                  onChangeChannelDraft({ ...channelDraft, slack_channel_label: e.target.value });
                }}
                placeholder="#secops-sla-alerts"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 border-t border-slate-200 pt-3 text-xs text-slate-700">
            {(
              [
                ['notify_on_assignment', 'Assignment'],
                ['notify_on_sla_approaching', 'Approaching SLA'],
                ['notify_on_sla_breach', 'SLA Breach'],
                ['notify_on_exception_expiry', 'Exception Expiry'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={channelDraft[key]}
                  onChange={(e) => {
                    onChangeChannelDraft({ ...channelDraft, [key]: e.target.checked });
                  }}
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button
              type="button"
              onClick={() => void onTestSlack()}
              className="inline-flex min-h-10 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Send Test Slack Alert</span>
            </button>
            <button
              type="submit"
              disabled={isSavingAdmin}
              className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              Save Channels
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
