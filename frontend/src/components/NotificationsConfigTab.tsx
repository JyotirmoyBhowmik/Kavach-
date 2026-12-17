import { useEffect, useState, type FormEvent } from 'react';
import { Bell, Send } from 'lucide-react';
import { validateHttpsTargetUrl } from '../lib/integrationDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  NotificationPreferences,
  NotificationPreferencesUpdate,
  TenantNotificationChannel,
  TenantNotificationChannelUpdate,
} from '../types/api';
import { PersonalNotificationPrefsCard } from './PersonalNotificationPrefsCard';

interface NotificationsConfigTabProps {
  userEmail: string | null;
  canManage: boolean;
  isBusy: boolean;
  notificationChannel: TenantNotificationChannel;
  userNotificationPreferences: NotificationPreferences | null;
  onSetBusy: (busy: boolean) => void;
  onStatus: (msg: string | null) => void;
  onError: (msg: string | null) => void;
  onUpdateChannel: (payload: TenantNotificationChannelUpdate) => Promise<TenantNotificationChannel>;
  onTestSlack: (webhookUrl?: string | null) => Promise<{ ok: boolean; detail: string }>;
  onUpdateUserPrefs: (payload: NotificationPreferencesUpdate) => Promise<NotificationPreferences>;
}

export function NotificationsConfigTab({
  userEmail,
  canManage,
  isBusy,
  notificationChannel,
  userNotificationPreferences,
  onSetBusy,
  onStatus,
  onError,
  onUpdateChannel,
  onTestSlack,
  onUpdateUserPrefs,
}: NotificationsConfigTabProps) {
  const [channelDraft, setChannelDraft] = useState<TenantNotificationChannelUpdate>(() => ({
    in_app_enabled: notificationChannel.in_app_enabled,
    email_enabled: notificationChannel.email_enabled,
    slack_enabled: notificationChannel.slack_enabled,
    slack_webhook_url: '',
    clear_slack_webhook: false,
    slack_channel_label: notificationChannel.slack_channel_label ?? '',
    notify_on_assignment: notificationChannel.notify_on_assignment,
    notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
    notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
    notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
  }));

  const [prefsDraft, setPrefsDraft] = useState<NotificationPreferencesUpdate>(() => ({
    email_enabled: userNotificationPreferences?.email_enabled ?? true,
    slack_enabled: userNotificationPreferences?.slack_enabled ?? false,
    slack_handle: userNotificationPreferences?.slack_handle ?? '',
    slack_dm_enabled: userNotificationPreferences?.slack_dm_enabled ?? false,
    critical_findings_enabled: userNotificationPreferences?.critical_findings_enabled ?? true,
    high_findings_enabled: userNotificationPreferences?.high_findings_enabled ?? true,
    scan_completed_enabled: userNotificationPreferences?.scan_completed_enabled ?? false,
    remediation_assigned_enabled: userNotificationPreferences?.remediation_assigned_enabled ?? true,
    digest_frequency: userNotificationPreferences?.digest_frequency ?? 'realtime',
    quiet_hours_start: userNotificationPreferences?.quiet_hours_start ?? '',
    quiet_hours_end: userNotificationPreferences?.quiet_hours_end ?? '',
    timezone: userNotificationPreferences?.timezone ?? 'UTC',
  }));

  useEffect(() => {
    setChannelDraft({
      in_app_enabled: notificationChannel.in_app_enabled,
      email_enabled: notificationChannel.email_enabled,
      slack_enabled: notificationChannel.slack_enabled,
      slack_webhook_url: '',
      clear_slack_webhook: false,
      slack_channel_label: notificationChannel.slack_channel_label ?? '',
      notify_on_assignment: notificationChannel.notify_on_assignment,
      notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
      notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
      notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
    });
  }, [notificationChannel]);

  useEffect(() => {
    if (!userNotificationPreferences) return;
    setPrefsDraft({
      email_enabled: userNotificationPreferences.email_enabled,
      slack_enabled: userNotificationPreferences.slack_enabled,
      slack_handle: userNotificationPreferences.slack_handle ?? '',
      slack_dm_enabled: userNotificationPreferences.slack_dm_enabled,
      critical_findings_enabled: userNotificationPreferences.critical_findings_enabled,
      high_findings_enabled: userNotificationPreferences.high_findings_enabled,
      scan_completed_enabled: userNotificationPreferences.scan_completed_enabled,
      remediation_assigned_enabled: userNotificationPreferences.remediation_assigned_enabled,
      digest_frequency: userNotificationPreferences.digest_frequency,
      quiet_hours_start: userNotificationPreferences.quiet_hours_start ?? '',
      quiet_hours_end: userNotificationPreferences.quiet_hours_end ?? '',
      timezone: userNotificationPreferences.timezone,
    });
  }, [userNotificationPreferences]);

  const handleSaveChannel = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onError(null);
    onStatus(null);
    const trimmedUrl = channelDraft.slack_webhook_url?.trim() ?? '';
    if (trimmedUrl) {
      const urlErr = validateHttpsTargetUrl(trimmedUrl);
      if (urlErr) {
        onError(urlErr);
        return;
      }
    }
    onSetBusy(true);
    try {
      await onUpdateChannel({
        ...channelDraft,
        slack_webhook_url: trimmedUrl || null,
        slack_channel_label: channelDraft.slack_channel_label?.trim() || null,
      });
      onStatus(
        'Organization Slack & email channel settings saved (webhook secret encrypted at rest).',
      );
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleTestSlack = async () => {
    onError(null);
    onStatus(null);
    const candidateUrl = channelDraft.slack_webhook_url?.trim() || null;
    if (candidateUrl) {
      const urlErr = validateHttpsTargetUrl(candidateUrl);
      if (urlErr) {
        onError(urlErr);
        return;
      }
    }
    onSetBusy(true);
    try {
      const res = await onTestSlack(candidateUrl);
      if (res.ok) onStatus(res.detail || 'Test Slack message delivered successfully.');
      else onError(res.detail || 'Slack webhook test failed.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleSaveUserPrefs = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      await onUpdateUserPrefs({
        ...prefsDraft,
        slack_handle: prefsDraft.slack_handle?.trim() || null,
        quiet_hours_start: prefsDraft.quiet_hours_start?.trim() || null,
        quiet_hours_end: prefsDraft.quiet_hours_end?.trim() || null,
        timezone: prefsDraft.timezone?.trim() || 'UTC',
      });
      onStatus('Personal Slack & email notification preferences saved.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <section
        aria-labelledby="org-slack-channel-heading"
        className="space-y-5 rounded-lg border border-slate-200 bg-white p-6"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Bell className="h-4 w-4 text-slate-700" aria-hidden="true" />
              <h2 id="org-slack-channel-heading" className="text-base font-semibold text-slate-900">
                Organization Slack &amp; Email Channel
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-600">
              Slack webhook:{' '}
              <span className="font-mono text-slate-800">
                {notificationChannel.slack_webhook_configured
                  ? (notificationChannel.slack_webhook_masked ?? 'Encrypted at rest')
                  : 'Not configured'}
              </span>
              {notificationChannel.slack_channel_label
                ? ` · Channel ${notificationChannel.slack_channel_label}`
                : ''}
            </p>
          </div>
          {canManage && (
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleTestSlack()}
              className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              <Send className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Send Test Slack</span>
            </button>
          )}
        </div>

        <form
          onSubmit={(e) => void handleSaveChannel(e)}
          className="space-y-4 border-t border-slate-200 pt-4"
        >
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="org-slack-webhook"
                className="block text-xs font-medium text-slate-700"
              >
                Slack Incoming Webhook URL (write-only)
              </label>
              <input
                id="org-slack-webhook"
                type="password"
                autoComplete="new-password"
                disabled={!canManage}
                value={channelDraft.slack_webhook_url ?? ''}
                onChange={(e) => {
                  setChannelDraft({ ...channelDraft, slack_webhook_url: e.target.value });
                }}
                placeholder={
                  notificationChannel.slack_webhook_configured
                    ? '•••••••• (enter only to replace)'
                    : 'https://hooks.slack.com/services/...'
                }
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
              />
            </div>
            <div>
              <label htmlFor="org-slack-label" className="block text-xs font-medium text-slate-700">
                Slack Channel Label
              </label>
              <input
                id="org-slack-label"
                type="text"
                disabled={!canManage}
                value={channelDraft.slack_channel_label ?? ''}
                onChange={(e) => {
                  setChannelDraft({ ...channelDraft, slack_channel_label: e.target.value });
                }}
                placeholder="#secops-alerts"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs text-slate-700 sm:grid-cols-3">
            {(
              [
                ['slack_enabled', 'Enable Slack delivery'],
                ['email_enabled', 'Enable Email delivery'],
                ['in_app_enabled', 'Enable In-App inbox'],
              ] as const
            ).map(([key, label]) => (
              <label
                key={key}
                className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2"
              >
                <input
                  type="checkbox"
                  disabled={!canManage}
                  checked={channelDraft[key]}
                  onChange={(e) => {
                    setChannelDraft({ ...channelDraft, [key]: e.target.checked });
                  }}
                  className="h-4 w-4 rounded border-slate-300"
                />
                <span className="font-medium text-slate-900">{label}</span>
              </label>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs text-slate-700 sm:grid-cols-2 lg:grid-cols-4">
            {(
              [
                ['notify_on_assignment', 'Finding assigned'],
                ['notify_on_sla_approaching', 'Approaching SLA'],
                ['notify_on_sla_breach', 'SLA breach'],
                ['notify_on_exception_expiry', 'Exception expiry'],
              ] as const
            ).map(([key, label]) => (
              <label
                key={key}
                className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2"
              >
                <input
                  type="checkbox"
                  disabled={!canManage}
                  checked={channelDraft[key]}
                  onChange={(e) => {
                    setChannelDraft({ ...channelDraft, [key]: e.target.checked });
                  }}
                  className="h-4 w-4 rounded border-slate-300"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          {notificationChannel.slack_webhook_configured && canManage && (
            <label className="inline-flex items-center gap-2 text-xs text-red-700">
              <input
                type="checkbox"
                checked={Boolean(channelDraft.clear_slack_webhook)}
                onChange={(e) => {
                  setChannelDraft({ ...channelDraft, clear_slack_webhook: e.target.checked });
                }}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Clear stored Slack webhook URL</span>
            </label>
          )}

          {canManage && (
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={isBusy}
                className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Save Organization Channel
              </button>
            </div>
          )}
        </form>
      </section>

      <PersonalNotificationPrefsCard
        userEmail={userEmail}
        isBusy={isBusy}
        prefsDraft={prefsDraft}
        onChangePrefs={setPrefsDraft}
        onSubmit={(e) => void handleSaveUserPrefs(e)}
      />
    </div>
  );
}
