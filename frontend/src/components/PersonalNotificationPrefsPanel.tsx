import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Bell, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { DigestFrequency, NotificationPreferencesUpdate } from '../types/api';

interface PersonalNotificationPrefsPanelProps {
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

export function PersonalNotificationPrefsPanel({
  onStatus,
  onError,
}: PersonalNotificationPrefsPanelProps) {
  const {
    user,
    userNotificationPreferences,
    refreshUserNotificationPreferences,
    updateUserNotificationPreferences,
  } = useAuth();

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [prefsDraft, setPrefsDraft] = useState<NotificationPreferencesUpdate>({
    email_enabled: true,
    slack_enabled: false,
    slack_handle: '',
    slack_dm_enabled: false,
    critical_findings_enabled: true,
    high_findings_enabled: true,
    scan_completed_enabled: false,
    remediation_assigned_enabled: true,
    digest_frequency: 'realtime',
    quiet_hours_start: '',
    quiet_hours_end: '',
    timezone: 'UTC',
  });

  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;
  const didLoadRef = useRef(false);

  const loadPreferences = useCallback(async () => {
    setLoading(true);
    try {
      await refreshUserNotificationPreferences();
    } catch (err) {
      onErrorRef.current(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshUserNotificationPreferences]);

  useEffect(() => {
    if (didLoadRef.current) return;
    didLoadRef.current = true;
    void loadPreferences();
  }, [loadPreferences]);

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

  if (!user) return null;

  const handleSavePrefs = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSaving(true);
    try {
      await updateUserNotificationPreferences({
        ...prefsDraft,
        slack_handle: prefsDraft.slack_handle?.trim() || null,
        quiet_hours_start: prefsDraft.quiet_hours_start?.trim() || null,
        quiet_hours_end: prefsDraft.quiet_hours_end?.trim() || null,
      });
      onStatus('Personal Slack and email notification settings saved.');
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section
      aria-labelledby="user-notification-prefs-heading"
      className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Bell className="h-5 w-5 text-slate-800 shrink-0 mt-0.5" aria-hidden="true" />
          <div>
            <h2
              id="user-notification-prefs-heading"
              className="text-base font-semibold text-slate-900"
            >
              Personal Slack &amp; Email Notification Settings
            </h2>
            <p className="mt-0.5 text-sm text-slate-600">
              Control whether remediation assignments, SLA warnings, and exception expiries reach
              your inbox or mention you in Slack.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void loadPreferences()}
          disabled={loading}
          className="inline-flex min-h-9 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Sync</span>
        </button>
      </div>

      <form
        onSubmit={(e) => void handleSavePrefs(e)}
        className="space-y-4 border-t border-slate-200 pt-4"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
            <input
              id="pref-email-enabled"
              type="checkbox"
              checked={Boolean(prefsDraft.email_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, email_enabled: e.target.checked });
              }}
              className="mt-0.5 h-4 w-4 rounded border-slate-300"
            />
            <label htmlFor="pref-email-enabled" className="cursor-pointer">
              <span className="block font-semibold text-slate-900">Email Alerts</span>
              <span className="block text-slate-500">Send remediation emails to {user.email}</span>
            </label>
          </div>

          <div className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
            <input
              id="pref-slack-enabled"
              type="checkbox"
              checked={Boolean(prefsDraft.slack_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, slack_enabled: e.target.checked });
              }}
              className="mt-0.5 h-4 w-4 rounded border-slate-300"
            />
            <label htmlFor="pref-slack-enabled" className="cursor-pointer">
              <span className="block font-semibold text-slate-900">Slack Alerts</span>
              <span className="block text-slate-500">
                Include your handle in Slack channel dispatches
              </span>
            </label>
          </div>

          <div className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
            <input
              id="pref-slack-dm-enabled"
              type="checkbox"
              checked={Boolean(prefsDraft.slack_dm_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, slack_dm_enabled: e.target.checked });
              }}
              className="mt-0.5 h-4 w-4 rounded border-slate-300"
            />
            <label htmlFor="pref-slack-dm-enabled" className="cursor-pointer">
              <span className="block font-semibold text-slate-900">Slack Direct Mention / DM</span>
              <span className="block text-slate-500">
                Mention handle directly on personal assignments
              </span>
            </label>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <div>
            <label htmlFor="pref-slack-handle" className="block text-xs font-medium text-slate-700">
              Slack handle or Member ID
            </label>
            <input
              id="pref-slack-handle"
              type="text"
              value={prefsDraft.slack_handle ?? ''}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, slack_handle: e.target.value });
              }}
              placeholder="@sec-engineer or U012345"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>

          <div>
            <label htmlFor="pref-digest" className="block text-xs font-medium text-slate-700">
              Delivery frequency
            </label>
            <select
              id="pref-digest"
              value={prefsDraft.digest_frequency ?? 'realtime'}
              onChange={(e) => {
                setPrefsDraft({
                  ...prefsDraft,
                  digest_frequency: e.target.value as DigestFrequency,
                });
              }}
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              <option value="realtime">Realtime</option>
              <option value="daily">Daily Digest</option>
              <option value="weekly">Weekly Digest</option>
              <option value="off">Off</option>
            </select>
          </div>

          <div>
            <label htmlFor="pref-qh-start" className="block text-xs font-medium text-slate-700">
              Quiet hours start (HH:MM)
            </label>
            <input
              id="pref-qh-start"
              type="text"
              value={prefsDraft.quiet_hours_start ?? ''}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, quiet_hours_start: e.target.value });
              }}
              placeholder="22:00"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>

          <div>
            <label htmlFor="pref-qh-end" className="block text-xs font-medium text-slate-700">
              Quiet hours end (HH:MM)
            </label>
            <input
              id="pref-qh-end"
              type="text"
              value={prefsDraft.quiet_hours_end ?? ''}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, quiet_hours_end: e.target.value });
              }}
              placeholder="07:00"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700">
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              checked={Boolean(prefsDraft.remediation_assigned_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, remediation_assigned_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Finding assignments &amp; SLA notices</span>
          </label>
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              checked={Boolean(prefsDraft.critical_findings_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, critical_findings_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Critical severity findings</span>
          </label>
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              checked={Boolean(prefsDraft.high_findings_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, high_findings_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>High severity findings</span>
          </label>
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              checked={Boolean(prefsDraft.scan_completed_enabled)}
              onChange={(e) => {
                setPrefsDraft({ ...prefsDraft, scan_completed_enabled: e.target.checked });
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Scan completion summaries</span>
          </label>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving || loading}
            className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            {saving ? 'Saving Preferences…' : 'Save Notification Preferences'}
          </button>
        </div>
      </form>
    </section>
  );
}
