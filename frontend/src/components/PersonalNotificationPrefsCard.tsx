import type { FormEvent } from 'react';
import type { DigestFrequency, NotificationPreferencesUpdate } from '../types/api';

interface PersonalNotificationPrefsCardProps {
  userEmail: string | null;
  isBusy: boolean;
  prefsDraft: NotificationPreferencesUpdate;
  onChangePrefs: (next: NotificationPreferencesUpdate) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}

export function PersonalNotificationPrefsCard({
  userEmail,
  isBusy,
  prefsDraft,
  onChangePrefs,
  onSubmit,
}: PersonalNotificationPrefsCardProps) {
  return (
    <section
      aria-labelledby="my-slack-email-prefs-heading"
      className="space-y-5 rounded-lg border border-slate-200 bg-white p-6"
    >
      <div>
        <h2 id="my-slack-email-prefs-heading" className="text-base font-semibold text-slate-900">
          My Personal Slack &amp; Email Preferences
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Per-user notification controls for{' '}
          <span className="font-mono text-slate-800">{userEmail ?? 'your account'}</span>.
        </p>
      </div>

      <form onSubmit={onSubmit} className="space-y-4 border-t border-slate-200 pt-4">
        <div className="grid grid-cols-1 gap-3 text-xs text-slate-700 sm:grid-cols-3">
          {(
            [
              ['email_enabled', 'Email Alerts', 'Deliver updates to your inbox'],
              ['slack_enabled', 'Slack Channel Alerts', 'Include your handle in channel alerts'],
              ['slack_dm_enabled', 'Slack Direct Mention / DM', 'Mention on personal assignments'],
            ] as const
          ).map(([key, title, desc]) => (
            <div
              key={key}
              className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3"
            >
              <input
                id={`int-pref-${key}`}
                type="checkbox"
                checked={Boolean(prefsDraft[key])}
                onChange={(e) => {
                  onChangePrefs({ ...prefsDraft, [key]: e.target.checked });
                }}
                className="mt-0.5 h-4 w-4 rounded border-slate-300"
              />
              <label htmlFor={`int-pref-${key}`} className="cursor-pointer">
                <span className="block font-semibold text-slate-900">{title}</span>
                <span className="block text-slate-500">{desc}</span>
              </label>
            </div>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label
              htmlFor="int-pref-slack-handle"
              className="block text-xs font-medium text-slate-700"
            >
              Slack Handle / Member ID
            </label>
            <input
              id="int-pref-slack-handle"
              type="text"
              value={prefsDraft.slack_handle ?? ''}
              onChange={(e) => {
                onChangePrefs({ ...prefsDraft, slack_handle: e.target.value });
              }}
              placeholder="@sec-engineer or U012345"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="int-pref-digest" className="block text-xs font-medium text-slate-700">
              Email Digest Frequency
            </label>
            <select
              id="int-pref-digest"
              value={prefsDraft.digest_frequency ?? 'realtime'}
              onChange={(e) => {
                onChangePrefs({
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
            <label
              htmlFor="int-pref-quiet-start"
              className="block text-xs font-medium text-slate-700"
            >
              Quiet Hours Start (HH:MM)
            </label>
            <input
              id="int-pref-quiet-start"
              type="text"
              value={prefsDraft.quiet_hours_start ?? ''}
              onChange={(e) => {
                onChangePrefs({ ...prefsDraft, quiet_hours_start: e.target.value });
              }}
              placeholder="22:00"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
          <div>
            <label
              htmlFor="int-pref-quiet-end"
              className="block text-xs font-medium text-slate-700"
            >
              Quiet Hours End (HH:MM)
            </label>
            <input
              id="int-pref-quiet-end"
              type="text"
              value={prefsDraft.quiet_hours_end ?? ''}
              onChange={(e) => {
                onChangePrefs({ ...prefsDraft, quiet_hours_end: e.target.value });
              }}
              placeholder="07:00"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={isBusy}
            className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            Save My Notification Preferences
          </button>
        </div>
      </form>
    </section>
  );
}
