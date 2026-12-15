import { useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, Bell, CheckCircle2, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { validateMfaCodeInput } from '../lib/authDomain';
import type { DigestFrequency, MfaEnrollResponse, NotificationPreferencesUpdate } from '../types/api';

export function MfaSetupSection() {
  const {
    user,
    accessToken,
    userNotificationPreferences,
    enrollMfa,
    confirmMfaEnrollment,
    refreshAccessToken,
    refreshUserNotificationPreferences,
    updateUserNotificationPreferences,
  } = useAuth();

  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [confirmCode, setConfirmCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);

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

  useEffect(() => {
    void refreshUserNotificationPreferences().catch(() => undefined);
  }, [refreshUserNotificationPreferences]);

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
      timezone: userNotificationPreferences.timezone ?? 'UTC',
    });
  }, [userNotificationPreferences]);

  if (!user) return null;

  const handleStartEnroll = async () => {
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const data = await enrollMfa();
      setEnrollment(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start MFA enrollment.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleConfirmEnroll = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setStatusMessage(null);

    const validationError = validateMfaCodeInput(confirmCode, 'totp');
    if (validationError) {
      setError(validationError);
      return;
    }

    setIsBusy(true);
    try {
      await confirmMfaEnrollment(confirmCode);
      setEnrollment(null);
      setConfirmCode('');
      setStatusMessage('TOTP multi-factor authentication is now enabled on your account.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA confirmation failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleRotateRefresh = async () => {
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await refreshAccessToken();
      setStatusMessage('Access token rotated via httpOnly refresh cookie.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Token refresh failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleSavePrefs = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await updateUserNotificationPreferences({
        ...prefsDraft,
        slack_handle: prefsDraft.slack_handle?.trim() || null,
        quiet_hours_start: prefsDraft.quiet_hours_start?.trim() || null,
        quiet_hours_end: prefsDraft.quiet_hours_end?.trim() || null,
      });
      setStatusMessage('Personal Slack and email notification settings saved.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save notification preferences.');
    } finally {
      setIsBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            MFA, Session &amp; Notification Settings
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Manage TOTP two-factor authentication, single-use recovery codes, JWT rotation, and your
            personal Slack and email alert preferences.
          </p>
        </div>
        <button
          type="button"
          disabled={isBusy}
          onClick={() => void handleRotateRefresh()}
          className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
        >
          <RefreshCw className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>Rotate Refresh Token</span>
        </button>
      </header>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {statusMessage && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Session Security Summary */}
      <section
        aria-labelledby="session-summary-heading"
        className="rounded-lg border border-slate-200 bg-white p-6"
      >
        <h2 id="session-summary-heading" className="text-base font-semibold text-slate-900">
          Active session posture
        </h2>
        <dl className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 border-t border-slate-200 pt-4">
          <div>
            <dt className="text-xs font-medium text-slate-500">Signed-in principal</dt>
            <dd className="mt-1 font-mono text-sm font-medium text-slate-900 truncate">
              {user.email}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Assigned role</dt>
            <dd className="mt-1 font-mono text-sm font-medium text-slate-900">{user.role}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Token storage</dt>
            <dd className="mt-1 text-sm font-medium text-slate-900">
              In-memory JWT (15 min) + httpOnly cookie
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Active token fingerprint</dt>
            <dd className="mt-1 font-mono text-xs text-slate-700 truncate">
              {accessToken ? `${accessToken.slice(0, 26)}…` : 'None'}
            </dd>
          </div>
        </dl>
      </section>

      {/* TOTP MFA Configuration */}
      <section
        aria-labelledby="mfa-config-heading"
        className="rounded-lg border border-slate-200 bg-white p-6"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <ShieldCheck className="h-5 w-5 text-slate-800 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <h2 id="mfa-config-heading" className="text-base font-semibold text-slate-900">
                Authenticator app (TOTP)
              </h2>
              <p className="mt-0.5 text-sm text-slate-600">
                Status:{' '}
                <span
                  className={`font-medium ${
                    user.mfa_enabled ? 'text-emerald-800' : 'text-amber-800'
                  }`}
                >
                  {user.mfa_enabled ? 'Enabled and enforced at login' : 'Not yet enrolled'}
                </span>
              </p>
            </div>
          </div>

          {!enrollment && (
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleStartEnroll()}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{user.mfa_enabled ? 'Rotate MFA Secret' : 'Enroll TOTP MFA'}</span>
            </button>
          )}
        </div>

        {enrollment && (
          <div className="mt-6 space-y-6 border-t border-slate-200 pt-6">
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  1. Add secret to your authenticator app
                </h3>
                <p className="mt-1 text-xs text-slate-600">
                  Secrets are stored encrypted at rest using Fernet derived from the server key.
                </p>
                <div className="mt-3 space-y-2">
                  <div>
                    <span className="block text-xs font-medium text-slate-500">Base32 Secret</span>
                    <code className="mt-0.5 block rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 select-all">
                      {enrollment.secret}
                    </code>
                  </div>
                  <div>
                    <span className="block text-xs font-medium text-slate-500">
                      Provisioning URI
                    </span>
                    <code className="mt-0.5 block rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-700 break-all select-all">
                      {enrollment.provisioning_uri}
                    </code>
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  2. Save single-use recovery codes
                </h3>
                <p className="mt-1 text-xs text-slate-600">
                  Store these offline now. Only salted HMAC-SHA256 digests are persisted; plaintext
                  codes cannot be viewed again.
                </p>
                <ul className="mt-3 grid grid-cols-2 gap-2">
                  {enrollment.recovery_codes.map((rc) => (
                    <li
                      key={rc}
                      className="rounded border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs font-medium text-slate-900 tabular-nums"
                    >
                      {rc}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <form
              onSubmit={handleConfirmEnroll}
              noValidate
              className="border-t border-slate-200 pt-5 flex flex-col gap-3 sm:flex-row sm:items-end"
            >
              <div className="flex-1 max-w-xs">
                <label
                  htmlFor="mfa-confirm-code"
                  className="block text-sm font-medium text-slate-900"
                >
                  3. Confirm 6-digit code
                </label>
                <input
                  id="mfa-confirm-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={confirmCode}
                  onChange={(e) => setConfirmCode(e.target.value)}
                  placeholder="000000"
                  className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm tracking-widest text-slate-900 focus:border-blue-700 focus:outline-none"
                />
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="submit"
                  disabled={isBusy}
                  className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  Confirm &amp; Activate
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setEnrollment(null);
                    setConfirmCode('');
                    setError(null);
                  }}
                  className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  Cancel
                </button>
              </div>
            </form>
          </div>
        )}
      </section>

      {/* Personal Slack & Email Notification Preferences */}
      <section
        aria-labelledby="user-notification-prefs-heading"
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
      >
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

        <form onSubmit={(e) => void handleSavePrefs(e)} className="space-y-4 border-t border-slate-200 pt-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.email_enabled)}
                onChange={(e) => setPrefsDraft({ ...prefsDraft, email_enabled: e.target.checked })}
                className="mt-0.5 h-4 w-4 rounded border-slate-300"
              />
              <span>
                <span className="font-semibold text-slate-900">Email Alerts</span>
                <span className="block text-slate-500">Send remediation emails to {user.email}</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.slack_enabled)}
                onChange={(e) => setPrefsDraft({ ...prefsDraft, slack_enabled: e.target.checked })}
                className="mt-0.5 h-4 w-4 rounded border-slate-300"
              />
              <span>
                <span className="font-semibold text-slate-900">Slack Alerts</span>
                <span className="block text-slate-500">Include your handle in Slack channel dispatches</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.slack_dm_enabled)}
                onChange={(e) => setPrefsDraft({ ...prefsDraft, slack_dm_enabled: e.target.checked })}
                className="mt-0.5 h-4 w-4 rounded border-slate-300"
              />
              <span>
                <span className="font-semibold text-slate-900">Slack Direct Mention / DM</span>
                <span className="block text-slate-500">Mention handle directly on personal assignments</span>
              </span>
            </label>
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
                onChange={(e) => setPrefsDraft({ ...prefsDraft, slack_handle: e.target.value })}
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
                onChange={(e) =>
                  setPrefsDraft({ ...prefsDraft, digest_frequency: e.target.value as DigestFrequency })
                }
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
                onChange={(e) => setPrefsDraft({ ...prefsDraft, quiet_hours_start: e.target.value })}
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
                onChange={(e) => setPrefsDraft({ ...prefsDraft, quiet_hours_end: e.target.value })}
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
                onChange={(e) =>
                  setPrefsDraft({ ...prefsDraft, remediation_assigned_enabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Finding assignments &amp; SLA notices</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.critical_findings_enabled)}
                onChange={(e) =>
                  setPrefsDraft({ ...prefsDraft, critical_findings_enabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Critical severity findings</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.high_findings_enabled)}
                onChange={(e) =>
                  setPrefsDraft({ ...prefsDraft, high_findings_enabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>High severity findings</span>
            </label>
            <label className="inline-flex items-center gap-2">
              <input
                type="checkbox"
                checked={Boolean(prefsDraft.scan_completed_enabled)}
                onChange={(e) =>
                  setPrefsDraft({ ...prefsDraft, scan_completed_enabled: e.target.checked })
                }
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Scan completion summaries</span>
            </label>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={isBusy}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              Save Notification Preferences
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
