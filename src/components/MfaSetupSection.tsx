import { useCallback, useState, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { validateMfaCodeInput } from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { MfaEnrollResponse } from '../types/api';
import { PasswordAndSessionsPanel } from './PasswordAndSessionsPanel';
import { PersonalNotificationPrefsPanel } from './PersonalNotificationPrefsPanel';

export function MfaSetupSection() {
  const { user, accessToken, enrollMfa, confirmMfaEnrollment, refreshAccessToken } = useAuth();

  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [confirmCode, setConfirmCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);

  const handleStatus = useCallback((msg: string) => {
    setError(null);
    setStatusMessage(msg);
  }, []);

  const handleError = useCallback((msg: string) => {
    setStatusMessage(null);
    setError(msg);
  }, []);

  if (!user) return null;

  const handleStartEnroll = async () => {
    setError(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const data = await enrollMfa();
      setEnrollment(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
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
      setError(extractApiErrorMessage(err));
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
      setError(extractApiErrorMessage(err));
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
            Manage TOTP two-factor authentication, password credentials, active device sessions, and
            notification delivery preferences.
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
                  className={`font-medium ${user.mfa_enabled ? 'text-emerald-800' : 'text-amber-800'}`}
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
              onSubmit={(e) => void handleConfirmEnroll(e)}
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
                  onChange={(e) => {
                    setConfirmCode(e.target.value);
                  }}
                  placeholder="000000"
                  className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm tracking-widest text-slate-900"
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

      <PasswordAndSessionsPanel onStatus={handleStatus} onError={handleError} />
      <PersonalNotificationPrefsPanel onStatus={handleStatus} onError={handleError} />
    </div>
  );
}
