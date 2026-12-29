import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, Copy, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react';
import QRCode from 'qrcode';
import { useAuth } from '../context/AuthContext';
import { validateMfaCodeInput } from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { MfaEnrollResponse } from '../types/api';
import { PasswordAndSessionsPanel } from './PasswordAndSessionsPanel';
import { PersonalNotificationPrefsPanel } from './PersonalNotificationPrefsPanel';

export function MfaSetupSection() {
  const { user, accessToken, enrollMfa, confirmMfaEnrollment, refreshAccessToken } = useAuth();

  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<'secret' | 'uri' | 'recovery' | null>(null);
  const [confirmCode, setConfirmCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);

  useEffect(() => {
    if (!enrollment?.provisioning_uri) {
      setQrDataUrl(null);
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(enrollment.provisioning_uri, {
      width: 208,
      margin: 2,
      errorCorrectionLevel: 'M',
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [enrollment?.provisioning_uri]);

  const handleCopy = async (key: 'secret' | 'uri' | 'recovery', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 2000);
    } catch {
      setError('Unable to copy to clipboard. Please select and copy manually.');
    }
  };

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
              <div className="space-y-4">
                <h3 className="text-sm font-semibold text-slate-900">
                  1. Scan QR code with your authenticator app
                </h3>
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
                  <div className="shrink-0 rounded-lg border border-slate-200 bg-white p-2.5 shadow-sm">
                    {qrDataUrl ? (
                      <img
                        src={qrDataUrl}
                        alt="Scan this QR code in Google Authenticator, Microsoft Authenticator, or Authy"
                        width={208}
                        height={208}
                        className="block h-[208px] w-[208px]"
                      />
                    ) : (
                      <div className="flex h-[208px] w-[208px] items-center justify-center rounded bg-slate-50 text-xs text-slate-500">
                        Generating QR code…
                      </div>
                    )}
                  </div>
                  <div className="min-w-0 flex-1 space-y-3">
                    <p className="text-xs leading-relaxed text-slate-600">
                      Open Google Authenticator, Microsoft Authenticator, Authy, or 1Password and
                      scan this QR code (generated locally in your browser — never sent to a third
                      party).
                    </p>
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-500">
                          Or enter Base32 secret manually
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleCopy('secret', enrollment.secret)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>{copiedKey === 'secret' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <code className="mt-1 block rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 break-all select-all">
                        {enrollment.secret}
                      </code>
                    </div>
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-500">Provisioning URI</span>
                        <button
                          type="button"
                          onClick={() => void handleCopy('uri', enrollment.provisioning_uri)}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>{copiedKey === 'uri' ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <code className="mt-1 block rounded border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700 break-all select-all">
                        {enrollment.provisioning_uri}
                      </code>
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-slate-900">
                    2. Save single-use recovery codes
                  </h3>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopy('recovery', enrollment.recovery_codes.join('\n'))
                    }
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{copiedKey === 'recovery' ? 'Copied all' : 'Copy all'}</span>
                  </button>
                </div>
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
