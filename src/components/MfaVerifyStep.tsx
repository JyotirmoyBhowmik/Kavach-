import { useState, type FormEvent } from 'react';
import { AlertCircle, ArrowLeft, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { validateMfaCodeInput } from '../lib/authDomain';

export function MfaVerifyStep() {
  const { pendingMfa, verifyMfa, cancelMfa, authMode } = useAuth();
  const [mode, setMode] = useState<'totp' | 'recovery'>('totp');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  if (!pendingMfa) return null;

  const handleModeChange = (nextMode: 'totp' | 'recovery') => {
    setMode(nextMode);
    setCode('');
    setError(null);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);

    const validationError = validateMfaCodeInput(code, mode);
    if (validationError) {
      setError(validationError);
      return;
    }

    setIsSubmitting(true);
    try {
      await verifyMfa(code);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MFA verification failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col justify-center px-4 py-10 sm:px-6">
      <div className="mx-auto w-full max-w-md">
        <div className="mb-6 flex items-center gap-2.5 text-slate-900">
          <ShieldCheck className="h-6 w-6 text-slate-900 shrink-0" aria-hidden="true" />
          <span className="text-xl font-bold tracking-tight">Kavach</span>
        </div>

        <section
          aria-labelledby="mfa-verify-heading"
          className="rounded-lg border border-slate-200 bg-white p-6 sm:p-8"
        >
          <h1 id="mfa-verify-heading" className="text-xl font-bold tracking-tight text-slate-900">
            Two-factor verification
          </h1>
          <p className="mt-1.5 text-sm text-slate-600">
            Verify identity for{' '}
            <span className="font-mono font-medium text-slate-900">{pendingMfa.email}</span> to
            issue a 15-minute access token and rotating refresh cookie.
          </p>

          {/* Method Switcher */}
          <div
            role="tablist"
            aria-label="Verification method"
            className="mt-5 grid grid-cols-2 rounded-md border border-slate-200 bg-slate-50 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'totp'}
              onClick={() => handleModeChange('totp')}
              className={`min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mode === 'totp'
                  ? 'bg-white text-slate-900 border border-slate-200'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Authenticator code
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'recovery'}
              onClick={() => handleModeChange('recovery')}
              className={`min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mode === 'recovery'
                  ? 'bg-white text-slate-900 border border-slate-200'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Recovery code
            </button>
          </div>

          {error && (
            <div
              id="mfa-error"
              role="alert"
              className="mt-5 flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-800"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} noValidate className="mt-5 space-y-5">
            <div>
              <label htmlFor="mfa-code-input" className="block text-sm font-medium text-slate-900">
                {mode === 'totp' ? '6-digit authenticator code' : 'Single-use recovery code'}
              </label>
              <input
                id="mfa-code-input"
                name="code"
                type="text"
                inputMode={mode === 'totp' ? 'numeric' : 'text'}
                autoComplete="one-time-code"
                autoFocus
                value={code}
                onChange={(e) => setCode(e.target.value)}
                aria-invalid={error ? 'true' : undefined}
                aria-describedby={error ? 'mfa-error mfa-help' : 'mfa-help'}
                placeholder={mode === 'totp' ? '482910' : 'K7M2-P9Q4'}
                className="mt-1.5 block w-full min-h-11 rounded-md border border-slate-300 bg-white px-3.5 py-2 font-mono text-base tracking-widest text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
              />
              <p id="mfa-help" className="mt-1.5 text-xs text-slate-600">
                {mode === 'totp'
                  ? 'Enter the current 6-digit code from your TOTP authenticator app.'
                  : 'Each recovery code can only be used once and is burned immediately on success.'}
              </p>
            </div>

            {authMode === 'preview' && (
              <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-700">
                {mode === 'totp' ? (
                  <>
                    Preview TOTP code:{' '}
                    <code className="font-mono font-semibold text-slate-900">
                      {pendingMfa.previewHintCode ?? '482910'}
                    </code>
                  </>
                ) : (
                  <>
                    Preview recovery code:{' '}
                    <code className="font-mono font-semibold text-slate-900">K7M2-P9Q4</code>
                  </>
                )}
              </div>
            )}

            <button
              type="submit"
              disabled={isSubmitting}
              className="inline-flex w-full min-h-11 items-center justify-center rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap"
            >
              {isSubmitting ? 'Verifying…' : 'Verify and Sign In'}
            </button>
          </form>

          <div className="mt-5 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={cancelMfa}
              className="inline-flex min-h-10 items-center gap-2 text-sm font-medium text-slate-700 hover:text-slate-900 whitespace-nowrap"
            >
              <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Back to sign in</span>
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
