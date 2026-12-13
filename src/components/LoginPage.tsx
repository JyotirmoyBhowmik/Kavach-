import { useState, type FormEvent } from 'react';
import { AlertCircle, ArrowRight, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function LoginPage() {
  const { login, authMode, previewAccounts } = useAuth();
  const [email, setEmail] = useState('admin@acme.sec');
  const [password, setPassword] = useState('KavachAdmin!2026');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Enter a valid corporate email address.');
      return;
    }
    if (!password) {
      setError('Enter your password.');
      return;
    }

    setIsSubmitting(true);
    try {
      await login(trimmedEmail, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in. Please try again.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQuickFill = (accountEmail: string) => {
    setEmail(accountEmail);
    setPassword('KavachUser!2026');
    setError(null);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col justify-center px-4 py-10 sm:px-6">
      <div className="mx-auto w-full max-w-4xl">
        <div className="mb-8 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="flex items-center gap-2.5 text-slate-900">
              <ShieldCheck className="h-6 w-6 text-slate-900 shrink-0" aria-hidden="true" />
              <span className="text-xl font-bold tracking-tight">Kavach</span>
            </div>
            <h1 className="mt-3 text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
              Sign in to Vulnerability Management
            </h1>
            <p className="mt-1.5 text-sm text-slate-600">
              Role-scoped access with Argon2id verification, rotating refresh cookies, and TOTP MFA.
            </p>
          </div>
          <p className="text-xs font-mono text-slate-600 whitespace-nowrap">
            {authMode === 'live' ? 'Mode: Live API (/api/v1/auth)' : 'Mode: Interactive Auth Preview'}
          </p>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
          {/* Primary Sign-In Form */}
          <section
            aria-labelledby="signin-heading"
            className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-6 sm:p-8"
          >
            <h2 id="signin-heading" className="text-base font-semibold text-slate-900">
              Account credentials
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Accounts lock automatically after 5 consecutive failed attempts.
            </p>

            {error && (
              <div
                id="login-error"
                role="alert"
                className="mt-5 flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-800"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-5">
              <div>
                <label
                  htmlFor="login-email"
                  className="block text-sm font-medium text-slate-900"
                >
                  Work email
                </label>
                <input
                  id="login-email"
                  name="email"
                  type="email"
                  autoComplete="username"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  aria-invalid={error ? 'true' : undefined}
                  aria-describedby={error ? 'login-error' : undefined}
                  placeholder="name@organization.sec"
                  className="mt-1.5 block w-full min-h-11 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className="block text-sm font-medium text-slate-900"
                >
                  Password
                </label>
                <input
                  id="login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-invalid={error ? 'true' : undefined}
                  aria-describedby={error ? 'login-error' : undefined}
                  placeholder="Enter your password"
                  className="mt-1.5 block w-full min-h-11 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="inline-flex w-full min-h-11 items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap"
              >
                <span>{isSubmitting ? 'Verifying credentials…' : 'Continue'}</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>
            </form>

            <div className="mt-6 border-t border-slate-200 pt-5">
              <div className="flex items-start gap-2.5 text-xs text-slate-600">
                <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                <p>
                  Enterprise SSO (Keycloak / Auth0 OIDC) is supported via the pluggable{' '}
                  <code className="font-mono text-slate-800">AUTH_PROVIDER=oidc</code>{' '}
                  identity adapter configured on the API server.
                </p>
              </div>
            </div>
          </section>

          {/* Role Directory / Quick-Fill Panel */}
          <aside
            aria-labelledby="preview-accounts-heading"
            className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6"
          >
            <div className="flex items-center justify-between gap-2">
              <h2 id="preview-accounts-heading" className="text-base font-semibold text-slate-900">
                Role test accounts
              </h2>
              <Lock className="h-4 w-4 text-slate-500 shrink-0" aria-hidden="true" />
            </div>
            <p className="mt-1 text-xs text-slate-600">
              Select any seeded role to pre-fill credentials and inspect role-based navigation and
              object-level team isolation.
            </p>

            <ul className="mt-4 divide-y divide-slate-200 border-t border-slate-200">
              {previewAccounts.map((acct) => {
                const isSelected = email.trim().toLowerCase() === acct.email;
                return (
                  <li key={acct.email} className="py-3 first:pt-3 last:pb-0">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-900 truncate">
                          {acct.fullName}
                        </p>
                        <p className="font-mono text-xs text-slate-600 truncate">{acct.email}</p>
                        <p className="mt-1 text-xs text-slate-500">
                          Role: <span className="font-medium text-slate-800">{acct.role}</span> ·{' '}
                          {acct.mfaEnabled ? 'MFA required' : 'Password only'}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleQuickFill(acct.email)}
                        aria-pressed={isSelected}
                        className={`min-h-9 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                          isSelected
                            ? 'border-slate-900 bg-slate-900 text-white'
                            : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                        }`}
                      >
                        {isSelected ? 'Selected' : 'Use'}
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>

            {authMode === 'preview' && (
              <p className="mt-4 border-t border-slate-200 pt-3 text-xs text-slate-600">
                Preview MFA TOTP code:{' '}
                <code className="font-mono font-semibold text-slate-900">482910</code> or recovery
                code <code className="font-mono font-semibold text-slate-900">K7M2-P9Q4</code>.
              </p>
            )}
          </aside>
        </div>
      </div>
    </div>
  );
}
