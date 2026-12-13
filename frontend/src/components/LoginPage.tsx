import { useState, type FormEvent } from 'react';
import { AlertCircle, ArrowRight, KeyRound, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function LoginPage() {
  const { login, demoAccounts } = useAuth();
  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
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

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col justify-center px-4 py-10 sm:px-6">
      <div className={`mx-auto w-full ${isDemoMode ? 'max-w-4xl' : 'max-w-md'}`}>
        <div className="mb-8">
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

        <div
          className={
            isDemoMode
              ? 'grid grid-cols-1 gap-6 lg:grid-cols-12 items-start'
              : 'w-full'
          }
        >
          {/* Primary Sign-In Form */}
          <section
            aria-labelledby="signin-heading"
            className={`${isDemoMode ? 'lg:col-span-7' : ''} rounded-lg border border-slate-200 bg-white p-6 sm:p-8`}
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
                  placeholder="Enter your work email"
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

          {/* Development-Only Demo Helper (compiled out unless VITE_DEMO_MODE === "true") */}
          {import.meta.env.VITE_DEMO_MODE === 'true' && (
            <aside
              aria-labelledby="dev-demo-heading"
              className="lg:col-span-5 rounded-lg border border-amber-200 bg-amber-50/60 p-6"
            >
              <h2 id="dev-demo-heading" className="text-base font-semibold text-slate-900">
                Development Demo Mode
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Enabled locally via <code className="font-mono">VITE_DEMO_MODE=true</code>. Never
                enable this flag in production builds.
              </p>
              <ul className="mt-4 divide-y divide-slate-200 border-t border-slate-200">
                {demoAccounts.map((acct) => (
                  <li key={acct.email} className="py-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-slate-800 truncate">{acct.email}</span>
                      <span className="font-medium text-slate-600 whitespace-nowrap">
                        {acct.role}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            </aside>
          )}
        </div>
      </div>
    </div>
  );
}
