import { useEffect, useRef, type ReactNode } from 'react';
import { ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getDefaultRouteForRole, isRoleAllowedOnRoute, ROUTE_POLICIES } from '../lib/authDomain';
import type { AppRouteId } from '../types/api';
import { LoginPage } from './LoginPage';
import { MfaVerifyStep } from './MfaVerifyStep';

interface ProtectedRouteProps {
  routeId: AppRouteId;
  onNavigateFallback: (targetRoute: AppRouteId) => void;
  children: ReactNode;
}

export function ProtectedRoute({ routeId, onNavigateFallback, children }: ProtectedRouteProps) {
  const { user, actingSession, isAuthenticated, pendingMfa, recordPermissionDenial } = useAuth();
  const loggedDenialKeyRef = useRef<string | null>(null);

  const policy = ROUTE_POLICIES.find((p) => p.id === routeId);
  const isPlatformAdmin = Boolean(user?.is_platform_admin);
  const allowed = Boolean(user && isRoleAllowedOnRoute(user.role, routeId, isPlatformAdmin));

  useEffect(() => {
    if (!isAuthenticated || !user || allowed) {
      loggedDenialKeyRef.current = null;
      return;
    }
    const key = `${user.id}:${user.role}:${routeId}`;
    if (loggedDenialKeyRef.current !== key) {
      loggedDenialKeyRef.current = key;
      recordPermissionDenial(routeId, policy?.allowedRoles ?? []);
    }
  }, [allowed, isAuthenticated, policy?.allowedRoles, recordPermissionDenial, routeId, user]);

  if (!isAuthenticated || !user) {
    return pendingMfa ? <MfaVerifyStep /> : <LoginPage />;
  }

  if (!allowed) {
    const fallback = getDefaultRouteForRole(user.role, isPlatformAdmin);
    return (
      <section
        role="alert"
        aria-labelledby="access-denied-heading"
        className="rounded-lg border border-slate-200 bg-white p-8"
      >
        <div className="flex items-start gap-4">
          <ShieldAlert className="h-6 w-6 text-red-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0">
            <h1 id="access-denied-heading" className="text-lg font-bold text-slate-900">
              403 · Access Restricted
            </h1>
            <p className="mt-1.5 text-sm text-slate-600">
              Your active role (
              <span className="font-mono font-medium text-slate-900">{user.role}</span>) does not
              have permission to view{' '}
              <span className="font-medium text-slate-900">{policy?.label ?? routeId}</span>. This
              authorization denial has been recorded in the append-only audit log.
            </p>
            <div className="mt-5">
              <button
                type="button"
                onClick={() => {
                  onNavigateFallback(fallback);
                }}
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
              >
                Return to Permitted View
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }

  if (
    isPlatformAdmin &&
    !actingSession &&
    routeId !== 'platform-console' &&
    routeId !== 'mfa-security'
  ) {
    return (
      <section
        aria-labelledby="acting-required-heading"
        className="rounded-lg border border-slate-200 bg-white p-8"
      >
        <div className="flex items-start gap-4">
          <ShieldAlert className="h-6 w-6 text-amber-700 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0">
            <h1 id="acting-required-heading" className="text-lg font-bold text-slate-900">
              Select a tenant to view workspace data
            </h1>
            <p className="mt-1.5 text-sm text-slate-600">
              Platform administrators operate with zero implicit tenant data access. Choose{' '}
              <span className="font-medium text-slate-900">Open as tenant</span> in Platform Console
              to enter a 30-minute scoped acting session for{' '}
              <span className="font-medium text-slate-900">{policy?.label ?? routeId}</span>.
            </p>
            <div className="mt-5">
              <button
                type="button"
                onClick={() => {
                  onNavigateFallback('platform-console');
                }}
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
              >
                Open Platform Console
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }

  return <>{children}</>;
}
