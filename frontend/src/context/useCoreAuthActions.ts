import { useCallback, type Dispatch, type RefObject, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { normalizeUserSummary } from '../lib/authDomain';
import type {
  ActingSessionState,
  AuditLogEntry,
  AuthSessionResponse,
  LoginResponse,
  MfaEnrollResponse,
  SessionTenantSummary,
  UserSummary,
} from '../types/api';
import type { DemoRuntimeConfig, PendingMfaChallenge } from './authContextTypes';

export interface CoreAuthHookArgs {
  apiClient: KavachApiClient;
  user: UserSummary | null;
  users: UserSummary[];
  pendingMfa: PendingMfaChallenge | null;
  failedAttempts: Record<string, number>;
  usedRecoveryCodes: string[];
  demoConfigRef: RefObject<DemoRuntimeConfig | null>;
  setUser: Dispatch<SetStateAction<UserSummary | null>>;
  setTenant: Dispatch<SetStateAction<SessionTenantSummary | null>>;
  setAccessToken: Dispatch<SetStateAction<string | null>>;
  setPendingMfa: Dispatch<SetStateAction<PendingMfaChallenge | null>>;
  setActingSession: Dispatch<SetStateAction<ActingSessionState | null>>;
  setUsers: Dispatch<SetStateAction<UserSummary[]>>;
  setFailedAttempts: Dispatch<SetStateAction<Record<string, number>>>;
  setUsedRecoveryCodes: Dispatch<SetStateAction<string[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useCoreAuthActions(args: CoreAuthHookArgs) {
  const {
    apiClient,
    user,
    users,
    pendingMfa,
    failedAttempts,
    usedRecoveryCodes,
    demoConfigRef,
    setUser,
    setTenant,
    setAccessToken,
    setPendingMfa,
    setActingSession,
    setUsers,
    setFailedAttempts,
    setUsedRecoveryCodes,
    appendAudit,
  } = args;

  const login = useCallback(
    async (email: string, password: string): Promise<{ mfaRequired: boolean }> => {
      const normalized = email.trim().toLowerCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const parsed = await apiClient.requestJson<LoginResponse>('/api/v1/auth/login', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
          json: { email: normalized, password, client_type: 'web' },
        });
        if (parsed.mfa_required && parsed.mfa_challenge_token) {
          setPendingMfa({
            email: normalized,
            challengeToken: parsed.mfa_challenge_token,
            expiresIn: parsed.expires_in,
          });
          return { mfaRequired: true };
        }
        apiClient.setAccessToken(parsed.access_token);
        setAccessToken(parsed.access_token);
        setUser(parsed.user ? normalizeUserSummary(parsed.user) : null);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((res) => {
            const session = res as AuthSessionResponse;
            setUser(normalizeUserSummary(session.user));
            setTenant(session.tenant);
          })
          .catch(() => undefined);
        return { mfaRequired: false };
      }

      const demoCfg = demoConfigRef.current;
      const orgId = demoCfg?.orgId ?? 'demo-org';
      const target = users.find((u) => u.email === normalized);
      const currentFails = failedAttempts[normalized] ?? 0;

      if (currentFails >= 5) {
        appendAudit({
          organization_id: target?.organization_id ?? orgId,
          actor_user_id: target?.id ?? null,
          actor_email: normalized,
          action: 'auth.login.locked',
          target_type: 'user',
          target_id: target?.id ?? null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { retry_after_seconds: 900 },
        });
        throw new Error('Account is temporarily locked due to repeated failed login attempts.');
      }

      if (!target || !target.is_active || password.length < 8) {
        const nextFails = currentFails + 1;
        setFailedAttempts((prev) => ({ ...prev, [normalized]: nextFails }));
        appendAudit({
          organization_id: target?.organization_id ?? orgId,
          actor_user_id: target?.id ?? null,
          actor_email: normalized,
          action: nextFails >= 5 ? 'auth.login.locked' : 'auth.login.failed',
          target_type: 'user',
          target_id: target?.id ?? null,
          ip_address: '127.0.0.1',
          outcome: 'failure',
          details: { failed_attempts: nextFails },
        });
        if (nextFails >= 5) {
          throw new Error('Account is temporarily locked due to repeated failed login attempts.');
        }
        throw new Error('Invalid email or password.');
      }

      setFailedAttempts((prev) => ({ ...prev, [normalized]: 0 }));

      if (target.mfa_enabled) {
        appendAudit({
          organization_id: target.organization_id,
          actor_user_id: target.id,
          actor_email: target.email,
          action: 'auth.mfa.challenged',
          target_type: 'user',
          target_id: target.id,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: {},
        });
        setPendingMfa({
          email: target.email,
          challengeToken: `mfa.challenge.${target.id}`,
          expiresIn: 300,
          demoHintCode: demoCfg?.totpCode,
        });
        return { mfaRequired: true };
      }

      const now = new Date().toISOString();
      const updatedUser: UserSummary = { ...target, last_login_at: now };
      setUsers((prev) => prev.map((u) => (u.id === target.id ? updatedUser : u)));
      setAccessToken(`demo.jwt.${target.role}.${String(Date.now())}`);
      setUser(updatedUser);
      setPendingMfa(null);
      appendAudit({
        organization_id: target.organization_id,
        actor_user_id: target.id,
        actor_email: target.email,
        action: 'auth.login.succeeded',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { mfa_verified: false },
      });
      return { mfaRequired: false };
    },
    [
      apiClient,
      appendAudit,
      demoConfigRef,
      failedAttempts,
      setAccessToken,
      setFailedAttempts,
      setPendingMfa,
      setTenant,
      setUser,
      setUsers,
      users,
    ],
  );

  const verifyMfa = useCallback(
    async (code: string): Promise<void> => {
      if (!pendingMfa) throw new Error('No active MFA challenge.');
      const cleaned = code.trim().toUpperCase();

      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const parsed = await apiClient.requestJson<LoginResponse>('/api/v1/auth/mfa/verify', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
          json: {
            mfa_challenge_token: pendingMfa.challengeToken,
            code: cleaned,
            client_type: 'web',
          },
        });
        apiClient.setAccessToken(parsed.access_token);
        setAccessToken(parsed.access_token);
        setUser(parsed.user ? normalizeUserSummary(parsed.user) : null);
        setPendingMfa(null);
        void apiClient
          .fetchSession()
          .then((res) => {
            const session = res as AuthSessionResponse;
            setUser(normalizeUserSummary(session.user));
            setTenant(session.tenant);
          })
          .catch(() => undefined);
        return;
      }

      const target = users.find((u) => u.email === pendingMfa.email);
      const demoCfg = demoConfigRef.current;
      if (!target || !demoCfg) {
        throw new Error('MFA verification could not be completed.');
      }

      const isTotp = cleaned === demoCfg.totpCode;
      const isRecovery =
        demoCfg.recoveryCodes.includes(cleaned) && !usedRecoveryCodes.includes(cleaned);

      if (!isTotp && !isRecovery) {
        appendAudit({
          organization_id: target.organization_id,
          actor_user_id: target.id,
          actor_email: target.email,
          action: 'auth.mfa.failed',
          target_type: 'user',
          target_id: target.id,
          ip_address: '127.0.0.1',
          outcome: 'failure',
          details: {},
        });
        throw new Error('Invalid MFA verification code.');
      }

      if (isRecovery) {
        setUsedRecoveryCodes((prev) => [...prev, cleaned]);
      }

      const updatedUser: UserSummary = { ...target, last_login_at: new Date().toISOString() };
      setUsers((prev) => prev.map((u) => (u.id === target.id ? updatedUser : u)));
      setAccessToken(`demo.jwt.mfa.${target.role}.${String(Date.now())}`);
      setUser(updatedUser);
      setPendingMfa(null);
      appendAudit({
        organization_id: target.organization_id,
        actor_user_id: target.id,
        actor_email: target.email,
        action: 'auth.login.succeeded',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { mfa_method: isRecovery ? 'recovery_code' : 'totp' },
      });
    },
    [
      apiClient,
      appendAudit,
      demoConfigRef,
      pendingMfa,
      setAccessToken,
      setPendingMfa,
      setTenant,
      setUsedRecoveryCodes,
      setUser,
      setUsers,
      usedRecoveryCodes,
      users,
    ],
  );

  const cancelMfa = useCallback(() => {
    setPendingMfa(null);
  }, [setPendingMfa]);

  const logout = useCallback(async () => {
    const current = user;
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      await apiClient
        .request('/api/v1/auth/logout', {
          method: 'POST',
          credentials: 'include',
          skipAuthRefresh: true,
        })
        .catch(() => undefined);
      apiClient.clearSession();
    } else if (current) {
      appendAudit({
        organization_id: current.organization_id,
        actor_user_id: current.id,
        actor_email: current.email,
        action: 'auth.logout',
        target_type: 'session',
        target_id: current.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {},
      });
    }
    apiClient.clearActingContext();
    setActingSession(null);
    setAccessToken(null);
    setUser(null);
    setTenant(null);
    setPendingMfa(null);
  }, [
    apiClient,
    appendAudit,
    setAccessToken,
    setActingSession,
    setPendingMfa,
    setTenant,
    setUser,
    user,
  ]);

  const refreshAccessToken = useCallback(async () => {
    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      const parsed = await apiClient.refreshSession();
      setAccessToken(parsed.access_token);
      if (parsed.user) {
        setUser(normalizeUserSummary(parsed.user as UserSummary));
      }
      return;
    }
    if (user) {
      setAccessToken(`demo.jwt.rotated.${user.role}.${String(Date.now())}`);
    }
  }, [apiClient, setAccessToken, setUser, user]);

  const enrollMfa = useCallback(async (): Promise<MfaEnrollResponse> => {
    if (!user) throw new Error('Authentication required.');

    if (import.meta.env.VITE_DEMO_MODE !== 'true') {
      return apiClient.requestJson<MfaEnrollResponse>('/api/v1/auth/mfa/enroll', {
        method: 'POST',
        credentials: 'include',
      });
    }

    const secret = 'JBSWY3DPEHPK3PXP';
    appendAudit({
      organization_id: user.organization_id,
      actor_user_id: user.id,
      actor_email: user.email,
      action: 'auth.mfa.enrollment_started',
      target_type: 'user',
      target_id: user.id,
      ip_address: '127.0.0.1',
      outcome: 'success',
      details: {},
    });
    return {
      secret,
      provisioning_uri: `otpauth://totp/Kavach:${encodeURIComponent(user.email)}?secret=${secret}&issuer=Kavach`,
      recovery_codes: [...(demoConfigRef.current?.recoveryCodes ?? [])],
    };
  }, [apiClient, appendAudit, demoConfigRef, user]);

  return {
    login,
    verifyMfa,
    cancelMfa,
    logout,
    refreshAccessToken,
    enrollMfa,
  };
}
