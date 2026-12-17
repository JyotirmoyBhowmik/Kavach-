import { useCallback, type Dispatch, type RefObject, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import type {
  AuditLogEntry,
  ChangePasswordResponse,
  DeviceSessionListResponse,
  Role,
  UserSummary,
} from '../types/api';
import type { DemoRuntimeConfig } from './authContextTypes';

export interface SessionSecurityHookArgs {
  apiClient: KavachApiClient;
  user: UserSummary | null;
  demoConfigRef: RefObject<DemoRuntimeConfig | null>;
  setUser: Dispatch<SetStateAction<UserSummary | null>>;
  setUsers: Dispatch<SetStateAction<UserSummary[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useSessionSecurityActions(args: SessionSecurityHookArgs) {
  const { apiClient, user, demoConfigRef, setUser, setUsers, appendAudit } = args;

  const confirmMfaEnrollment = useCallback(
    async (code: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<{ mfa_enabled: boolean }>('/api/v1/auth/mfa/confirm', {
          method: 'POST',
          credentials: 'include',
          json: { code },
        });
        setUser({ ...user, mfa_enabled: true });
        return;
      }
      const expectedCode = demoConfigRef.current?.totpCode;
      if (!expectedCode || code.trim() !== expectedCode) {
        throw new Error('Invalid 6-digit TOTP verification code.');
      }
      const updated: UserSummary = { ...user, mfa_enabled: true };
      setUser(updated);
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updated : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'auth.mfa.enrolled',
        target_type: 'user',
        target_id: user.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {},
      });
    },
    [apiClient, appendAudit, demoConfigRef, setUser, setUsers, user],
  );

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string): Promise<ChangePasswordResponse> => {
      if (!user) throw new Error('Authentication required.');
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<ChangePasswordResponse>('/api/v1/auth/change-password', {
          method: 'POST',
          credentials: 'include',
          json: { current_password: currentPassword, new_password: newPassword },
        });
      }
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'auth.password.changed',
        target_type: 'user',
        target_id: user.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: {},
      });
      return { must_change_password: false };
    },
    [apiClient, appendAudit, user],
  );

  const listSessions = useCallback(
    async (activeOnly = true): Promise<DeviceSessionListResponse> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<DeviceSessionListResponse>(
          `/api/v1/sessions?active_only=${activeOnly ? 'true' : 'false'}&limit=50`,
        );
      }
      return { items: [], total: 0, limit: 50, next_cursor: null, has_more: false };
    },
    [apiClient],
  );

  const revokeSession = useCallback(
    async (sessionId: string): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson(`/api/v1/sessions/${encodeURIComponent(sessionId)}`, {
          method: 'DELETE',
        });
      }
    },
    [apiClient],
  );

  const revokeOtherSessions = useCallback(
    async (keepSessionId?: string | null): Promise<{ revoked_count: number }> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<{ revoked_count: number }>('/api/v1/sessions/revoke-others', {
          method: 'POST',
          json: keepSessionId ? { keep_session_id: keepSessionId } : {},
        });
      }
      return { revoked_count: 0 };
    },
    [apiClient],
  );

  const recordPermissionDenial = useCallback(
    (routeId: string, requiredRoles: readonly Role[]) => {
      if (!user) return;
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'permission.denied',
        target_type: 'route',
        target_id: routeId,
        ip_address: '127.0.0.1',
        outcome: 'denied',
        details: { caller_role: user.role, required_roles: requiredRoles },
      });
    },
    [appendAudit, user],
  );

  return {
    confirmMfaEnrollment,
    changePassword,
    listSessions,
    revokeSession,
    revokeOtherSessions,
    recordPermissionDenial,
  };
}
