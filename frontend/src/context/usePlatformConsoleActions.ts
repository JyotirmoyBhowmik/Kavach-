import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import {
  acknowledgePlatformAlert,
  createTenantFirstAdmin,
  exitPlatformActingSession,
  getPlatformTenantHealth,
  listPlatformAlerts,
  listPlatformAuditLogs,
  listPlatformTenantInvites,
  listPlatformTenants,
  onboardPlatformTenant,
  reactivatePlatformTenant,
  resendPlatformTenantInvite,
  restorePlatformTenant,
  softDeletePlatformTenant,
  startPlatformActingSession,
  suspendPlatformTenant,
  updatePlatformTenant,
} from '../api/platformApi';
import type { KavachApiClient } from '../api/client';
import {
  buildDemoActingStartState,
  buildDemoOnboardState,
  buildDemoReactivateState,
  buildDemoRestoreState,
  buildDemoSoftDeleteState,
  buildDemoSuspendState,
  buildDemoTenantHealth,
  buildDemoTenantUpdateState,
} from '../lib/platformDemoActions';
import type {
  ActAsStartInput,
  ActingSessionState,
  PlatformAlertEntry,
  PlatformAuditLogEntry,
  PlatformTenantCounts,
  PlatformTenantHealth,
  TenantFirstAdminInput,
  TenantInviteResponse,
  TenantOnboardInput,
  TenantOnboardResult,
  TenantSoftDeleteResult,
  TenantUpdateInput,
  UserSummary,
} from '../types/api';

export interface PlatformConsoleHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  actingSession: ActingSessionState | null;
  platformTenants: PlatformTenantCounts[];
  platformAuditLogs: PlatformAuditLogEntry[];
  platformAlerts: PlatformAlertEntry[];
  setActingSession: Dispatch<SetStateAction<ActingSessionState | null>>;
  setPlatformTenants: Dispatch<SetStateAction<PlatformTenantCounts[]>>;
  setPlatformAuditLogs: Dispatch<SetStateAction<PlatformAuditLogEntry[]>>;
  setPlatformAlerts: Dispatch<SetStateAction<PlatformAlertEntry[]>>;
}

export function usePlatformConsoleActions(args: PlatformConsoleHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    actingSession,
    platformTenants,
    platformAuditLogs,
    platformAlerts,
    setActingSession,
    setPlatformTenants,
    setPlatformAuditLogs,
    setPlatformAlerts,
  } = args;

  const isDemo = import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase;
  const stateRef = useRef({ platformTenants, platformAuditLogs, platformAlerts });
  stateRef.current = { platformTenants, platformAuditLogs, platformAlerts };

  const refreshPlatformTenants = useCallback(async (): Promise<PlatformTenantCounts[]> => {
    if (!user?.is_platform_admin) {
      throw new Error('Platform administrator privileges required.');
    }
    if (isDemo) {
      return stateRef.current.platformTenants;
    }
    const resp = await listPlatformTenants(apiClient);
    setPlatformTenants(resp.items);
    return resp.items;
  }, [apiClient, isDemo, setPlatformTenants, user]);

  const onboardTenant = useCallback(
    async (input: TenantOnboardInput): Promise<TenantOnboardResult> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        const { createdTenant, auditEntry, onboardResult } = buildDemoOnboardState(input, user);
        setPlatformTenants((prev) => [createdTenant, ...prev]);
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return onboardResult;
      }

      const result = await onboardPlatformTenant(apiClient, input);
      await refreshPlatformTenants();
      return result;
    },
    [apiClient, isDemo, refreshPlatformTenants, setPlatformAuditLogs, setPlatformTenants, user],
  );

  const suspendTenant = useCallback(
    async (tenantId: string, reason: string): Promise<PlatformTenantCounts> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        const existing = platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        const { updated, alert, auditEntry } = buildDemoSuspendState(
          existing,
          reason,
          user,
          actingSession?.acting_session_id ?? null,
        );
        setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
        setPlatformAlerts((prev) => [alert, ...prev]);
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return updated;
      }

      const updated = await suspendPlatformTenant(apiClient, tenantId, reason);
      setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
      return updated;
    },
    [
      actingSession?.acting_session_id,
      apiClient,
      isDemo,
      platformTenants,
      setPlatformAlerts,
      setPlatformAuditLogs,
      setPlatformTenants,
      user,
    ],
  );

  const reactivateTenant = useCallback(
    async (tenantId: string, reason?: string): Promise<PlatformTenantCounts> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        const existing = platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        const { updated, auditEntry } = buildDemoReactivateState(
          existing,
          reason,
          user,
          actingSession?.acting_session_id ?? null,
        );
        setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return updated;
      }

      const updated = await reactivatePlatformTenant(apiClient, tenantId, reason);
      setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
      return updated;
    },
    [
      actingSession?.acting_session_id,
      apiClient,
      isDemo,
      platformTenants,
      setPlatformAuditLogs,
      setPlatformTenants,
      user,
    ],
  );

  const startActingAsTenant = useCallback(
    async (input: ActAsStartInput): Promise<ActingSessionState> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        const target = platformTenants.find((t) => t.id === input.tenant_id);
        if (!target) throw new Error('Target tenant not found.');
        const { sessionState, alert, auditEntry } = buildDemoActingStartState(target, input, user);
        apiClient.setActingContext({
          actingToken: sessionState.acting_token,
          targetTenantId: sessionState.target_tenant_id,
        });
        setActingSession(sessionState);
        setPlatformAlerts((prev) => [alert, ...prev]);
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return sessionState;
      }

      const sessionState = await startPlatformActingSession(apiClient, input);
      apiClient.setActingContext({
        actingToken: sessionState.acting_token,
        targetTenantId: sessionState.target_tenant_id,
      });
      setActingSession(sessionState);
      return sessionState;
    },
    [
      apiClient,
      isDemo,
      platformTenants,
      setActingSession,
      setPlatformAlerts,
      setPlatformAuditLogs,
      user,
    ],
  );

  const exitActingSession = useCallback(async (): Promise<void> => {
    const activeId = actingSession?.acting_session_id;
    const activeTargetId = actingSession?.target_tenant_id ?? null;
    if (!isDemo && activeId) {
      await exitPlatformActingSession(apiClient, activeId).catch(() => undefined);
    } else if (isDemo && actingSession && user) {
      setPlatformAuditLogs((prev) => [
        {
          id: `paud-${Date.now().toString(36)}`,
          actor_user_id: user.id,
          actor_email: user.email,
          target_tenant_id: activeTargetId,
          acting_session_id: actingSession.acting_session_id,
          action: 'platform.act_as.ended',
          target_type: 'acting_session',
          target_id: actingSession.acting_session_id,
          reason: actingSession.reason,
          read_only: actingSession.read_only,
          http_method: 'POST',
          http_path: '/api/v1/platform/act-as/exit',
          request_id: null,
          ip_address: '127.0.0.1',
          outcome: 'success',
          details: {},
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
    }
    apiClient.clearActingContext();
    setActingSession(null);
  }, [actingSession, apiClient, isDemo, setActingSession, setPlatformAuditLogs, user]);

  const refreshPlatformAuditLogs = useCallback(
    async (params?: {
      targetTenantId?: string;
      action?: string;
    }): Promise<PlatformAuditLogEntry[]> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        return stateRef.current.platformAuditLogs;
      }
      const resp = await listPlatformAuditLogs(apiClient, params);
      setPlatformAuditLogs(resp.items);
      return resp.items;
    },
    [apiClient, isDemo, setPlatformAuditLogs, user],
  );

  const refreshPlatformAlerts = useCallback(async (): Promise<PlatformAlertEntry[]> => {
    if (!user?.is_platform_admin) {
      throw new Error('Platform administrator privileges required.');
    }
    if (isDemo) {
      return stateRef.current.platformAlerts;
    }
    const resp = await listPlatformAlerts(apiClient);
    setPlatformAlerts(resp.items);
    return resp.items;
  }, [apiClient, isDemo, setPlatformAlerts, user]);

  const acknowledgeAlert = useCallback(
    async (alertId: string): Promise<void> => {
      if (!user?.is_platform_admin) {
        throw new Error('Platform administrator privileges required.');
      }
      if (isDemo) {
        const now = new Date().toISOString();
        setPlatformAlerts((prev) =>
          prev.map((a) =>
            a.id === alertId ? { ...a, acknowledged_at: now, acknowledged_by_user_id: user.id } : a,
          ),
        );
        return;
      }
      const res = await acknowledgePlatformAlert(apiClient, alertId);
      setPlatformAlerts((prev) =>
        prev.map((a) =>
          a.id === alertId
            ? {
                ...a,
                acknowledged_at: res.acknowledged_at,
                acknowledged_by_user_id: res.acknowledged_by_user_id,
              }
            : a,
        ),
      );
    },
    [apiClient, isDemo, setPlatformAlerts, user],
  );

  const updateTenant = useCallback(
    async (tenantId: string, payload: TenantUpdateInput): Promise<PlatformTenantCounts> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) {
        const existing = platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        const { updated, auditEntry } = buildDemoTenantUpdateState(existing, payload, user);
        setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return updated;
      }
      const res = await updatePlatformTenant(apiClient, tenantId, payload);
      const list = await refreshPlatformTenants();
      return (
        list.find((t) => t.id === tenantId) ?? {
          id: res.id,
          name: res.name,
          slug: res.slug,
          is_active: res.is_active,
          status: res.status ?? 'active',
          suspended_at: res.suspended_at ?? null,
          suspended_reason: res.suspended_reason ?? null,
          deleted_at: res.deleted_at ?? null,
          purge_after: res.purge_after ?? null,
          user_count: 0,
          asset_count: 0,
          agent_count: 0,
          open_finding_count: 0,
          created_at: res.created_at,
          updated_at: res.updated_at,
        }
      );
    },
    [
      apiClient,
      isDemo,
      platformTenants,
      refreshPlatformTenants,
      setPlatformAuditLogs,
      setPlatformTenants,
      user,
    ],
  );

  const softDeleteTenant = useCallback(
    async (tenantId: string, reason: string): Promise<TenantSoftDeleteResult> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) {
        const existing = platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        const { updated, result, auditEntry } = buildDemoSoftDeleteState(existing, reason, user);
        setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return result;
      }
      const res = await softDeletePlatformTenant(apiClient, tenantId, reason);
      await refreshPlatformTenants();
      return res;
    },
    [
      apiClient,
      isDemo,
      platformTenants,
      refreshPlatformTenants,
      setPlatformAuditLogs,
      setPlatformTenants,
      user,
    ],
  );

  const restoreTenant = useCallback(
    async (tenantId: string, reason?: string): Promise<PlatformTenantCounts> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) {
        const existing = platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        const { updated, auditEntry } = buildDemoRestoreState(existing, reason, user);
        setPlatformTenants((prev) => prev.map((t) => (t.id === tenantId ? updated : t)));
        setPlatformAuditLogs((prev) => [auditEntry, ...prev]);
        return updated;
      }
      const res = await restorePlatformTenant(apiClient, tenantId, reason);
      const list = await refreshPlatformTenants();
      const found = list.find((t) => t.id === tenantId);
      if (found) return found;
      return {
        id: res.id,
        name: res.name,
        slug: res.slug,
        is_active: res.is_active,
        status: res.status ?? 'active',
        suspended_at: null,
        suspended_reason: null,
        deleted_at: null,
        purge_after: null,
        user_count: 0,
        asset_count: 0,
        agent_count: 0,
        open_finding_count: 0,
        created_at: res.created_at,
        updated_at: res.updated_at,
      };
    },
    [
      apiClient,
      isDemo,
      platformTenants,
      refreshPlatformTenants,
      setPlatformAuditLogs,
      setPlatformTenants,
      user,
    ],
  );

  const fetchTenantHealth = useCallback(
    async (tenantId: string): Promise<PlatformTenantHealth> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) {
        const existing = stateRef.current.platformTenants.find((t) => t.id === tenantId);
        if (!existing) throw new Error('Tenant not found.');
        return buildDemoTenantHealth(existing);
      }
      return getPlatformTenantHealth(apiClient, tenantId);
    },
    [apiClient, isDemo, user],
  );

  const createFirstTenantAdmin = useCallback(
    async (tenantId: string, payload: TenantFirstAdminInput): Promise<UserSummary> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) {
        return {
          id: `u-admin-${Date.now().toString(36)}`,
          organization_id: tenantId,
          email: payload.email.trim().toLowerCase(),
          full_name: payload.full_name.trim(),
          role: 'admin',
          team_ids: [],
          mfa_enabled: false,
          must_change_password: payload.must_change_password,
          is_active: true,
          auth_provider: 'local',
          last_login_at: null,
        };
      }
      const created = await createTenantFirstAdmin(apiClient, tenantId, payload);
      await refreshPlatformTenants().catch(() => undefined);
      return created;
    },
    [apiClient, isDemo, refreshPlatformTenants, user],
  );

  const listTenantInvitesForPlatform = useCallback(
    async (tenantId: string): Promise<TenantInviteResponse[]> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) return [];
      const resp = await listPlatformTenantInvites(apiClient, tenantId);
      return resp.items;
    },
    [apiClient, isDemo, user],
  );

  const resendTenantInviteForPlatform = useCallback(
    async (tenantId: string, inviteId: string): Promise<TenantInviteResponse> => {
      if (!user?.is_platform_admin) throw new Error('Platform administrator privileges required.');
      if (isDemo) throw new Error('No pending demo invite to resend.');
      return resendPlatformTenantInvite(apiClient, tenantId, inviteId);
    },
    [apiClient, isDemo, user],
  );

  return {
    refreshPlatformTenants,
    onboardTenant,
    updateTenant,
    softDeleteTenant,
    restoreTenant,
    fetchTenantHealth,
    createFirstTenantAdmin,
    listTenantInvitesForPlatform,
    resendTenantInviteForPlatform,
    suspendTenant,
    reactivateTenant,
    startActingAsTenant,
    exitActingSession,
    refreshPlatformAuditLogs,
    refreshPlatformAlerts,
    acknowledgeAlert,
  };
}
