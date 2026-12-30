import { useCallback, useMemo, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { validateSlackWebhookClient } from '../lib/findingDomain';
import type {
  AuditLogEntry,
  DemoFindingWorkflowStateSeed,
  FindingActivity,
  FindingException,
  FindingListItem,
  InAppNotification,
  InAppNotificationListResponse,
  NotificationPreferences,
  NotificationPreferencesUpdate,
  RemediationSweepSummary,
  TenantNotificationChannel,
  TenantNotificationChannelUpdate,
  UserSummary,
} from '../types/api';

export interface NotificationHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  inAppNotifications: InAppNotification[];
  notificationChannel: TenantNotificationChannel;
  liveNotificationPreferences: NotificationPreferences | null;
  demoNotificationPrefsByUser: Record<string, NotificationPreferences>;
  demoFindingsItems: FindingListItem[];
  demoFindingExceptions: FindingException[];
  setInAppNotifications: Dispatch<SetStateAction<InAppNotification[]>>;
  setNotificationChannel: Dispatch<SetStateAction<TenantNotificationChannel>>;
  setLiveNotificationPreferences: Dispatch<SetStateAction<NotificationPreferences | null>>;
  setDemoNotificationPrefsByUser: Dispatch<SetStateAction<Record<string, NotificationPreferences>>>;
  setDemoFindingExceptions: Dispatch<SetStateAction<FindingException[]>>;
  setDemoWorkflowOverrides: Dispatch<SetStateAction<Record<string, DemoFindingWorkflowStateSeed>>>;
  setDemoFindingActivities: Dispatch<SetStateAction<FindingActivity[]>>;
  refreshFindings: () => Promise<void>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

function defaultPrefsForUser(user: UserSummary): NotificationPreferences {
  return {
    id: `np-${user.id}`,
    tenant_id: user.organization_id,
    user_id: user.id,
    push_enabled: true,
    email_enabled: true,
    slack_enabled: false,
    slack_handle: null,
    slack_dm_enabled: false,
    critical_findings_enabled: true,
    high_findings_enabled: true,
    scan_completed_enabled: true,
    remediation_assigned_enabled: true,
    digest_frequency: 'realtime',
    quiet_hours_start: null,
    quiet_hours_end: null,
    timezone: 'UTC',
    updated_at: new Date().toISOString(),
  };
}

export function useNotificationActions(args: NotificationHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    inAppNotifications,
    notificationChannel,
    liveNotificationPreferences,
    demoNotificationPrefsByUser,
    demoFindingsItems,
    demoFindingExceptions,
    setInAppNotifications,
    setNotificationChannel,
    setLiveNotificationPreferences,
    setDemoNotificationPrefsByUser,
    setDemoFindingExceptions,
    setDemoWorkflowOverrides,
    setDemoFindingActivities,
    refreshFindings,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const visibleInAppNotifications = useMemo(() => {
    if (!user) return [];
    if (!isDemoMode) return inAppNotifications;
    return inAppNotifications.filter(
      (n) => !n.user_id || n.user_id === user.id || user.role === 'admin',
    );
  }, [inAppNotifications, isDemoMode, user]);

  const unreadNotificationsCount = useMemo(
    () => visibleInAppNotifications.filter((n) => !n.read_at).length,
    [visibleInAppNotifications],
  );

  const userNotificationPreferences = useMemo<NotificationPreferences | null>(() => {
    if (!user) return null;
    if (!isDemoMode) return liveNotificationPreferences;
    return demoNotificationPrefsByUser[user.id] ?? defaultPrefsForUser(user);
  }, [demoNotificationPrefsByUser, isDemoMode, liveNotificationPreferences, user]);

  const refreshInAppNotifications = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const res = await apiClient.requestJson<InAppNotificationListResponse>(
      '/api/v1/notifications/in-app?limit=50',
    );
    setInAppNotifications(res.items);
  }, [apiBase, apiClient, isDemoMode, setInAppNotifications, user]);

  const markNotificationRead = useCallback(
    async (notificationId: string) => {
      if (!user) return;
      if (!isDemoMode && apiBase) {
        await apiClient.requestJson(
          `/api/v1/notifications/in-app/${encodeURIComponent(notificationId)}/read`,
          {
            method: 'POST',
          },
        );
      }
      const now = new Date().toISOString();
      setInAppNotifications((prev) =>
        prev.map((n) => (n.id === notificationId ? { ...n, read_at: n.read_at ?? now } : n)),
      );
    },
    [apiBase, apiClient, isDemoMode, setInAppNotifications, user],
  );

  const markAllNotificationsRead = useCallback(async () => {
    if (!user) return;
    if (!isDemoMode && apiBase) {
      await apiClient.requestJson('/api/v1/notifications/in-app/read-all', { method: 'POST' });
    }
    const now = new Date().toISOString();
    setInAppNotifications((prev) => prev.map((n) => ({ ...n, read_at: n.read_at ?? now })));
  }, [apiBase, apiClient, isDemoMode, setInAppNotifications, user]);

  const refreshNotificationChannel = useCallback(async () => {
    if (isDemoMode || !apiBase || !user) return;
    const res = await apiClient.requestJson<TenantNotificationChannel>(
      '/api/v1/notifications/channels',
    );
    setNotificationChannel(res);
  }, [apiBase, apiClient, isDemoMode, setNotificationChannel, user]);

  const updateNotificationChannel = useCallback(
    async (payload: TenantNotificationChannelUpdate): Promise<TenantNotificationChannel> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin')
        throw new Error('Only tenant administrators may configure notification channels.');
      if (payload.slack_webhook_url) {
        const slackErr = validateSlackWebhookClient(payload.slack_webhook_url);
        if (slackErr) throw new Error(slackErr);
      }
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<TenantNotificationChannel>(
          '/api/v1/notifications/channels',
          {
            method: 'PUT',
            json: payload,
          },
        );
        setNotificationChannel(updated);
        return updated;
      }
      const updated: TenantNotificationChannel = {
        ...notificationChannel,
        ...payload,
        tenant_id: user.organization_id,
        updated_at: new Date().toISOString(),
      };
      setNotificationChannel(updated);
      return updated;
    },
    [apiBase, apiClient, isDemoMode, notificationChannel, setNotificationChannel, user],
  );

  const testSlackWebhook = useCallback(
    async (
      webhookUrl?: string | null,
    ): Promise<{ ok: boolean; status_code: number | null; detail: string }> => {
      if (!user) throw new Error('Authentication required.');
      if (user.role !== 'admin')
        throw new Error('Only tenant administrators may test Slack webhooks.');
      if (webhookUrl) {
        const err = validateSlackWebhookClient(webhookUrl);
        if (err) throw new Error(err);
      }
      if (!isDemoMode && apiBase) {
        return apiClient.requestJson('/api/v1/notifications/channels/test-slack', {
          method: 'POST',
        });
      }
      return notificationChannel.slack_webhook_configured || webhookUrl
        ? { ok: true, status_code: 200, detail: 'Delivered test Slack alert.' }
        : { ok: false, status_code: null, detail: 'No Slack webhook is currently configured.' };
    },
    [apiBase, apiClient, isDemoMode, notificationChannel.slack_webhook_configured, user],
  );

  const triggerRemediationSweep = useCallback(async (): Promise<RemediationSweepSummary> => {
    if (!user) throw new Error('Authentication required.');
    if (user.role !== 'admin')
      throw new Error('Only tenant administrators may trigger an SLA/exception sweep.');
    if (!isDemoMode && apiBase) {
      const summary = await apiClient.requestJson<RemediationSweepSummary>(
        '/api/v1/findings/sweep-sla-exceptions',
        {
          method: 'POST',
        },
      );
      await Promise.allSettled([refreshFindings(), refreshInAppNotifications()]);
      return summary;
    }
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const expiredMatches = demoFindingExceptions.filter(
      (ex) =>
        ex.status === 'approved' && !ex.expired_reopened_at && Date.parse(ex.expires_at) <= nowMs,
    );
    if (expiredMatches.length > 0) {
      const expiredIds = new Set(expiredMatches.map((e) => e.id));
      setDemoFindingExceptions((prev) =>
        prev.map((e) =>
          expiredIds.has(e.id)
            ? { ...e, status: 'expired', expired_reopened_at: now, updated_at: now }
            : e,
        ),
      );
      const reopenActivities: FindingActivity[] = [];
      const reopenNotifications: InAppNotification[] = [];
      setDemoWorkflowOverrides((prev) => {
        const next = { ...prev };
        for (const ex of expiredMatches) {
          const cur = demoFindingsItems.find((f) => f.id === ex.finding_id);
          if (cur) {
            next[ex.finding_id] = {
              finding_id: ex.finding_id,
              status: 'reopened',
              assigned_to_user_id: cur.assigned_to_user_id,
              assigned_to_group_id: cur.assigned_to_group_id,
              assigned_at: cur.assigned_at,
              fixed_at: cur.fixed_at,
              verified_at: null,
              reopened_count: cur.reopened_count + 1,
              reopened_at: now,
              verification_status: 'none',
            };
            reopenActivities.push({
              id: `act-exp-${ex.id}-${Date.now().toString(36)}`,
              tenant_id: user.organization_id,
              finding_id: ex.finding_id,
              actor_user_id: null,
              actor_email: 'system@kavach.local',
              event_type: 'exception_expired_reopened',
              from_status: cur.status,
              to_status: 'reopened',
              summary: `Exception ${ex.exception_type} expired (${ex.expires_at.slice(0, 10)}); automatically reopened.`,
              details: {
                evidence: {
                  exception_id: ex.id,
                  exception_type: ex.exception_type,
                  expires_at: ex.expires_at,
                  expired_reopened_at: now,
                  previous_status: cur.status,
                },
              },
              created_at: now,
            });
            reopenNotifications.push({
              id: `notif-exp-${ex.id}-${Date.now().toString(36)}`,
              tenant_id: user.organization_id,
              user_id: cur.assigned_to_user_id,
              finding_id: cur.id,
              event_type: 'exception_expired',
              title: `Exception expired: ${cur.cve_id ?? cur.external_id}`,
              body: `${cur.title} on ${cur.asset_name} automatically reopened after exception expiry.`,
              severity: cur.severity,
              details: { exception_id: ex.id, asset_name: cur.asset_name },
              read_at: null,
              created_at: now,
            });
          }
        }
        return next;
      });
      if (reopenActivities.length > 0) {
        setDemoFindingActivities((prev) => [...reopenActivities, ...prev]);
      }
      if (reopenNotifications.length > 0) {
        setInAppNotifications((prev) => [...reopenNotifications, ...prev]);
      }
    }
    appendAudit({
      organization_id: user.organization_id,
      actor_user_id: user.id,
      actor_email: user.email,
      action: 'remediation.sweep_executed',
      target_type: 'tenant',
      target_id: user.organization_id,
      ip_address: '127.0.0.1',
      outcome: 'success',
      details: { expired_exceptions_reopened: expiredMatches.length },
    });
    return {
      tenants_swept: 1,
      expired_exceptions_reopened: expiredMatches.length,
      sla_approaching_notified: demoFindingsItems.filter((f) => f.sla_status === 'approaching')
        .length,
      sla_breached_notified: demoFindingsItems.filter((f) => f.sla_status === 'overdue').length,
    };
  }, [
    apiBase,
    apiClient,
    appendAudit,
    demoFindingExceptions,
    demoFindingsItems,
    isDemoMode,
    refreshFindings,
    refreshInAppNotifications,
    setDemoFindingActivities,
    setDemoFindingExceptions,
    setDemoWorkflowOverrides,
    setInAppNotifications,
    user,
  ]);

  const refreshUserNotificationPreferences =
    useCallback(async (): Promise<NotificationPreferences | null> => {
      if (!user) return null;
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<NotificationPreferences>(
          '/api/v1/notifications/preferences',
        );
        setLiveNotificationPreferences(res);
        return res;
      }
      return userNotificationPreferences;
    }, [
      apiBase,
      apiClient,
      isDemoMode,
      setLiveNotificationPreferences,
      user,
      userNotificationPreferences,
    ]);

  const updateUserNotificationPreferences = useCallback(
    async (payload: NotificationPreferencesUpdate): Promise<NotificationPreferences> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const updated = await apiClient.requestJson<NotificationPreferences>(
          '/api/v1/notifications/preferences',
          {
            method: 'PATCH',
            json: payload,
          },
        );
        setLiveNotificationPreferences(updated);
        return updated;
      }
      const base = userNotificationPreferences ?? defaultPrefsForUser(user);
      const cleanedHandle =
        payload.slack_handle === undefined
          ? base.slack_handle
          : payload.slack_handle?.trim() || null;
      const updated: NotificationPreferences = {
        ...base,
        ...payload,
        slack_handle: cleanedHandle,
        updated_at: new Date().toISOString(),
      };
      setDemoNotificationPrefsByUser((prev) => ({ ...prev, [user.id]: updated }));
      return updated;
    },
    [
      apiBase,
      apiClient,
      isDemoMode,
      setDemoNotificationPrefsByUser,
      setLiveNotificationPreferences,
      user,
      userNotificationPreferences,
    ],
  );

  return {
    visibleInAppNotifications,
    unreadNotificationsCount,
    userNotificationPreferences,
    refreshInAppNotifications,
    markNotificationRead,
    markAllNotificationsRead,
    refreshNotificationChannel,
    updateNotificationChannel,
    testSlackWebhook,
    triggerRemediationSweep,
    refreshUserNotificationPreferences,
    updateUserNotificationPreferences,
  };
}
