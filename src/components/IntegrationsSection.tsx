import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  Bell,
  CheckCircle2,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Send,
  ShieldAlert,
  Ticket,
  Trash2,
  Webhook,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  ALLOWED_API_KEY_SCOPES,
  ALLOWED_WEBHOOK_EVENTS,
  API_KEY_SCOPE_LABELS,
  canManageIntegrations,
  DEFAULT_JIRA_INBOUND_MAP,
  DEFAULT_JIRA_OUTBOUND_MAP,
  DEFAULT_SERVICENOW_INBOUND_MAP,
  DEFAULT_SERVICENOW_OUTBOUND_MAP,
  getApiKeyStatusLabel,
  validateApiKeyCreate,
  validateHttpsTargetUrl,
  validateOutboundWebhookCreate,
  validateTicketingForm,
  WEBHOOK_EVENT_LABELS,
} from '../lib/integrationDomain';
import type {
  ApiKeyRole,
  DigestFrequency,
  NotificationPreferencesUpdate,
  OutboundWebhookCreatedResult,
  TenantNotificationChannelUpdate,
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
} from '../types/api';

type IntegrationsTab = 'ticketing' | 'notifications' | 'api-keys' | 'webhooks';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function buildProviderDraft(
  provider: TicketingProvider,
  existing?: TicketingIntegration,
): TicketingIntegrationUpsert {
  if (existing) {
    return {
      name: existing.name,
      base_url: existing.base_url,
      project_or_table: existing.project_or_table,
      default_issue_type: existing.default_issue_type,
      is_enabled: existing.is_enabled,
      two_way_sync_enabled: existing.two_way_sync_enabled,
      auth_email_or_username: existing.auth_email_or_username ?? '',
      api_token_or_password: '',
      clear_api_token: false,
      webhook_secret: '',
      rotate_webhook_secret: false,
      inbound_status_map: existing.inbound_status_map,
      outbound_status_map: existing.outbound_status_map,
    };
  }
  return provider === 'jira'
    ? {
        name: 'Jira Cloud Security',
        base_url: 'https://your-org.atlassian.net',
        project_or_table: 'SEC',
        default_issue_type: 'Security Bug',
        is_enabled: true,
        two_way_sync_enabled: true,
        auth_email_or_username: '',
        api_token_or_password: '',
        clear_api_token: false,
        webhook_secret: '',
        rotate_webhook_secret: false,
        inbound_status_map: { ...DEFAULT_JIRA_INBOUND_MAP },
        outbound_status_map: { ...DEFAULT_JIRA_OUTBOUND_MAP },
      }
    : {
        name: 'ServiceNow SecOps',
        base_url: 'https://your-instance.service-now.com',
        project_or_table: 'incident',
        default_issue_type: 'Security Vulnerability',
        is_enabled: true,
        two_way_sync_enabled: true,
        auth_email_or_username: '',
        api_token_or_password: '',
        clear_api_token: false,
        webhook_secret: '',
        rotate_webhook_secret: false,
        inbound_status_map: { ...DEFAULT_SERVICENOW_INBOUND_MAP },
        outbound_status_map: { ...DEFAULT_SERVICENOW_OUTBOUND_MAP },
      };
}

export function IntegrationsSection() {
  const {
    user,
    authMode,
    ticketingIntegrations,
    apiKeys,
    outboundWebhooks,
    webhookDeliveries,
    notificationChannel,
    userNotificationPreferences,
    refreshIntegrations,
    refreshNotificationChannel,
    refreshUserNotificationPreferences,
    updateNotificationChannel,
    testSlackWebhook,
    updateUserNotificationPreferences,
    upsertTicketingIntegration,
    deleteTicketingIntegration,
    createApiKey,
    revokeApiKey,
    createOutboundWebhook,
    updateOutboundWebhook,
    deleteOutboundWebhook,
    listWebhookDeliveries,
    testOutboundWebhook,
    retryWebhookDelivery,
  } = useAuth();

  const canManage = user ? canManageIntegrations(user.role) : false;

  const [activeTab, setActiveTab] = useState<IntegrationsTab>('ticketing');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);

  // Ticketing State
  const existingJira = ticketingIntegrations.find((item) => item.provider === 'jira');
  const existingServiceNow = ticketingIntegrations.find((item) => item.provider === 'servicenow');
  const [jiraDraft, setJiraDraft] = useState<TicketingIntegrationUpsert>(() =>
    buildProviderDraft('jira', existingJira),
  );
  const [snDraft, setSnDraft] = useState<TicketingIntegrationUpsert>(() =>
    buildProviderDraft('servicenow', existingServiceNow),
  );
  const [revealedWebhookSecret, setRevealedWebhookSecret] = useState<{
    provider: TicketingProvider;
    secret: string;
  } | null>(null);

  // API Key State
  const [keyName, setKeyName] = useState('');
  const [keyDescription, setKeyDescription] = useState('');
  const [keyRole, setKeyRole] = useState<ApiKeyRole>('analyst');
  const [keyExpiresDays, setKeyExpiresDays] = useState<string>('90');
  const [keyScopes, setKeyScopes] = useState<string[]>(['findings:read', 'scans:write']);
  const [createdKeySecret, setCreatedKeySecret] = useState<{
    name: string;
    plaintext: string;
  } | null>(null);

  // Outbound Webhook State
  const [hookName, setHookName] = useState('');
  const [hookUrl, setHookUrl] = useState('');
  const [hookEvents, setHookEvents] = useState<string[]>([
    'finding.created',
    'finding.status_changed',
    'finding.sla_breached',
  ]);
  const [hookRetries, setHookRetries] = useState(5);
  const [hookTimeout, setHookTimeout] = useState(10);
  const [revealedHookSecret, setRevealedHookSecret] = useState<{
    name: string;
    secret: string;
  } | null>(null);
  const [selectedWebhookId, setSelectedWebhookId] = useState<string | null>(null);

  // Tenant Slack & Email Channel State
  const [channelDraft, setChannelDraft] = useState<TenantNotificationChannelUpdate>(() => ({
    in_app_enabled: notificationChannel.in_app_enabled,
    email_enabled: notificationChannel.email_enabled,
    slack_enabled: notificationChannel.slack_enabled,
    slack_webhook_url: '',
    clear_slack_webhook: false,
    slack_channel_label: notificationChannel.slack_channel_label ?? '',
    notify_on_assignment: notificationChannel.notify_on_assignment,
    notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
    notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
    notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
  }));

  // Per-User Slack & Email Preferences State
  const [prefsDraft, setPrefsDraft] = useState<NotificationPreferencesUpdate>(() => ({
    email_enabled: userNotificationPreferences?.email_enabled ?? true,
    slack_enabled: userNotificationPreferences?.slack_enabled ?? false,
    slack_handle: userNotificationPreferences?.slack_handle ?? '',
    slack_dm_enabled: userNotificationPreferences?.slack_dm_enabled ?? false,
    critical_findings_enabled: userNotificationPreferences?.critical_findings_enabled ?? true,
    high_findings_enabled: userNotificationPreferences?.high_findings_enabled ?? true,
    scan_completed_enabled: userNotificationPreferences?.scan_completed_enabled ?? false,
    remediation_assigned_enabled:
      userNotificationPreferences?.remediation_assigned_enabled ?? true,
    digest_frequency: userNotificationPreferences?.digest_frequency ?? 'realtime',
    quiet_hours_start: userNotificationPreferences?.quiet_hours_start ?? '',
    quiet_hours_end: userNotificationPreferences?.quiet_hours_end ?? '',
    timezone: userNotificationPreferences?.timezone ?? 'UTC',
  }));

  useEffect(() => {
    if (authMode === 'live') {
      void refreshIntegrations();
      void refreshNotificationChannel();
      void refreshUserNotificationPreferences();
    }
  }, [
    authMode,
    refreshIntegrations,
    refreshNotificationChannel,
    refreshUserNotificationPreferences,
  ]);

  useEffect(() => {
    setChannelDraft({
      in_app_enabled: notificationChannel.in_app_enabled,
      email_enabled: notificationChannel.email_enabled,
      slack_enabled: notificationChannel.slack_enabled,
      slack_webhook_url: '',
      clear_slack_webhook: false,
      slack_channel_label: notificationChannel.slack_channel_label ?? '',
      notify_on_assignment: notificationChannel.notify_on_assignment,
      notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
      notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
      notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
    });
  }, [notificationChannel]);

  useEffect(() => {
    if (!userNotificationPreferences) return;
    setPrefsDraft({
      email_enabled: userNotificationPreferences.email_enabled,
      slack_enabled: userNotificationPreferences.slack_enabled,
      slack_handle: userNotificationPreferences.slack_handle ?? '',
      slack_dm_enabled: userNotificationPreferences.slack_dm_enabled,
      critical_findings_enabled: userNotificationPreferences.critical_findings_enabled,
      high_findings_enabled: userNotificationPreferences.high_findings_enabled,
      scan_completed_enabled: userNotificationPreferences.scan_completed_enabled,
      remediation_assigned_enabled: userNotificationPreferences.remediation_assigned_enabled,
      digest_frequency: userNotificationPreferences.digest_frequency,
      quiet_hours_start: userNotificationPreferences.quiet_hours_start ?? '',
      quiet_hours_end: userNotificationPreferences.quiet_hours_end ?? '',
      timezone: userNotificationPreferences.timezone,
    });
  }, [userNotificationPreferences]);

  useEffect(() => {
    if (existingJira) {
      setJiraDraft(buildProviderDraft('jira', existingJira));
    }
  }, [existingJira]);

  useEffect(() => {
    if (existingServiceNow) {
      setSnDraft(buildProviderDraft('servicenow', existingServiceNow));
    }
  }, [existingServiceNow]);

  const copyText = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setStatusMessage(`${label} copied to clipboard.`);
    } catch {
      setStatusMessage(`${label} ready for manual copy.`);
    }
  };

  const handleSaveProvider = async (
    provider: TicketingProvider,
    draft: TicketingIntegrationUpsert,
    rotateSecret = false,
  ) => {
    setErrorMessage(null);
    setStatusMessage(null);
    const payload: TicketingIntegrationUpsert = {
      ...draft,
      api_token_or_password: draft.api_token_or_password?.trim() || null,
      auth_email_or_username: draft.auth_email_or_username?.trim() || null,
      webhook_secret: draft.webhook_secret?.trim() || null,
      rotate_webhook_secret: rotateSecret,
    };
    const err = validateTicketingForm(provider, payload);
    if (err) {
      setErrorMessage(err);
      return;
    }
    setIsBusy(true);
    try {
      const saved = await upsertTicketingIntegration(provider, payload);
      if (saved.generated_webhook_secret_once) {
        setRevealedWebhookSecret({
          provider,
          secret: saved.generated_webhook_secret_once,
        });
      }
      setStatusMessage(
        `${provider === 'jira' ? 'Jira' : 'ServiceNow'} configuration saved (credentials encrypted at rest).`,
      );
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to save ticketing integration.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleDeleteProvider = async (provider: TicketingProvider) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await deleteTicketingIntegration(provider);
      if (provider === 'jira') {
        setJiraDraft(buildProviderDraft('jira'));
      } else {
        setSnDraft(buildProviderDraft('servicenow'));
      }
      setStatusMessage(`${provider === 'jira' ? 'Jira' : 'ServiceNow'} configuration removed.`);
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to remove ticketing integration.');
    } finally {
      setIsBusy(false);
    }
  };

  const toggleScope = (scope: string) => {
    setKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope],
    );
  };

  const handleCreateApiKey = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    const parsedDays = keyExpiresDays.trim() === '' ? null : Number.parseInt(keyExpiresDays, 10);
    if (keyExpiresDays.trim() !== '' && Number.isNaN(parsedDays)) {
      setErrorMessage('Expiry days must be a valid integer or blank for no expiry.');
      return;
    }
    const payload = {
      name: keyName.trim(),
      description: keyDescription.trim() || null,
      role: keyRole,
      scopes: keyScopes,
      expires_in_days: parsedDays,
    };
    const err = validateApiKeyCreate(payload);
    if (err) {
      setErrorMessage(err);
      return;
    }
    setIsBusy(true);
    try {
      const created = await createApiKey(payload);
      setCreatedKeySecret({
        name: created.api_key.name,
        plaintext: created.plaintext_key,
      });
      setKeyName('');
      setKeyDescription('');
      setStatusMessage('API key created. Copy the plaintext secret now; it is hashed at rest.');
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to create API key.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleRevokeKey = async (keyId: string) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const updated = await revokeApiKey(keyId);
      setStatusMessage(`API key "${updated.name}" revoked.`);
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to revoke API key.');
    } finally {
      setIsBusy(false);
    }
  };

  const toggleWebhookEvent = (eventType: string) => {
    setHookEvents((prev) =>
      prev.includes(eventType) ? prev.filter((item) => item !== eventType) : [...prev, eventType],
    );
  };

  const handleCreateWebhook = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    const payload = {
      name: hookName.trim(),
      target_url: hookUrl.trim(),
      events: hookEvents,
      is_active: true,
      max_retries: hookRetries,
      timeout_seconds: hookTimeout,
    };
    const err = validateOutboundWebhookCreate(payload);
    if (err) {
      setErrorMessage(err);
      return;
    }
    setIsBusy(true);
    try {
      const created = await createOutboundWebhook(payload);
      setRevealedHookSecret({
        name: created.webhook.name,
        secret: created.signing_secret_once,
      });
      setHookName('');
      setHookUrl('');
      setSelectedWebhookId(created.webhook.id);
      setStatusMessage('Outbound webhook created with HMAC-SHA256 signing secret.');
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to create outbound webhook.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleRotateWebhookSecret = async (webhookId: string) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const res = await updateOutboundWebhook(webhookId, { rotate_secret: true });
      if ('signing_secret_once' in res) {
        const createdRes = res as OutboundWebhookCreatedResult;
        setRevealedHookSecret({
          name: createdRes.webhook.name,
          secret: createdRes.signing_secret_once,
        });
      }
      setStatusMessage('Webhook signing secret rotated.');
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to rotate signing secret.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleToggleWebhookActive = async (webhookId: string, nextActive: boolean) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await updateOutboundWebhook(webhookId, { is_active: nextActive });
      setStatusMessage(nextActive ? 'Outbound webhook enabled.' : 'Outbound webhook paused.');
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to update webhook status.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleInspectDeliveries = async (webhookId: string) => {
    setSelectedWebhookId(webhookId);
    setErrorMessage(null);
    try {
      await listWebhookDeliveries(webhookId);
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to load webhook deliveries.');
    }
  };

  const handleTestWebhook = async (webhookId: string) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const delivery = await testOutboundWebhook(webhookId);
      setSelectedWebhookId(webhookId);
      setStatusMessage(
        `Test delivery ${delivery.status}${delivery.last_http_status ? ` (HTTP ${delivery.last_http_status})` : ''}.`,
      );
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Test webhook failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleRetryDelivery = async (webhookId: string, deliveryId: string) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      const updated = await retryWebhookDelivery(webhookId, deliveryId);
      setStatusMessage(`Retry completed with status "${updated.status}".`);
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Retry delivery failed.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleDeleteWebhook = async (webhookId: string, webhookName: string) => {
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await deleteOutboundWebhook(webhookId);
      if (selectedWebhookId === webhookId) {
        setSelectedWebhookId(null);
      }
      setStatusMessage(`Outbound webhook "${webhookName}" deleted.`);
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to delete outbound webhook.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleSaveChannel = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    const trimmedUrl = channelDraft.slack_webhook_url?.trim() ?? '';
    if (trimmedUrl) {
      const urlErr = validateHttpsTargetUrl(trimmedUrl);
      if (urlErr) {
        setErrorMessage(urlErr);
        return;
      }
    }
    setIsBusy(true);
    try {
      await updateNotificationChannel({
        ...channelDraft,
        slack_webhook_url: trimmedUrl || null,
        slack_channel_label: channelDraft.slack_channel_label?.trim() || null,
      });
      setStatusMessage(
        'Organization Slack & email channel settings saved (webhook secret encrypted at rest).',
      );
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to save notification channel.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleTestSlack = async () => {
    setErrorMessage(null);
    setStatusMessage(null);
    const candidateUrl = channelDraft.slack_webhook_url?.trim() || null;
    if (candidateUrl) {
      const urlErr = validateHttpsTargetUrl(candidateUrl);
      if (urlErr) {
        setErrorMessage(urlErr);
        return;
      }
    }
    setIsBusy(true);
    try {
      const res = await testSlackWebhook(candidateUrl);
      if (res.ok) {
        setStatusMessage(res.detail || 'Test Slack message delivered successfully.');
      } else {
        setErrorMessage(res.detail || 'Slack webhook test failed.');
      }
    } catch (e) {
      setErrorMessage(e instanceof Error ? e.message : 'Unable to test Slack webhook.');
    } finally {
      setIsBusy(false);
    }
  };

  const handleSaveUserPrefs = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    setIsBusy(true);
    try {
      await updateUserNotificationPreferences({
        ...prefsDraft,
        slack_handle: prefsDraft.slack_handle?.trim() || null,
        quiet_hours_start: prefsDraft.quiet_hours_start?.trim() || null,
        quiet_hours_end: prefsDraft.quiet_hours_end?.trim() || null,
        timezone: prefsDraft.timezone?.trim() || 'UTC',
      });
      setStatusMessage('Personal Slack & email notification preferences saved.');
    } catch (e) {
      setErrorMessage(
        e instanceof Error ? e.message : 'Unable to save personal notification preferences.',
      );
    } finally {
      setIsBusy(false);
    }
  };

  const renderProviderCard = (
    provider: TicketingProvider,
    title: string,
    existing: TicketingIntegration | undefined,
    draft: TicketingIntegrationUpsert,
    setDraft: (next: TicketingIntegrationUpsert) => void,
    projectLabel: string,
    emailLabel: string,
  ) => (
    <section
      key={provider}
      aria-labelledby={`${provider}-heading`}
      className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Ticket className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <h2 id={`${provider}-heading`} className="text-base font-semibold text-slate-900">
              {title}
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-600">
            Status:{' '}
            <span
              className={`font-medium ${
                existing?.is_enabled ? 'text-emerald-700' : 'text-slate-600'
              }`}
            >
              {existing
                ? existing.is_enabled
                  ? existing.two_way_sync_enabled
                    ? 'Active · Two-Way Sync'
                    : 'Active · Outbound Only'
                  : 'Disabled'
                : 'Not Configured'}
            </span>
            {' · '}Credentials:{' '}
            <span className="font-mono">
              {existing?.credentials_configured ? 'Encrypted at rest' : 'Not stored'}
            </span>
          </p>
        </div>

        {existing && canManage && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleSaveProvider(provider, draft, true)}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Rotate Webhook Secret</span>
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void handleDeleteProvider(provider)}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove</span>
            </button>
          </div>
        )}
      </div>

      {revealedWebhookSecret?.provider === provider && (
        <div
          role="status"
          className="rounded-md border border-amber-300 bg-amber-50 p-4 space-y-2 text-xs text-amber-950"
        >
          <p className="font-semibold">
            Inbound webhook HMAC secret (shown once — configure in {title} webhook headers):
          </p>
          <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-slate-900">
            <span className="break-all select-all">{revealedWebhookSecret.secret}</span>
            <button
              type="button"
              onClick={() => void copyText('Webhook secret', revealedWebhookSecret.secret)}
              className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-xs font-sans font-medium text-slate-800 hover:bg-slate-50 shrink-0"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </button>
          </div>
        </div>
      )}

      {existing && (
        <div className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-slate-700">Inbound Two-Way Sync Webhook URL</span>
            <button
              type="button"
              onClick={() => void copyText('Inbound webhook URL', existing.inbound_webhook_url)}
              className="inline-flex items-center gap-1 font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy URL</span>
            </button>
          </div>
          <code className="block font-mono text-slate-800 break-all">
            {existing.inbound_webhook_url}
          </code>
          <p className="text-slate-500 font-mono tabular-nums">
            Signing secret prefix: {existing.webhook_secret_prefix ?? 'Configured'} · Last synced:{' '}
            {formatDateTime(existing.last_sync_at)}
          </p>
          {existing.last_error && (
            <p className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-red-800">
              Last sync error: {existing.last_error}
            </p>
          )}
          <details className="pt-1">
            <summary className="cursor-pointer font-medium text-slate-700 hover:text-slate-900">
              Two-way status mapping ({Object.keys(existing.outbound_status_map).length} outbound ·{' '}
              {Object.keys(existing.inbound_status_map).length} inbound)
            </summary>
            <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2 border-t border-slate-200 pt-2 font-mono text-[11px] text-slate-700">
              <div>
                <p className="font-sans font-semibold text-slate-800 mb-1">
                  Kavach → {provider === 'jira' ? 'Jira' : 'ServiceNow'}
                </p>
                <ul className="space-y-0.5">
                  {Object.entries(existing.outbound_status_map).map(([k, v]) => (
                    <li key={k}>
                      {k} → <span className="text-slate-900">{v}</span>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="font-sans font-semibold text-slate-800 mb-1">
                  {provider === 'jira' ? 'Jira' : 'ServiceNow'} → Kavach
                </p>
                <ul className="space-y-0.5">
                  {Object.entries(existing.inbound_status_map).map(([k, v]) => (
                    <li key={k}>
                      {k} → <span className="text-slate-900">{v}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </details>
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void handleSaveProvider(provider, draft, false);
        }}
        className="space-y-4 border-t border-slate-200 pt-4"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor={`${provider}-name`}
              className="block text-xs font-medium text-slate-700"
            >
              Integration display name
            </label>
            <input
              id={`${provider}-name`}
              type="text"
              disabled={!canManage}
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-url`}
              className="block text-xs font-medium text-slate-700"
            >
              HTTPS Base URL
            </label>
            <input
              id={`${provider}-url`}
              type="url"
              disabled={!canManage}
              value={draft.base_url}
              onChange={(e) => setDraft({ ...draft, base_url: e.target.value })}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-project`}
              className="block text-xs font-medium text-slate-700"
            >
              {projectLabel}
            </label>
            <input
              id={`${provider}-project`}
              type="text"
              disabled={!canManage}
              value={draft.project_or_table}
              onChange={(e) => setDraft({ ...draft, project_or_table: e.target.value })}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-issue-type`}
              className="block text-xs font-medium text-slate-700"
            >
              Default issue / ticket type
            </label>
            <input
              id={`${provider}-issue-type`}
              type="text"
              disabled={!canManage}
              value={draft.default_issue_type}
              onChange={(e) => setDraft({ ...draft, default_issue_type: e.target.value })}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-auth-user`}
              className="block text-xs font-medium text-slate-700"
            >
              {emailLabel}
            </label>
            <input
              id={`${provider}-auth-user`}
              type="text"
              disabled={!canManage}
              value={draft.auth_email_or_username ?? ''}
              onChange={(e) => setDraft({ ...draft, auth_email_or_username: e.target.value })}
              placeholder={provider === 'jira' ? 'secops-bot@company.com' : 'kavach_svc'}
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
          <div>
            <label
              htmlFor={`${provider}-token`}
              className="block text-xs font-medium text-slate-700"
            >
              API Token / Password (write-only · never returned)
            </label>
            <input
              id={`${provider}-token`}
              type="password"
              autoComplete="new-password"
              disabled={!canManage}
              value={draft.api_token_or_password ?? ''}
              onChange={(e) => setDraft({ ...draft, api_token_or_password: e.target.value })}
              placeholder={
                existing?.credentials_configured
                  ? '•••••••• (stored encrypted — enter only to replace)'
                  : 'Enter API token'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700">
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!canManage}
              checked={draft.is_enabled}
              onChange={(e) => setDraft({ ...draft, is_enabled: e.target.checked })}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Integration enabled</span>
          </label>
          <label className="inline-flex items-center gap-2">
            <input
              type="checkbox"
              disabled={!canManage}
              checked={draft.two_way_sync_enabled}
              onChange={(e) => setDraft({ ...draft, two_way_sync_enabled: e.target.checked })}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Two-way webhook status sync</span>
          </label>
          {existing?.credentials_configured && canManage && (
            <label className="inline-flex items-center gap-2 text-red-700">
              <input
                type="checkbox"
                checked={Boolean(draft.clear_api_token)}
                onChange={(e) => setDraft({ ...draft, clear_api_token: e.target.checked })}
                className="h-4 w-4 rounded border-slate-300"
              />
              <span>Clear stored credential</span>
            </label>
          )}
        </div>

        {canManage && (
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={isBusy}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              Save {title} Settings
            </button>
          </div>
        )}
      </form>
    </section>
  );

  const selectedDeliveries = selectedWebhookId ? webhookDeliveries[selectedWebhookId] ?? [] : [];
  const selectedWebhook = outboundWebhooks.find((w) => w.id === selectedWebhookId);

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Integrations &amp; Automation
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Configure Jira &amp; ServiceNow two-way ticketing, scoped automation API keys, and
            HMAC-signed outbound webhooks. Secrets are encrypted or hashed at rest and never
            returned after creation.
          </p>
        </div>
        {authMode === 'live' && (
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void refreshIntegrations()}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        )}
      </header>

      {!canManage && (
        <div className="flex items-start gap-2.5 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-slate-600" aria-hidden="true" />
          <span>
            Read-only audit mode: only <span className="font-mono font-semibold">admin</span> users
            can modify integration credentials, rotate secrets, or issue API keys.
          </span>
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMessage}</span>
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

      {/* Navigation Tabs */}
      <div className="border-b border-slate-200">
        <nav className="flex flex-wrap gap-4" aria-label="Integration sections">
          {(
            [
              { id: 'ticketing', label: 'Jira & ServiceNow', count: ticketingIntegrations.length },
              {
                id: 'notifications',
                label: 'Slack & Notifications',
                count:
                  (notificationChannel.slack_enabled ? 1 : 0) +
                  (notificationChannel.email_enabled ? 1 : 0),
              },
              {
                id: 'api-keys',
                label: 'Automation API Keys',
                count: apiKeys.filter((k) => getApiKeyStatusLabel(k) === 'Active').length,
              },
              { id: 'webhooks', label: 'Outbound Webhooks', count: outboundWebhooks.length },
            ] as const
          ).map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`border-b-2 pb-3 text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  active
                    ? 'border-slate-900 text-slate-900'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                {tab.label}{' '}
                <span className="font-mono text-xs text-slate-500 tabular-nums">
                  ({tab.count})
                </span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* TAB 1: JIRA & SERVICENOW */}
      {activeTab === 'ticketing' && (
        <div className="space-y-6">
          {renderProviderCard(
            'jira',
            'Jira Cloud / Data Center',
            existingJira,
            jiraDraft,
            setJiraDraft,
            'Jira Project Key',
            'Service Account Email',
          )}
          {renderProviderCard(
            'servicenow',
            'ServiceNow ITSM / SecOps',
            existingServiceNow,
            snDraft,
            setSnDraft,
            'Target Table (incident / sn_vul_vulnerable_item)',
            'Service Account Username',
          )}
        </div>
      )}

      {/* TAB 2: API KEYS */}
      {activeTab === 'api-keys' && (
        <div className="space-y-6">
          {createdKeySecret && (
            <div
              role="status"
              className="rounded-lg border border-amber-300 bg-amber-50 p-5 space-y-2 text-xs text-amber-950"
            >
              <p className="text-sm font-semibold">
                One-time API Key for &ldquo;{createdKeySecret.name}&rdquo;
              </p>
              <p>
                Copy this key immediately. Kavach stores only a SHA-256 digest and cannot recover it
                once dismissed. Authenticate via <code className="font-mono">X-API-Key</code> or{' '}
                <code className="font-mono">Authorization: Bearer ...</code>.
              </p>
              <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-sm text-slate-900">
                <span className="break-all select-all">{createdKeySecret.plaintext}</span>
                <button
                  type="button"
                  onClick={() => void copyText('API key', createdKeySecret.plaintext)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-xs font-sans font-medium text-slate-800 hover:bg-slate-50 shrink-0"
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy Key</span>
                </button>
              </div>
            </div>
          )}

          {canManage && (
            <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-slate-700" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-900">Issue Automation API Key</h2>
              </div>
              <form onSubmit={(e) => void handleCreateApiKey(e)} className="space-y-4">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                  <div>
                    <label htmlFor="api-key-name" className="block text-xs font-medium text-slate-700">
                      Key name
                    </label>
                    <input
                      id="api-key-name"
                      type="text"
                      value={keyName}
                      onChange={(e) => setKeyName(e.target.value)}
                      placeholder="GitHub Actions CI Scanner"
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                    />
                  </div>
                  <div>
                    <label htmlFor="api-key-role" className="block text-xs font-medium text-slate-700">
                      Effective role
                    </label>
                    <select
                      id="api-key-role"
                      value={keyRole}
                      onChange={(e) => setKeyRole(e.target.value as ApiKeyRole)}
                      className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                    >
                      <option value="analyst">analyst</option>
                      <option value="remediator">remediator</option>
                      <option value="auditor">auditor</option>
                      <option value="tenant_admin">tenant_admin</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="api-key-expiry" className="block text-xs font-medium text-slate-700">
                      Expires in days (1–365 or blank)
                    </label>
                    <input
                      id="api-key-expiry"
                      type="number"
                      min={1}
                      max={365}
                      value={keyExpiresDays}
                      onChange={(e) => setKeyExpiresDays(e.target.value)}
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 tabular-nums"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="api-key-desc" className="block text-xs font-medium text-slate-700">
                    Description (optional)
                  </label>
                  <input
                    id="api-key-desc"
                    type="text"
                    value={keyDescription}
                    onChange={(e) => setKeyDescription(e.target.value)}
                    placeholder="Uploads SARIF / Trivy reports and reads remediation SLA state"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                  />
                </div>

                <div>
                  <span className="block text-xs font-medium text-slate-700 mb-2">
                    Scoped Permissions
                  </span>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    {ALLOWED_API_KEY_SCOPES.map((scope) => (
                      <label
                        key={scope}
                        className="flex items-start gap-2 rounded border border-slate-200 px-3 py-2 text-xs text-slate-700"
                      >
                        <input
                          type="checkbox"
                          checked={keyScopes.includes(scope)}
                          onChange={() => toggleScope(scope)}
                          className="mt-0.5 h-4 w-4 rounded border-slate-300"
                        />
                        <span>
                          <span className="font-mono font-semibold text-slate-900">{scope}</span>
                          <span className="block text-slate-500">{API_KEY_SCOPE_LABELS[scope]}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Generate API Key</span>
                  </button>
                </div>
              </form>
            </section>
          )}

          <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="border-b border-slate-200 px-6 py-4">
              <h2 className="text-base font-semibold text-slate-900">
                Issued API Keys ({apiKeys.length})
              </h2>
            </div>
            {apiKeys.length === 0 ? (
              <p className="p-6 text-sm text-slate-500">No automation API keys issued yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600">
                    <tr>
                      <th className="px-4 py-3 font-semibold">Name &amp; Prefix</th>
                      <th className="px-4 py-3 font-semibold">Role &amp; Scopes</th>
                      <th className="px-4 py-3 font-semibold">Last Used</th>
                      <th className="px-4 py-3 font-semibold">Expiry / Status</th>
                      <th className="px-4 py-3 font-semibold text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {apiKeys.map((key) => (
                      <tr key={key.id}>
                        <td className="px-4 py-3 align-top">
                          <p className="font-semibold text-slate-900">{key.name}</p>
                          <p className="font-mono text-slate-500">{key.key_prefix}…</p>
                          {key.description && (
                            <p className="mt-0.5 text-slate-500">{key.description}</p>
                          )}
                        </td>
                        <td className="px-4 py-3 align-top">
                          <p className="font-mono font-semibold text-slate-800">{key.role}</p>
                          <p className="mt-0.5 font-mono text-slate-600">
                            {key.scopes.join(', ')}
                          </p>
                        </td>
                        <td className="px-4 py-3 align-top font-mono tabular-nums text-slate-600">
                          <p>{formatDateTime(key.last_used_at)}</p>
                          {key.last_used_ip && <p className="text-slate-500">{key.last_used_ip}</p>}
                        </td>
                        <td className="px-4 py-3 align-top font-mono tabular-nums">
                          {(() => {
                            const statusLabel = getApiKeyStatusLabel(key);
                            return (
                              <p
                                className={`font-semibold ${
                                  statusLabel === 'Active'
                                    ? 'text-emerald-700'
                                    : statusLabel === 'Expired'
                                      ? 'text-amber-700'
                                      : 'text-red-700'
                                }`}
                              >
                                {statusLabel}
                              </p>
                            );
                          })()}
                          <p className="text-slate-500">
                            {key.expires_at ? `Expires ${formatDateTime(key.expires_at)}` : 'No expiry'}
                          </p>
                        </td>
                        <td className="px-4 py-3 align-top text-right">
                          {canManage && getApiKeyStatusLabel(key) === 'Active' && (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleRevokeKey(key.id)}
                              className="inline-flex min-h-8 items-center rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap shrink-0"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: SLACK & EMAIL NOTIFICATIONS */}
      {activeTab === 'notifications' && (
        <div className="space-y-6">
          {/* Organization Slack & Email Channel (Admin) */}
          <section
            aria-labelledby="org-slack-channel-heading"
            className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Bell className="h-4 w-4 text-slate-700" aria-hidden="true" />
                  <h2
                    id="org-slack-channel-heading"
                    className="text-base font-semibold text-slate-900"
                  >
                    Organization Slack &amp; Email Channel
                  </h2>
                </div>
                <p className="mt-1 text-xs text-slate-600">
                  Slack incoming webhook URL:{' '}
                  <span className="font-mono text-slate-800">
                    {notificationChannel.slack_webhook_configured
                      ? notificationChannel.slack_webhook_masked ?? 'Encrypted at rest'
                      : 'Not configured'}
                  </span>
                  {notificationChannel.slack_channel_label
                    ? ` · Channel ${notificationChannel.slack_channel_label}`
                    : ''}
                </p>
              </div>
              {canManage && (
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => void handleTestSlack()}
                  className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Send Test Slack</span>
                </button>
              )}
            </div>

            <form
              onSubmit={(e) => void handleSaveChannel(e)}
              className="space-y-4 border-t border-slate-200 pt-4"
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="org-slack-webhook"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Slack Incoming Webhook URL (write-only · encrypted at rest)
                  </label>
                  <input
                    id="org-slack-webhook"
                    type="password"
                    autoComplete="new-password"
                    disabled={!canManage}
                    value={channelDraft.slack_webhook_url ?? ''}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, slack_webhook_url: e.target.value })
                    }
                    placeholder={
                      notificationChannel.slack_webhook_configured
                        ? '•••••••• (stored encrypted — enter only to replace)'
                        : 'https://hooks.slack.com/services/...'
                    }
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
                  />
                </div>
                <div>
                  <label
                    htmlFor="org-slack-label"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Slack Channel Label
                  </label>
                  <input
                    id="org-slack-label"
                    type="text"
                    disabled={!canManage}
                    value={channelDraft.slack_channel_label ?? ''}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, slack_channel_label: e.target.value })
                    }
                    placeholder="#secops-alerts"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 disabled:bg-slate-100"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 text-xs text-slate-700">
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    disabled={!canManage}
                    checked={channelDraft.slack_enabled}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, slack_enabled: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span className="font-medium text-slate-900">Enable Slack delivery</span>
                </label>
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    disabled={!canManage}
                    checked={channelDraft.email_enabled}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, email_enabled: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span className="font-medium text-slate-900">Enable Email delivery</span>
                </label>
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    disabled={!canManage}
                    checked={channelDraft.in_app_enabled}
                    onChange={(e) =>
                      setChannelDraft({ ...channelDraft, in_app_enabled: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span className="font-medium text-slate-900">Enable In-App inbox</span>
                </label>
              </div>

              <div>
                <span className="block text-xs font-medium text-slate-700 mb-2">
                  Organization Event Triggers
                </span>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4 text-xs text-slate-700">
                  <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                    <input
                      type="checkbox"
                      disabled={!canManage}
                      checked={channelDraft.notify_on_assignment}
                      onChange={(e) =>
                        setChannelDraft({
                          ...channelDraft,
                          notify_on_assignment: e.target.checked,
                        })
                      }
                      className="h-4 w-4 rounded border-slate-300"
                    />
                    <span>Finding assigned</span>
                  </label>
                  <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                    <input
                      type="checkbox"
                      disabled={!canManage}
                      checked={channelDraft.notify_on_sla_approaching}
                      onChange={(e) =>
                        setChannelDraft({
                          ...channelDraft,
                          notify_on_sla_approaching: e.target.checked,
                        })
                      }
                      className="h-4 w-4 rounded border-slate-300"
                    />
                    <span>Approaching SLA</span>
                  </label>
                  <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                    <input
                      type="checkbox"
                      disabled={!canManage}
                      checked={channelDraft.notify_on_sla_breach}
                      onChange={(e) =>
                        setChannelDraft({
                          ...channelDraft,
                          notify_on_sla_breach: e.target.checked,
                        })
                      }
                      className="h-4 w-4 rounded border-slate-300"
                    />
                    <span>SLA breach</span>
                  </label>
                  <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                    <input
                      type="checkbox"
                      disabled={!canManage}
                      checked={channelDraft.notify_on_exception_expiry}
                      onChange={(e) =>
                        setChannelDraft({
                          ...channelDraft,
                          notify_on_exception_expiry: e.target.checked,
                        })
                      }
                      className="h-4 w-4 rounded border-slate-300"
                    />
                    <span>Exception expiry</span>
                  </label>
                </div>
              </div>

              {notificationChannel.slack_webhook_configured && canManage && (
                <label className="inline-flex items-center gap-2 text-xs text-red-700">
                  <input
                    type="checkbox"
                    checked={Boolean(channelDraft.clear_slack_webhook)}
                    onChange={(e) =>
                      setChannelDraft({
                        ...channelDraft,
                        clear_slack_webhook: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>Clear stored Slack webhook URL</span>
                </label>
              )}

              {canManage && (
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                  >
                    Save Organization Channel
                  </button>
                </div>
              )}
            </form>
          </section>

          {/* Personal Slack & Email Notification Preferences (Per-User) */}
          <section
            aria-labelledby="my-slack-email-prefs-heading"
            className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
          >
            <div>
              <h2
                id="my-slack-email-prefs-heading"
                className="text-base font-semibold text-slate-900"
              >
                My Personal Slack &amp; Email Preferences
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Per-user notification controls for{' '}
                <span className="font-mono text-slate-800">{user?.email ?? 'your account'}</span>.
                Every user can customize their own Slack handle, direct mentions, email frequency,
                and quiet hours.
              </p>
            </div>

            <form
              onSubmit={(e) => void handleSaveUserPrefs(e)}
              className="space-y-4 border-t border-slate-200 pt-4"
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs text-slate-700">
                <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.email_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, email_enabled: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 rounded border-slate-300"
                  />
                  <span>
                    <span className="font-semibold text-slate-900">Email Alerts</span>
                    <span className="block text-slate-500">
                      Deliver remediation updates to your inbox
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.slack_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, slack_enabled: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 rounded border-slate-300"
                  />
                  <span>
                    <span className="font-semibold text-slate-900">Slack Channel Alerts</span>
                    <span className="block text-slate-500">
                      Include your handle in Slack channel dispatches
                    </span>
                  </span>
                </label>
                <label className="flex items-start gap-2.5 rounded-md border border-slate-200 p-3">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.slack_dm_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, slack_dm_enabled: e.target.checked })
                    }
                    className="mt-0.5 h-4 w-4 rounded border-slate-300"
                  />
                  <span>
                    <span className="font-semibold text-slate-900">Slack Direct Mention / DM</span>
                    <span className="block text-slate-500">
                      Mention directly on personal assignments &amp; SLA alerts
                    </span>
                  </span>
                </label>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label
                    htmlFor="int-pref-slack-handle"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Slack Handle / Member ID
                  </label>
                  <input
                    id="int-pref-slack-handle"
                    type="text"
                    value={prefsDraft.slack_handle ?? ''}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, slack_handle: e.target.value })
                    }
                    placeholder="@sec-engineer or U012345"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
                  />
                </div>
                <div>
                  <label
                    htmlFor="int-pref-digest"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Email Digest Frequency
                  </label>
                  <select
                    id="int-pref-digest"
                    value={prefsDraft.digest_frequency ?? 'realtime'}
                    onChange={(e) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        digest_frequency: e.target.value as DigestFrequency,
                      })
                    }
                    className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                  >
                    <option value="realtime">Realtime</option>
                    <option value="daily">Daily Digest</option>
                    <option value="weekly">Weekly Digest</option>
                    <option value="off">Off</option>
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="int-pref-quiet-start"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Quiet Hours Start (HH:MM)
                  </label>
                  <input
                    id="int-pref-quiet-start"
                    type="text"
                    value={prefsDraft.quiet_hours_start ?? ''}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, quiet_hours_start: e.target.value })
                    }
                    placeholder="22:00"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
                  />
                </div>
                <div>
                  <label
                    htmlFor="int-pref-quiet-end"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Quiet Hours End (HH:MM)
                  </label>
                  <input
                    id="int-pref-quiet-end"
                    type="text"
                    value={prefsDraft.quiet_hours_end ?? ''}
                    onChange={(e) =>
                      setPrefsDraft({ ...prefsDraft, quiet_hours_end: e.target.value })
                    }
                    placeholder="07:00"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4 text-xs text-slate-700">
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.remediation_assigned_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        remediation_assigned_enabled: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>Assigned to me</span>
                </label>
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.critical_findings_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        critical_findings_enabled: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>Critical findings</span>
                </label>
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.high_findings_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        high_findings_enabled: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>High findings</span>
                </label>
                <label className="flex items-center gap-2 rounded border border-slate-200 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={Boolean(prefsDraft.scan_completed_enabled)}
                    onChange={(e) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        scan_completed_enabled: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>Scan completions</span>
                </label>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={isBusy}
                  className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  Save My Notification Preferences
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {/* TAB 3: OUTBOUND WEBHOOKS */}
      {activeTab === 'webhooks' && (
        <div className="space-y-6">
          {revealedHookSecret && (
            <div
              role="status"
              className="rounded-lg border border-amber-300 bg-amber-50 p-5 space-y-2 text-xs text-amber-950"
            >
              <p className="text-sm font-semibold">
                Webhook Signing Secret for &ldquo;{revealedHookSecret.name}&rdquo;
              </p>
              <p>
                Verify deliveries using{' '}
                <code className="font-mono">X-Kavach-Signature: sha256=&lt;hmac&gt;</code> computed
                over{' '}
                <code className="font-mono">&lt;timestamp&gt;.&lt;delivery_id&gt;.&lt;raw_body&gt;</code>{' '}
                using the <code className="font-mono">X-Kavach-Timestamp</code> and{' '}
                <code className="font-mono">X-Kavach-Delivery</code> headers. Stored encrypted at
                rest and never shown again.
              </p>
              <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-sm text-slate-900">
                <span className="break-all select-all">{revealedHookSecret.secret}</span>
                <button
                  type="button"
                  onClick={() => void copyText('Signing secret', revealedHookSecret.secret)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 text-xs font-sans font-medium text-slate-800 hover:bg-slate-50 shrink-0"
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy Secret</span>
                </button>
              </div>
            </div>
          )}

          {canManage && (
            <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <div className="flex items-center gap-2">
                <Webhook className="h-4 w-4 text-slate-700" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-900">Register Outbound Webhook</h2>
              </div>
              <form onSubmit={(e) => void handleCreateWebhook(e)} className="space-y-4">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="hook-name" className="block text-xs font-medium text-slate-700">
                      Webhook name
                    </label>
                    <input
                      id="hook-name"
                      type="text"
                      value={hookName}
                      onChange={(e) => setHookName(e.target.value)}
                      placeholder="SIEM / SOAR Event Forwarder"
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                    />
                  </div>
                  <div>
                    <label htmlFor="hook-url" className="block text-xs font-medium text-slate-700">
                      Target HTTPS URL (SSRF-guarded)
                    </label>
                    <input
                      id="hook-url"
                      type="url"
                      value={hookUrl}
                      onChange={(e) => setHookUrl(e.target.value)}
                      placeholder="https://hooks.example.com/kavach-events"
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
                    />
                  </div>
                  <div>
                    <label htmlFor="hook-retries" className="block text-xs font-medium text-slate-700">
                      Max retries (0–10)
                    </label>
                    <input
                      id="hook-retries"
                      type="number"
                      min={0}
                      max={10}
                      value={hookRetries}
                      onChange={(e) => setHookRetries(Number.parseInt(e.target.value || '0', 10))}
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 tabular-nums"
                    />
                  </div>
                  <div>
                    <label htmlFor="hook-timeout" className="block text-xs font-medium text-slate-700">
                      Timeout seconds (1–30)
                    </label>
                    <input
                      id="hook-timeout"
                      type="number"
                      min={1}
                      max={30}
                      value={hookTimeout}
                      onChange={(e) => setHookTimeout(Number.parseInt(e.target.value || '10', 10))}
                      className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900 tabular-nums"
                    />
                  </div>
                </div>

                <div>
                  <span className="block text-xs font-medium text-slate-700 mb-2">
                    Subscribed Events
                  </span>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                    {ALLOWED_WEBHOOK_EVENTS.map((ev) => (
                      <label
                        key={ev}
                        className="flex items-start gap-2 rounded border border-slate-200 px-3 py-2 text-xs text-slate-700"
                      >
                        <input
                          type="checkbox"
                          checked={hookEvents.includes(ev)}
                          onChange={() => toggleWebhookEvent(ev)}
                          className="mt-0.5 h-4 w-4 rounded border-slate-300"
                        />
                        <span>
                          <span className="font-mono font-semibold text-slate-900">{ev}</span>
                          <span className="block text-slate-500">{WEBHOOK_EVENT_LABELS[ev]}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Create Outbound Webhook</span>
                  </button>
                </div>
              </form>
            </section>
          )}

          <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="border-b border-slate-200 px-6 py-4">
              <h2 className="text-base font-semibold text-slate-900">
                Configured Webhooks ({outboundWebhooks.length})
              </h2>
            </div>
            {outboundWebhooks.length === 0 ? (
              <p className="p-6 text-sm text-slate-500">No outbound webhooks configured.</p>
            ) : (
              <div className="divide-y divide-slate-200">
                {outboundWebhooks.map((wh) => (
                  <div key={wh.id} className="p-5 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="text-sm font-semibold text-slate-900">{wh.name}</span>
                        <span aria-hidden="true">·</span>
                        <span
                          className={`font-semibold ${
                            wh.is_active ? 'text-emerald-700' : 'text-slate-500'
                          }`}
                        >
                          {wh.is_active ? 'Active' : 'Paused'}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-slate-600 tabular-nums">
                          Secret {wh.secret_prefix}… · Max {wh.max_retries} retries
                        </span>
                      </div>
                      <p className="font-mono text-xs text-slate-600 break-all">{wh.target_url}</p>
                      <p className="text-xs text-slate-500">
                        Events: <span className="font-mono">{wh.events.join(', ')}</span>
                      </p>
                      <p className="text-xs font-mono tabular-nums text-slate-500">
                        Last delivery: {formatDateTime(wh.last_delivered_at)}
                        {wh.last_status_code ? ` · HTTP ${wh.last_status_code}` : ''}
                        {wh.last_error ? ` · ${wh.last_error}` : ''}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleInspectDeliveries(wh.id)}
                        className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                      >
                        Deliveries
                      </button>
                      {canManage && (
                        <>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleTestWebhook(wh.id)}
                            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                          >
                            <Send className="h-3 w-3" aria-hidden="true" />
                            <span>Send Test</span>
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleRotateWebhookSecret(wh.id)}
                            className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                          >
                            Rotate Secret
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleToggleWebhookActive(wh.id, !wh.is_active)}
                            className="inline-flex min-h-9 items-center rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                          >
                            {wh.is_active ? 'Pause' : 'Resume'}
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleDeleteWebhook(wh.id, wh.name)}
                            className="inline-flex min-h-9 items-center rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap shrink-0"
                          >
                            Delete
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {selectedWebhook && (
            <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="border-b border-slate-200 px-6 py-4 flex items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-900">
                  Delivery Log · {selectedWebhook.name} ({selectedDeliveries.length})
                </h2>
                <button
                  type="button"
                  onClick={() => void handleInspectDeliveries(selectedWebhook.id)}
                  className="inline-flex min-h-8 items-center gap-1.5 rounded border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  <span>Refresh Logs</span>
                </button>
              </div>
              {selectedDeliveries.length === 0 ? (
                <p className="p-6 text-sm text-slate-500">
                  No deliveries recorded yet. Send a test event or trigger a finding change.
                </p>
              ) : (
                <div className="divide-y divide-slate-200">
                  {selectedDeliveries.map((dlv) => (
                    <div key={dlv.id} className="px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                      <div className="space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-slate-900">
                            {dlv.event_type}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span
                            className={`font-semibold ${
                              dlv.status === 'delivered'
                                ? 'text-emerald-700'
                                : dlv.status === 'dead_letter'
                                  ? 'text-red-700'
                                  : 'text-amber-700'
                            }`}
                          >
                            {dlv.status}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums text-slate-600">
                            Attempt {dlv.attempt_count}/{dlv.max_attempts}
                          </span>
                          {dlv.last_http_status && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono tabular-nums text-slate-600">
                                HTTP {dlv.last_http_status}
                              </span>
                            </>
                          )}
                        </div>
                        <p className="font-mono text-slate-500 tabular-nums">
                          {dlv.delivered_at
                            ? `Delivered ${formatDateTime(dlv.delivered_at)}`
                            : `Next attempt ${formatDateTime(dlv.next_attempt_at)}`}
                          {dlv.last_error ? ` · ${dlv.last_error}` : ''}
                        </p>
                      </div>

                      {canManage && dlv.status !== 'delivered' && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleRetryDelivery(selectedWebhook.id, dlv.id)}
                          className="inline-flex min-h-8 items-center rounded border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
                        >
                          Retry Now
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </div>
  );
}
