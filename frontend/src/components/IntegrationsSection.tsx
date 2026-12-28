import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { canManageIntegrations, getApiKeyStatusLabel } from '../lib/integrationDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { ApiKeysTab } from './ApiKeysTab';
import { NotificationsConfigTab } from './NotificationsConfigTab';
import { OutboundWebhooksTab } from './OutboundWebhooksTab';
import { TicketingConfigTab } from './TicketingConfigTab';

type IntegrationsTab = 'ticketing' | 'notifications' | 'api-keys' | 'webhooks';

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
    updateApiKey,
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
  const [loading, setLoading] = useState(false);
  const [isBusy, setIsBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setErrorMessage(null);
    try {
      await Promise.all([
        refreshIntegrations(),
        refreshNotificationChannel(),
        refreshUserNotificationPreferences(),
      ]);
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshIntegrations, refreshNotificationChannel, refreshUserNotificationPreferences]);

  useEffect(() => {
    if (authMode === 'live') {
      void loadAll();
    }
  }, [authMode, loadAll]);

  const copyText = (label: string, value: string) => {
    const nav: { clipboard?: Clipboard } = navigator;
    if (!nav.clipboard) {
      setStatusMessage(`${label} ready for manual copy.`);
      return;
    }
    void nav.clipboard
      .writeText(value)
      .then(() => {
        setStatusMessage(`${label} copied to clipboard.`);
      })
      .catch(() => {
        setStatusMessage(`${label} ready for manual copy.`);
      });
  };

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
            disabled={loading || isBusy}
            onClick={() => void loadAll()}
            className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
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
                onClick={() => {
                  setActiveTab(tab.id);
                }}
                className={`whitespace-nowrap border-b-2 pb-3 text-sm font-medium transition-colors ${
                  active
                    ? 'border-slate-900 text-slate-900'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                {tab.label}{' '}
                <span className="font-mono text-xs tabular-nums text-slate-500">({tab.count})</span>
              </button>
            );
          })}
        </nav>
      </div>

      {activeTab === 'ticketing' && (
        <TicketingConfigTab
          ticketingIntegrations={ticketingIntegrations}
          canManage={canManage}
          isBusy={isBusy}
          onSetBusy={setIsBusy}
          onStatus={setStatusMessage}
          onError={setErrorMessage}
          onCopy={copyText}
          onUpsert={upsertTicketingIntegration}
          onDelete={deleteTicketingIntegration}
        />
      )}

      {activeTab === 'notifications' && (
        <NotificationsConfigTab
          userEmail={user?.email ?? null}
          canManage={canManage}
          isBusy={isBusy}
          notificationChannel={notificationChannel}
          userNotificationPreferences={userNotificationPreferences}
          onSetBusy={setIsBusy}
          onStatus={setStatusMessage}
          onError={setErrorMessage}
          onUpdateChannel={updateNotificationChannel}
          onTestSlack={testSlackWebhook}
          onUpdateUserPrefs={updateUserNotificationPreferences}
        />
      )}

      {activeTab === 'api-keys' && (
        <ApiKeysTab
          apiKeys={apiKeys}
          canManage={canManage}
          isBusy={isBusy}
          onSetBusy={setIsBusy}
          onStatus={setStatusMessage}
          onError={setErrorMessage}
          onCopy={copyText}
          onCreateKey={createApiKey}
          onUpdateKey={updateApiKey}
          onRevokeKey={revokeApiKey}
        />
      )}

      {activeTab === 'webhooks' && (
        <OutboundWebhooksTab
          outboundWebhooks={outboundWebhooks}
          webhookDeliveries={webhookDeliveries}
          canManage={canManage}
          isBusy={isBusy}
          onSetBusy={setIsBusy}
          onStatus={setStatusMessage}
          onError={setErrorMessage}
          onCopy={copyText}
          onCreateWebhook={createOutboundWebhook}
          onUpdateWebhook={updateOutboundWebhook}
          onDeleteWebhook={deleteOutboundWebhook}
          onListDeliveries={listWebhookDeliveries}
          onTestWebhook={testOutboundWebhook}
          onRetryDelivery={retryWebhookDelivery}
        />
      )}
    </div>
  );
}
