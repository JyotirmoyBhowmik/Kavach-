import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  History,
  KeyRound,
  PauseCircle,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { GenericConnectorBuilder } from './GenericConnectorBuilder';
import {
  CONNECTOR_SCHEDULES,
  CROWDSTRIKE_FALCON_CLOUDS,
  buildAwsInspectorEventBridgePatternJson,
  buildAwsInspectorIamPolicyJson,
  buildAwsInspectorTrustPolicyJson,
  buildAwsInspectorWebhookUrl,
  buildCrowdStrikeFalconSetupGuide,
  buildGenericWebhookUrl,
  buildMicrosoftDefenderPermissionsGuide,
  canManageConnectors,
  defaultConfigJsonForType,
  formatConnectorAlertTypeLabel,
  formatConnectorStatusLabel,
  formatScheduleLabel,
  formatSyncStatusLabel,
  generateSecureExternalId,
  parseConnectorConfigJson,
  resolveCrowdStrikeCloudOption,
  validateConnectorForm,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorSchedule,
  ConnectorStatus,
  SyncRunStatus,
} from '../types/api';

function formatTimestamp(iso: string | null): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function statusTextClass(status: ConnectorStatus): string {
  switch (status) {
    case 'active':
      return 'text-emerald-700 font-medium';
    case 'error':
      return 'text-rose-700 font-medium';
    case 'disabled':
      return 'text-slate-500 font-medium';
  }
}

function syncStatusTextClass(status: SyncRunStatus): string {
  switch (status) {
    case 'completed':
      return 'text-emerald-700 font-medium';
    case 'partial':
      return 'text-amber-700 font-medium';
    case 'failed':
      return 'text-rose-700 font-medium';
    case 'running':
      return 'text-sky-700 font-medium';
    case 'queued':
      return 'text-slate-600 font-medium';
  }
}

export function ConnectorsSection() {
  const {
    user,
    tenant,
    teams,
    connectors,
    connectorAlerts,
    connectorDescriptors,
    mappingTemplates,
    syncRuns,
    refreshConnectors,
    acknowledgeConnectorAlert,
    refreshMappingTemplates,
    previewGenericMapping,
    createMappingTemplate,
    exportMappingTemplate,
    importMappingTemplate,
    deleteMappingTemplate,
    loadConnectorRuns,
    createConnector,
    updateConnector,
    testConnector,
    toggleConnectorStatus,
    triggerConnectorSync,
  } = useAuth();

  const isAdmin = user ? canManageConnectors(user.role) : false;
  const apiBaseUrl =
    (import.meta.env.VITE_API_BASE_URL as string | undefined) || 'https://api.kavach.jyotirmoyb.com';

  const [selectedConnectorId, setSelectedConnectorId] = useState<string | null>(
    () => connectors[0]?.id ?? null,
  );
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingConnector, setEditingConnector] = useState<ConnectorRecord | null>(null);
  const [awsGuideTab, setAwsGuideTab] = useState<'iam' | 'trust' | 'eventbridge'>('iam');
  const [defenderGuideTab, setDefenderGuideTab] = useState<'cloud' | 'endpoint' | 'cli'>('cloud');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const templateImportRef = useRef<HTMLInputElement | null>(null);
  const [formValues, setFormValues] = useState<ConnectorFormValues>(() => {
    const initialType = connectorDescriptors[0]?.type ?? 'generic';
    return {
      type: initialType,
      name: '',
      owner_group_id: teams[0]?.id ?? '',
      schedule: 'manual',
      api_token: '',
      access_key: '',
      secret_key: '',
      external_id: '',
      webhook_secret: '',
      entra_tenant_id: '',
      entra_client_id: '',
      entra_client_secret: '',
      falcon_cloud: 'us-1',
      falcon_client_id: '',
      falcon_client_secret: '',
      generic_api_key: '',
      generic_bearer_token: '',
      generic_basic_username: '',
      generic_basic_password: '',
      generic_oauth_client_id: '',
      generic_oauth_client_secret: '',
      generic_webhook_secret: '',
      configJson: defaultConfigJsonForType(initialType),
    };
  });
  const [formErrors, setFormErrors] = useState<ConnectorFormErrors>({});
  const [submitting, setSubmitting] = useState(false);
  const [busyConnectorId, setBusyConnectorId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(
    null,
  );

  const handleCopyText = async (key: string, text: string) => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        setCopiedKey(key);
        window.setTimeout(() => {
          setCopiedKey((current) => (current === key ? null : current));
        }, 1800);
      }
    } catch {
      // Clipboard API unavailable in restricted context
    }
  };

  useEffect(() => {
    void refreshConnectors().catch(() => undefined);
    void refreshMappingTemplates().catch(() => undefined);
  }, [refreshConnectors, refreshMappingTemplates]);

  useEffect(() => {
    if (!selectedConnectorId && connectors.length > 0) {
      setSelectedConnectorId(connectors[0]!.id);
    }
  }, [connectors, selectedConnectorId]);

  useEffect(() => {
    if (!selectedConnectorId) return;
    void loadConnectorRuns(selectedConnectorId).catch(() => undefined);
  }, [loadConnectorRuns, selectedConnectorId]);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setDrawerOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen]);

  const teamNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const team of teams) {
      map.set(team.id, team.name);
    }
    return map;
  }, [teams]);

  const selectedConnector = useMemo(
    () => connectors.find((item) => item.id === selectedConnectorId) ?? null,
    [connectors, selectedConnectorId],
  );

  const selectedRuns = useMemo(
    () =>
      syncRuns
        .filter((run) => run.connector_id === selectedConnectorId)
        .sort((a, b) => b.created_at.localeCompare(a.created_at)),
    [selectedConnectorId, syncRuns],
  );

  const activeDescriptor = useMemo(
    () =>
      connectorDescriptors.find((item) => item.type === formValues.type) ??
      connectorDescriptors[0] ??
      null,
    [connectorDescriptors, formValues.type],
  );

  const stats = useMemo(() => {
    const activeCount = connectors.filter((c) => c.status === 'active').length;
    const attentionCount = connectors.filter((c) => c.status !== 'active').length;
    const resumableCount = syncRuns.filter((r) => r.status === 'partial').length;
    return {
      total: connectors.length,
      activeCount,
      attentionCount,
      resumableCount,
    };
  }, [connectors, syncRuns]);

  const openCreateForm = (preferredType?: string) => {
    const nextType = preferredType ?? connectorDescriptors[0]?.type ?? 'generic';
    setEditingConnector(null);
    setFormErrors({});
    setAwsGuideTab('iam');
    setDefenderGuideTab('cloud');
    setFormValues({
      type: nextType,
      name: '',
      owner_group_id: teams[0]?.id ?? '',
      schedule: 'manual',
      api_token: '',
      access_key: '',
      secret_key: '',
      external_id: nextType === 'aws_inspector' ? generateSecureExternalId() : '',
      webhook_secret: '',
      entra_tenant_id: '',
      entra_client_id: '',
      entra_client_secret: '',
      falcon_cloud: 'us-1',
      falcon_client_id: '',
      falcon_client_secret: '',
      generic_api_key: '',
      generic_bearer_token: '',
      generic_basic_username: '',
      generic_basic_password: '',
      generic_oauth_client_id: '',
      generic_oauth_client_secret: '',
      generic_webhook_secret: '',
      configJson: defaultConfigJsonForType(nextType),
    });
    setDrawerOpen(true);
  };

  const openEditForm = (connector: ConnectorRecord) => {
    setEditingConnector(connector);
    setFormErrors({});
    setAwsGuideTab('iam');
    setDefenderGuideTab('cloud');
    const resolvedCloud = resolveCrowdStrikeCloudOption(
      typeof connector.config?.cloud === 'string'
        ? connector.config.cloud
        : typeof connector.config?.base_url === 'string'
          ? connector.config.base_url
          : undefined,
    );
    setFormValues({
      type: connector.type,
      name: connector.name,
      owner_group_id: connector.owner_group_id,
      schedule: connector.schedule,
      // Write-only credentials: never pre-populated from the server.
      api_token: '',
      access_key: '',
      secret_key: '',
      external_id: '',
      webhook_secret: '',
      entra_tenant_id: '',
      entra_client_id: '',
      entra_client_secret: '',
      falcon_cloud: resolvedCloud.id,
      falcon_client_id: '',
      falcon_client_secret: '',
      generic_api_key: '',
      generic_bearer_token: '',
      generic_basic_username: '',
      generic_basic_password: '',
      generic_oauth_client_id: '',
      generic_oauth_client_secret: '',
      generic_webhook_secret: '',
      configJson: JSON.stringify(connector.config ?? {}, null, 2),
    });
    setDrawerOpen(true);
  };

  const handleFormSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const errors = validateConnectorForm(formValues, connectors, editingConnector?.id ?? null);
    setFormErrors(errors);
    if (Object.keys(errors).length > 0) {
      return;
    }

    setSubmitting(true);
    setFeedback(null);
    try {
      if (editingConnector) {
        const updated = await updateConnector(editingConnector.id, formValues);
        setSelectedConnectorId(updated.id);
        setFeedback({
          kind: 'success',
          message: `Updated connector "${updated.name}".`,
        });
      } else {
        const created = await createConnector(formValues);
        setSelectedConnectorId(created.id);
        setFeedback({
          kind: 'success',
          message: `Created connector "${created.name}" with encrypted write-only credentials.`,
        });
      }
      setFormValues((prev) => ({
        ...prev,
        api_token: '',
        access_key: '',
        secret_key: '',
        external_id: '',
        webhook_secret: '',
        entra_tenant_id: '',
        entra_client_id: '',
        entra_client_secret: '',
        falcon_client_id: '',
        falcon_client_secret: '',
        generic_api_key: '',
        generic_bearer_token: '',
        generic_basic_username: '',
        generic_basic_password: '',
        generic_oauth_client_id: '',
        generic_oauth_client_secret: '',
        generic_webhook_secret: '',
      }));
      setDrawerOpen(false);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to save connector.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleTemplateCardExport = async (templateId: string) => {
    try {
      const exported = await exportMappingTemplate(templateId);
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${exported.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-template.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setFeedback({
        kind: 'success',
        message: `Exported mapping template "${exported.name}" as credential-free JSON.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to export mapping template.',
      });
    }
  };

  const handleTemplateCardImport = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Template file must contain a JSON object.');
      }
      const imported = await importMappingTemplate(parsed as Record<string, unknown>);
      setFeedback({
        kind: 'success',
        message: `Imported tenant mapping template "${imported.name}".`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to import mapping template.',
      });
    }
  };

  const handleTemplateCardDelete = async (templateId: string, templateName: string) => {
    try {
      await deleteMappingTemplate(templateId);
      setFeedback({
        kind: 'success',
        message: `Deleted mapping template "${templateName}".`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to delete mapping template.',
      });
    }
  };

  const handleTestConnector = async (connector: ConnectorRecord) => {
    setBusyConnectorId(connector.id);
    setFeedback(null);
    try {
      const result = await testConnector(connector.id);
      setFeedback({
        kind: result.ok ? 'success' : 'error',
        message: `${connector.name}: ${result.message} (${result.latency_ms} ms)`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Credential validation failed.',
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  const handleToggleStatus = async (connector: ConnectorRecord) => {
    const disable = connector.status !== 'disabled';
    setBusyConnectorId(connector.id);
    setFeedback(null);
    try {
      const updated = await toggleConnectorStatus(connector.id, disable);
      setFeedback({
        kind: 'success',
        message: `Connector "${updated.name}" is now ${formatConnectorStatusLabel(updated.status).toLowerCase()}.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to update connector status.',
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  const handleRunNow = async (
    connector: ConnectorRecord,
    resumeRunId?: string,
    sources?: string[],
  ) => {
    setBusyConnectorId(connector.id);
    setSelectedConnectorId(connector.id);
    setFeedback(null);
    try {
      const run = await triggerConnectorSync(connector.id, { resumeRunId, sources });
      const sourceLabel = sources && sources.length > 0 ? ` (${sources.join(', ')})` : '';
      setFeedback({
        kind: run.status === 'failed' ? 'error' : 'success',
        message:
          run.status === 'partial'
            ? `${connector.name}${sourceLabel}: checkpoint saved (${run.new_count} new, ${run.updated_count} updated). Use Resume to finish remaining pages.`
            : `${connector.name}${sourceLabel}: sync ${run.status} — ${run.new_count} new, ${run.updated_count} updated, ${run.closed_count} closed, ${run.failed_count} failed.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Sync execution failed.',
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  return (
    <section aria-labelledby="connectors-heading" className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 id="connectors-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Connectors
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Configure read-only external vulnerability feeds with encrypted write-only credentials and
            resumable sync checkpoints.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {!isAdmin && (
            <span className="text-xs font-medium text-slate-500">Read-only auditor view</span>
          )}
          {isAdmin && (
            <button
              type="button"
              onClick={() => openCreateForm()}
              className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              <Plus className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Add connector</span>
            </button>
          )}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Configured Connectors
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {stats.total}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Active</p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-700">
            {stats.activeCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Disabled / Error
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-700">
            {stats.attentionCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Resumable Checkpoints
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-amber-700">
            {stats.resumableCount}
          </p>
        </div>
      </div>

      {feedback && (
        <div
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          aria-live="polite"
          className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${
            feedback.kind === 'error'
              ? 'border-rose-200 bg-rose-50 text-rose-800'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800'
          }`}
        >
          <span>{feedback.message}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            aria-label="Dismiss message"
            className="text-current opacity-70 hover:opacity-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}

      {connectorAlerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-amber-300 bg-amber-50/90 px-5 py-4 text-sm text-amber-950"
        >
          <div className="flex items-center gap-2 font-semibold text-amber-900">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
            <span>
              {connectorAlerts.length} Scheduled Sync{' '}
              {connectorAlerts.length === 1 ? 'Alert' : 'Alerts'} Requiring Attention
            </span>
          </div>
          <ul className="mt-3 divide-y divide-amber-200/80">
            {connectorAlerts.map((alert) => (
              <li
                key={alert.id}
                className="flex flex-col gap-2 py-2.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <p className="font-medium text-amber-950">
                    {alert.connector_name ?? alert.connector_id.slice(0, 8)} ·{' '}
                    <span className="font-normal text-amber-800">
                      {formatConnectorAlertTypeLabel(alert.alert_type)} ({alert.consecutive_failures}{' '}
                      {alert.consecutive_failures === 1 ? 'failure' : 'consecutive failures'})
                    </span>
                  </p>
                  <p className="mt-0.5 text-xs text-amber-900/90">{alert.message}</p>
                </div>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => {
                      void acknowledgeConnectorAlert(alert.id)
                        .then(() =>
                          setFeedback({
                            kind: 'success',
                            message: `Acknowledged scheduler alert for ${alert.connector_name ?? 'connector'}.`,
                          }),
                        )
                        .catch((err) =>
                          setFeedback({
                            kind: 'error',
                            message:
                              err instanceof Error ? err.message : 'Failed to acknowledge alert.',
                          }),
                        );
                    }}
                    className="inline-flex min-h-8 shrink-0 items-center gap-1 rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-medium text-amber-900 hover:bg-amber-100"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Acknowledge</span>
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Connectors Table */}
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Tenant Connectors</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Credentials are encrypted at rest and never exposed after save. Select a connector to
              inspect its sync history.
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500">
            {connectors.length} total
          </span>
        </div>

        {connectors.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-900">No connectors configured yet</p>
            <p className="mt-1 text-sm text-slate-600">
              Add a connector with read-only credentials to begin automated asset and finding syncs.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
                <tr>
                  <th scope="col" className="px-5 py-3">
                    Connector
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Owner Group
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Schedule
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Last Success
                  </th>
                  <th scope="col" className="px-5 py-3 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {connectors.map((connector) => {
                  const isSelected = connector.id === selectedConnectorId;
                  const isBusy = busyConnectorId === connector.id;
                  const groupLabel =
                    teamNameById.get(connector.owner_group_id) ?? connector.owner_group_id.slice(0, 8);
                  return (
                    <tr
                      key={connector.id}
                      className={isSelected ? 'bg-slate-50/90' : 'hover:bg-slate-50/60'}
                    >
                      <td className="px-5 py-4 align-top">
                        <button
                          type="button"
                          onClick={() => setSelectedConnectorId(connector.id)}
                          className="text-left focus:outline-none focus:underline"
                        >
                          <span className="block font-medium text-slate-900">{connector.name}</span>
                          <span className="mt-0.5 block font-mono text-xs text-slate-500">
                            {connector.type} · key:{connector.credentials_key_id}
                          </span>
                        </button>
                        {connector.last_error && (
                          <p className="mt-1 text-xs text-rose-700">{connector.last_error}</p>
                        )}
                        {(connector.consecutive_failures ?? 0) > 0 && (
                          <p className="mt-0.5 font-mono text-xs text-amber-800">
                            {connector.consecutive_failures} failed{' '}
                            {connector.consecutive_failures === 1 ? 'attempt' : 'attempts'}
                            {connector.next_retry_at
                              ? ` · next retry ${formatTimestamp(connector.next_retry_at)}`
                              : ''}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-4 align-top text-slate-700">{groupLabel}</td>
                      <td className="px-4 py-4 align-top">
                        <span className={`text-xs ${statusTextClass(connector.status)}`}>
                          {formatConnectorStatusLabel(connector.status)}
                        </span>
                      </td>
                      <td className="px-4 py-4 align-top text-slate-700 whitespace-nowrap">
                        {formatScheduleLabel(connector.schedule)}
                      </td>
                      <td className="px-4 py-4 align-top font-mono text-xs tabular-nums text-slate-600 whitespace-nowrap">
                        {formatTimestamp(connector.last_success_at)}
                      </td>
                      <td className="px-5 py-4 align-top">
                        <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setSelectedConnectorId(connector.id)}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <History className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>History</span>
                          </button>

                          {isAdmin && (
                            <>
                              <button
                                type="button"
                                disabled={isBusy || connector.status === 'disabled'}
                                onClick={() => void handleRunNow(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md bg-slate-900 px-2 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                              >
                                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Run now</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleTestConnector(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Test</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => openEditForm(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Edit</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleToggleStatus(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                {connector.status === 'disabled' ? (
                                  <>
                                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>Enable</span>
                                  </>
                                ) : (
                                  <>
                                    <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>Disable</span>
                                  </>
                                )}
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Sync History Panel */}
      {selectedConnector && (
        <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
          <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Sync History · {selectedConnector.name}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Idempotent run counts and persisted cursor checkpoints (40s serverless budget per
                invocation).
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {isAdmin &&
                selectedConnector.type === 'microsoft_defender' &&
                selectedConnector.status !== 'disabled' && (
                  <>
                    <button
                      type="button"
                      disabled={busyConnectorId === selectedConnector.id}
                      onClick={() =>
                        void handleRunNow(selectedConnector, undefined, ['defender_cloud'])
                      }
                      className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                    >
                      <Play className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Sync Cloud only</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyConnectorId === selectedConnector.id}
                      onClick={() =>
                        void handleRunNow(selectedConnector, undefined, ['defender_endpoint'])
                      }
                      className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                    >
                      <Play className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Sync Endpoint only</span>
                    </button>
                  </>
                )}
              <button
                type="button"
                onClick={() => void loadConnectorRuns(selectedConnector.id).catch(() => undefined)}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          {selectedRuns.length === 0 ? (
            <div className="px-6 py-10 text-center text-sm text-slate-600">
              No sync runs recorded for this connector yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
                <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
                  <tr>
                    <th scope="col" className="px-5 py-3">
                      Status
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Started / Finished
                    </th>
                    <th scope="col" className="px-3 py-3 text-right">
                      New
                    </th>
                    <th scope="col" className="px-3 py-3 text-right">
                      Updated
                    </th>
                    <th scope="col" className="px-3 py-3 text-right">
                      Closed
                    </th>
                    <th scope="col" className="px-3 py-3 text-right">
                      Failed
                    </th>
                    <th scope="col" className="px-5 py-3">
                      Cursor / Error Summary
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {selectedRuns.map((run) => {
                    const canResume =
                      isAdmin &&
                      selectedConnector.status !== 'disabled' &&
                      (run.status === 'partial' || run.status === 'failed') &&
                      Boolean(run.cursor);
                    return (
                      <tr key={run.id} className="hover:bg-slate-50/50">
                        <td className="px-5 py-3.5 align-top whitespace-nowrap">
                          <span className={`text-xs ${syncStatusTextClass(run.status)}`}>
                            {formatSyncStatusLabel(run.status)}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 align-top font-mono text-xs tabular-nums text-slate-600 whitespace-nowrap">
                          <div>{formatTimestamp(run.started_at)}</div>
                          <div className="text-slate-400">
                            {run.finished_at ? formatTimestamp(run.finished_at) : 'In progress / paused'}
                          </div>
                        </td>
                        <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-900">
                          {run.new_count}
                        </td>
                        <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-700">
                          {run.updated_count}
                        </td>
                        <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-slate-700">
                          {run.closed_count}
                        </td>
                        <td className="px-3 py-3.5 align-top text-right font-mono text-xs tabular-nums text-rose-700">
                          {run.failed_count}
                        </td>
                        <td className="px-5 py-3.5 align-top">
                          <div className="flex flex-col gap-1.5 sm:flex-row sm:items-start sm:justify-between">
                            <div className="space-y-1 text-xs">
                              {run.cursor && (
                                <p className="font-mono text-slate-600">
                                  cursor: {JSON.stringify(run.cursor)}
                                </p>
                              )}
                              {run.error_summary ? (
                                <p
                                  className={
                                    run.status === 'failed' ? 'text-rose-700' : 'text-amber-700'
                                  }
                                >
                                  {run.error_summary}
                                </p>
                              ) : (
                                <p className="text-slate-500">No errors reported</p>
                              )}
                            </div>
                            {canResume && (
                              <button
                                type="button"
                                disabled={busyConnectorId === selectedConnector.id}
                                onClick={() => void handleRunNow(selectedConnector, run.id)}
                                className="inline-flex min-h-8 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-900 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Resume</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Selected AWS Inspector2 Setup Reference Panel */}
      {selectedConnector && selectedConnector.type === 'aws_inspector' && (
        <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
          <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                AWS IAM &amp; EventBridge Setup · {selectedConnector.name}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Copy-paste least-privilege IAM role policy, ExternalId trust policy, and signed
                EventBridge push webhook configuration.
              </p>
            </div>
            <div className="flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 p-0.5">
              {(
                [
                  { id: 'iam', label: 'IAM Policy' },
                  { id: 'trust', label: 'Trust Policy' },
                  { id: 'eventbridge', label: 'EventBridge Push' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setAwsGuideTab(tab.id)}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    awsGuideTab === tab.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-5 space-y-3">
            {awsGuideTab === 'iam' && (
              <>
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs text-slate-600">
                    Attach this read-only inline policy to the cross-account IAM role in each AWS
                    account.
                  </p>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyText('panel-iam', buildAwsInspectorIamPolicyJson())
                    }
                    className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {copiedKey === 'panel-iam' ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-3.5 font-mono text-xs text-slate-100">
                  {buildAwsInspectorIamPolicyJson()}
                </pre>
              </>
            )}

            {awsGuideTab === 'trust' && (
              <>
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs text-slate-600">
                    Configure this Trust Relationship on the IAM role and substitute your saved
                    write-only ExternalId.
                  </p>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyText(
                        'panel-trust',
                        buildAwsInspectorTrustPolicyJson('<YOUR_SAVED_EXTERNAL_ID>'),
                      )
                    }
                    className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {copiedKey === 'panel-trust' ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-3.5 font-mono text-xs text-slate-100">
                  {buildAwsInspectorTrustPolicyJson('<YOUR_SAVED_EXTERNAL_ID>')}
                </pre>
              </>
            )}

            {awsGuideTab === 'eventbridge' && (
              <div className="space-y-3">
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-700">
                      Signed Webhook Endpoint (POST)
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopyText(
                          'panel-webhook-url',
                          buildAwsInspectorWebhookUrl(
                            apiBaseUrl,
                            selectedConnector.tenant_id,
                            selectedConnector.id,
                          ),
                        )
                      }
                      className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {copiedKey === 'panel-webhook-url' ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>Copy URL</span>
                        </>
                      )}
                    </button>
                  </div>
                  <code className="block break-all font-mono text-xs text-slate-900">
                    {buildAwsInspectorWebhookUrl(
                      apiBaseUrl,
                      selectedConnector.tenant_id,
                      selectedConnector.id,
                    )}
                  </code>
                  <p className="text-xs text-slate-600">
                    Sign each EventBridge delivery using a small signing Lambda forwarder (or
                    EventBridge Pipe) sending{' '}
                    <code className="font-mono">X-Kavach-Timestamp</code> (Unix seconds) and{' '}
                    <code className="font-mono">
                      X-Kavach-Signature: sha256=HMAC_SHA256(webhook_secret,
                      &quot;&#123;timestamp&#125;.&#123;raw_body&#125;&quot;)
                    </code>
                    .
                  </p>
                </div>

                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-700">
                    EventBridge Rule Event Pattern
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyText(
                        'panel-eb',
                        buildAwsInspectorEventBridgePatternJson(),
                      )
                    }
                    className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {copiedKey === 'panel-eb' ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy Pattern</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-3.5 font-mono text-xs text-slate-100">
                  {buildAwsInspectorEventBridgePatternJson()}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Selected Microsoft Defender Setup Reference Panel */}
      {selectedConnector && selectedConnector.type === 'microsoft_defender' && (() => {
        const defenderGuide = buildMicrosoftDefenderPermissionsGuide();
        return (
          <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
            <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Microsoft Entra ID &amp; Defender Setup · {selectedConnector.name}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  Minimum read-only permissions required for Defender for Cloud (Azure Resource
                  Graph) and Defender Vulnerability Management / Defender for Endpoint.
                </p>
              </div>
              <div className="flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 p-0.5">
                {(
                  [
                    { id: 'cloud', label: 'Defender for Cloud' },
                    { id: 'endpoint', label: 'Defender Endpoint' },
                    { id: 'cli', label: 'Azure CLI' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setDefenderGuideTab(tab.id)}
                    className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                      defenderGuideTab === tab.id
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-5 space-y-3">
              {defenderGuideTab === 'cloud' && (
                <div className="space-y-3">
                  <p className="text-xs text-slate-600">
                    Token scope:{' '}
                    <code className="font-mono text-slate-900">{defenderGuide.cloudScope}</code>.
                    Assign these read-only Azure RBAC roles to the Entra ID Enterprise Application
                    (Service Principal) at the Management Group or Subscription level:
                  </p>
                  <div className="overflow-x-auto rounded-md border border-slate-200">
                    <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                      <thead className="bg-slate-50 font-semibold text-slate-700">
                        <tr>
                          <th className="px-3.5 py-2">Azure RBAC Role</th>
                          <th className="px-3.5 py-2">Scope</th>
                          <th className="px-3.5 py-2">Purpose</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 bg-white">
                        {defenderGuide.azureRbacRoles.map((item) => (
                          <tr key={item.role}>
                            <td className="px-3.5 py-2 font-mono font-medium text-slate-900">
                              {item.role}
                            </td>
                            <td className="px-3.5 py-2 text-slate-700">{item.scope}</td>
                            <td className="px-3.5 py-2 text-slate-600">{item.purpose}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {defenderGuideTab === 'endpoint' && (
                <div className="space-y-3">
                  <p className="text-xs text-slate-600">
                    Token scope:{' '}
                    <code className="font-mono text-slate-900">{defenderGuide.endpointScope}</code>.
                    Grant these Application permissions under{' '}
                    <span className="font-medium text-slate-800">
                      WindowsDefenderATP (Microsoft Defender for Endpoint)
                    </span>{' '}
                    and click <span className="font-medium text-slate-800">Grant admin consent</span>:
                  </p>
                  <div className="overflow-x-auto rounded-md border border-slate-200">
                    <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                      <thead className="bg-slate-50 font-semibold text-slate-700">
                        <tr>
                          <th className="px-3.5 py-2">Permission</th>
                          <th className="px-3.5 py-2">Type</th>
                          <th className="px-3.5 py-2">Purpose</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 bg-white">
                        {defenderGuide.entraApplicationPermissions.map((item) => (
                          <tr key={item.permission}>
                            <td className="px-3.5 py-2 font-mono font-medium text-slate-900">
                              {item.permission}
                            </td>
                            <td className="px-3.5 py-2 text-slate-700">
                              {item.type} (Admin consent)
                            </td>
                            <td className="px-3.5 py-2 text-slate-600">{item.purpose}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {defenderGuideTab === 'cli' && (
                <>
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs text-slate-600">
                      Copy-paste Azure CLI commands to assign minimum read-only RBAC roles.
                    </p>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopyText('panel-defender-cli', defenderGuide.azureCliSnippet)
                      }
                      className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {copiedKey === 'panel-defender-cli' ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Copy CLI</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-3.5 font-mono text-xs text-slate-100">
                    {defenderGuide.azureCliSnippet}
                  </pre>
                </>
              )}
            </div>
          </div>
        );
      })()}

      {/* Selected CrowdStrike Falcon Spotlight Setup Reference Panel */}
      {selectedConnector && selectedConnector.type === 'crowdstrike_falcon' && (() => {
        const falconGuide = buildCrowdStrikeFalconSetupGuide();
        const activeCloud = resolveCrowdStrikeCloudOption(
          typeof selectedConnector.config?.cloud === 'string'
            ? selectedConnector.config.cloud
            : typeof selectedConnector.config?.base_url === 'string'
              ? selectedConnector.config.base_url
              : undefined,
        );
        return (
          <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
            <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  CrowdStrike Falcon Spotlight Setup · {selectedConnector.name}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  Selected Falcon Cloud:{' '}
                  <code className="font-mono text-slate-900">{activeCloud.baseUrl}</code>
                </p>
              </div>
              <span className="font-mono text-xs text-slate-600">
                Read-only API integration · No Kavach agent
              </span>
            </div>

            <div className="p-5 space-y-4">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 space-y-1.5 text-xs text-slate-700">
                <p className="font-semibold text-slate-900">Agent &amp; API Architecture</p>
                <p>{falconGuide.architectureNote}</p>
                <p className="text-slate-600">{falconGuide.statusSemanticsNote}</p>
              </div>

              <div className="overflow-x-auto rounded-md border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 font-semibold text-slate-700">
                    <tr>
                      <th className="px-3.5 py-2">Falcon API Client Scope</th>
                      <th className="px-3.5 py-2">Permission</th>
                      <th className="px-3.5 py-2">Requirement</th>
                      <th className="px-3.5 py-2">Purpose</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {falconGuide.scopes.map((item) => (
                      <tr key={item.scope}>
                        <td className="px-3.5 py-2 font-mono font-medium text-slate-900">
                          {item.scope}
                        </td>
                        <td className="px-3.5 py-2 font-medium text-emerald-700">
                          {item.permission} only (No Write)
                        </td>
                        <td className="px-3.5 py-2 text-slate-700">
                          {item.required ? 'Required' : 'Optional'}
                        </td>
                        <td className="px-3.5 py-2 text-slate-600">{item.purpose}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Selected Generic Connector Setup Reference Panel */}
      {selectedConnector && selectedConnector.type === 'generic' && (() => {
        const cfg = selectedConnector.config ?? {};
        const mode = String(cfg.mode ?? 'rest_pull');
        const authObj =
          cfg.auth && typeof cfg.auth === 'object' && !Array.isArray(cfg.auth)
            ? (cfg.auth as Record<string, unknown>)
            : {};
        const pagObj =
          cfg.pagination && typeof cfg.pagination === 'object' && !Array.isArray(cfg.pagination)
            ? (cfg.pagination as Record<string, unknown>)
            : {};
        const allowedHosts = Array.isArray(cfg.allowed_hosts)
          ? (cfg.allowed_hosts as string[]).join(', ')
          : '—';
        const webhookUrl = buildGenericWebhookUrl(
          apiBaseUrl,
          selectedConnector.tenant_id,
          selectedConnector.id,
        );
        return (
          <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
            <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Generic Connector Summary · {selectedConnector.name}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  Mode: <code className="font-mono text-slate-900">{mode}</code> · Auth:{' '}
                  <code className="font-mono text-slate-900">{String(authObj.type ?? 'none')}</code>
                  {mode === 'rest_pull' && (
                    <>
                      {' '}
                      · Pagination:{' '}
                      <code className="font-mono text-slate-900">
                        {String(pagObj.style ?? 'none')}
                      </code>
                    </>
                  )}
                </p>
              </div>
              {isAdmin && (
                <button
                  type="button"
                  onClick={() => openEditForm(selectedConnector)}
                  className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Open Mapping Builder</span>
                </button>
              )}
            </div>
            <div className="p-5 space-y-3 text-xs text-slate-700">
              {mode === 'webhook' ? (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-800">
                      Signed Generic Webhook Endpoint (POST)
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyText('panel-generic-webhook', webhookUrl)}
                      className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {copiedKey === 'panel-generic-webhook' ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" aria-hidden="true" />
                          <span>Copy URL</span>
                        </>
                      )}
                    </button>
                  </div>
                  <code className="block break-all font-mono text-slate-900">{webhookUrl}</code>
                  <p className="text-slate-600">
                    Sign requests with <code className="font-mono">X-Kavach-Timestamp</code> and{' '}
                    <code className="font-mono">
                      X-Kavach-Signature: sha256=HMAC_SHA256(webhook_secret,
                      &quot;timestamp.raw_body&quot;)
                    </code>
                    .
                  </p>
                </div>
              ) : (
                <p>
                  Allowlisted Vendor Hosts:{' '}
                  <code className="font-mono text-slate-900">{allowedHosts}</code>
                </p>
              )}
            </div>
          </div>
        );
      })()}

      {/* Tenant Mapping Templates Panel */}
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Tenant Mapping Templates (Generic Connectors)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Reusable, credential-free JSONPath mapping definitions scoped to this tenant. Export
              or import JSON across environments.
            </p>
          </div>
          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => templateImportRef.current?.click()}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Import Template JSON</span>
              </button>
              <input
                ref={templateImportRef}
                type="file"
                accept=".json,application/json"
                onChange={(event) => void handleTemplateCardImport(event)}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => openCreateForm('generic')}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>New Generic Connector</span>
              </button>
            </div>
          )}
        </div>

        {mappingTemplates.length === 0 ? (
          <div className="px-6 py-8 text-center text-sm text-slate-600">
            No saved mapping templates yet. Open the Generic Connector builder to save or import a
            reusable template.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold uppercase tracking-wide text-slate-600">
                <tr>
                  <th className="px-5 py-2.5">Template</th>
                  <th className="px-4 py-2.5">Mode</th>
                  <th className="px-4 py-2.5">Vendor Hint</th>
                  <th className="px-4 py-2.5">Updated</th>
                  <th className="px-5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {mappingTemplates.map((tpl) => (
                  <tr key={tpl.id} className="hover:bg-slate-50/50">
                    <td className="px-5 py-3">
                      <span className="block font-medium text-slate-900">{tpl.name}</span>
                      {tpl.description && (
                        <span className="block text-[11px] text-slate-500">{tpl.description}</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-700">{tpl.mode}</td>
                    <td className="px-4 py-3 text-slate-600">{tpl.vendor_hint ?? '—'}</td>
                    <td className="px-4 py-3 font-mono text-slate-500">
                      {formatTimestamp(tpl.updated_at)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleTemplateCardExport(tpl.id)}
                          className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          <span>Export</span>
                        </button>
                        {isAdmin && (
                          <button
                            type="button"
                            onClick={() => void handleTemplateCardDelete(tpl.id, tpl.name)}
                            className="inline-flex min-h-7 items-center gap-1 rounded border border-rose-200 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                          >
                            <Trash2 className="h-3 w-3" aria-hidden="true" />
                            <span>Delete</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add / Edit Connector Dialog */}
      {drawerOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-end bg-slate-900/40"
          role="dialog"
          aria-modal="true"
          aria-labelledby="connector-dialog-title"
        >
          <div
            className={`flex h-full w-full flex-col bg-white border-l border-slate-200 shadow-xl ${
              formValues.type.trim().toLowerCase() === 'generic' ? 'max-w-2xl' : 'max-w-lg'
            }`}
          >
            <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
              <div>
                <h2
                  id="connector-dialog-title"
                  className="text-base font-semibold text-slate-900"
                >
                  {editingConnector ? `Edit Connector · ${editingConnector.name}` : 'Add Connector'}
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  Credentials are write-only and encrypted at rest using AES-256-GCM.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close connector form"
                className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>

            <form
              onSubmit={(event) => void handleFormSubmit(event)}
              className="flex-1 overflow-y-auto px-6 py-5 space-y-5"
            >
              <div>
                <label
                  htmlFor="connector-type"
                  className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
                >
                  Connector Type
                </label>
                <select
                  id="connector-type"
                  disabled={Boolean(editingConnector)}
                  value={formValues.type}
                  onChange={(event) => {
                    const nextType = event.target.value;
                    setFormErrors({});
                    setFormValues((prev) => ({
                      ...prev,
                      type: nextType,
                      api_token: '',
                      access_key: '',
                      secret_key: '',
                      external_id:
                        !editingConnector && nextType === 'aws_inspector'
                          ? generateSecureExternalId()
                          : '',
                      webhook_secret: '',
                      entra_tenant_id: '',
                      entra_client_id: '',
                      entra_client_secret: '',
                      falcon_cloud: 'us-1',
                      falcon_client_id: '',
                      falcon_client_secret: '',
                      generic_api_key: '',
                      generic_bearer_token: '',
                      generic_basic_username: '',
                      generic_basic_password: '',
                      generic_oauth_client_id: '',
                      generic_oauth_client_secret: '',
                      generic_webhook_secret: '',
                      configJson: editingConnector
                        ? prev.configJson
                        : defaultConfigJsonForType(nextType),
                    }));
                  }}
                  className="mt-1.5 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none disabled:bg-slate-100 disabled:text-slate-500"
                >
                  {connectorDescriptors.map((desc) => (
                    <option key={desc.type} value={desc.type}>
                      {desc.display_name} ({desc.type})
                    </option>
                  ))}
                </select>
                {activeDescriptor && (
                  <p className="mt-1.5 text-xs text-slate-500">
                    {activeDescriptor.read_only_guidance} Allowed hosts:{' '}
                    <span className="font-mono">{activeDescriptor.allowed_hosts.join(', ')}</span>
                  </p>
                )}
              </div>

              <div>
                <label
                  htmlFor="connector-name"
                  className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
                >
                  Display Name
                </label>
                <input
                  id="connector-name"
                  type="text"
                  required
                  value={formValues.name}
                  onChange={(event) =>
                    setFormValues((prev) => ({ ...prev, name: event.target.value }))
                  }
                  placeholder="e.g., Production Cloud Feed"
                  className="mt-1.5 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {formErrors.name && (
                  <p className="mt-1 text-xs text-rose-700">{formErrors.name}</p>
                )}
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="connector-group"
                    className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
                  >
                    Owner Group
                  </label>
                  <select
                    id="connector-group"
                    required
                    value={formValues.owner_group_id}
                    onChange={(event) =>
                      setFormValues((prev) => ({ ...prev, owner_group_id: event.target.value }))
                    }
                    className="mt-1.5 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                  >
                    {teams.length === 0 && !formValues.owner_group_id && (
                      <option value="">No groups loaded</option>
                    )}
                    {formValues.owner_group_id &&
                      !teams.some((team) => team.id === formValues.owner_group_id) && (
                        <option value={formValues.owner_group_id}>
                          Group ({formValues.owner_group_id.slice(0, 8)})
                        </option>
                      )}
                    {teams.map((team) => (
                      <option key={team.id} value={team.id}>
                        {team.name}
                      </option>
                    ))}
                  </select>
                  {formErrors.owner_group_id && (
                    <p className="mt-1 text-xs text-rose-700">{formErrors.owner_group_id}</p>
                  )}
                </div>

                <div>
                  <label
                    htmlFor="connector-schedule"
                    className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
                  >
                    Sync Schedule
                  </label>
                  <select
                    id="connector-schedule"
                    value={formValues.schedule}
                    onChange={(event) =>
                      setFormValues((prev) => ({
                        ...prev,
                        schedule: event.target.value as ConnectorSchedule,
                      }))
                    }
                    className="mt-1.5 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                  >
                    {CONNECTOR_SCHEDULES.map((item) => (
                      <option key={item.value} value={item.value}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-3">
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-700">
                  <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Read-Only Credentials (Write-Only)</span>
                </div>

                {formValues.type.trim().toLowerCase() === 'generic' ? (
                  <GenericConnectorBuilder
                    formValues={formValues}
                    formErrors={formErrors}
                    editingConnector={editingConnector}
                    apiBaseUrl={apiBaseUrl}
                    tenantId={tenant?.id ?? user?.organization_id ?? '<TENANT_ID>'}
                    mappingTemplates={mappingTemplates}
                    onChangeFormValues={setFormValues}
                    onPreviewMapping={previewGenericMapping}
                    onSaveTemplate={createMappingTemplate}
                    onExportTemplate={exportMappingTemplate}
                    onImportTemplate={importMappingTemplate}
                    onTestRunConnector={
                      editingConnector
                        ? async () => {
                            await handleTestConnector(editingConnector);
                            await handleRunNow(editingConnector);
                          }
                        : undefined
                    }
                  />
                ) : formValues.type.trim().toLowerCase() === 'crowdstrike_falcon' ? (() => {
                  const falconGuide = buildCrowdStrikeFalconSetupGuide();
                  return (
                    <>
                      <p className="text-xs text-slate-600">
                        {editingConnector
                          ? 'Saved Falcon OAuth2 credentials are encrypted and never displayed. Leave both fields blank to keep saved credentials, or enter both to rotate them.'
                          : 'Enter OAuth2 client credentials for a read-only CrowdStrike Falcon API client. Credentials are encrypted on save and never returned.'}
                      </p>

                      <div className="rounded-md border border-slate-200 bg-white p-3 space-y-1 text-[11px] text-slate-700">
                        <p className="font-semibold text-slate-900">
                          Falcon sensors are the endpoint agent; Kavach only reads results via API.
                        </p>
                        <p className="text-slate-600">
                          Required Falcon API Client scopes:{' '}
                          <span className="font-mono font-semibold text-slate-900">
                            Spotlight vulnerabilities: Read
                          </span>{' '}
                          (and optionally{' '}
                          <span className="font-mono font-semibold text-slate-900">Hosts: Read</span>{' '}
                          if used). Grant <span className="font-semibold">zero write scopes</span>.
                        </p>
                      </div>

                      <div className="space-y-3">
                        <div>
                          <label
                            htmlFor="connector-falcon-cloud"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Falcon Cloud Region (Allowlisted Base URL)
                          </label>
                          <select
                            id="connector-falcon-cloud"
                            value={formValues.falcon_cloud}
                            onChange={(event) => {
                              const nextCloudId = event.target.value;
                              const cloudOpt = resolveCrowdStrikeCloudOption(nextCloudId);
                              setFormValues((prev) => {
                                const parsed = parseConnectorConfigJson(prev.configJson);
                                const nextCfg = {
                                  ...(parsed.config ?? {}),
                                  cloud: cloudOpt.id,
                                  base_url: cloudOpt.baseUrl,
                                };
                                return {
                                  ...prev,
                                  falcon_cloud: cloudOpt.id,
                                  configJson: JSON.stringify(nextCfg, null, 2),
                                };
                              });
                            }}
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          >
                            {CROWDSTRIKE_FALCON_CLOUDS.map((cloud) => (
                              <option key={cloud.id} value={cloud.id}>
                                {cloud.label}
                              </option>
                            ))}
                          </select>
                          {formErrors.falcon_cloud && (
                            <p className="mt-1 text-xs text-rose-700">{formErrors.falcon_cloud}</p>
                          )}
                        </div>

                        <div>
                          <label
                            htmlFor="connector-falcon-client-id"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Falcon OAuth2 Client ID
                          </label>
                          <input
                            id="connector-falcon-client-id"
                            type="text"
                            autoComplete="off"
                            required={!editingConnector}
                            value={formValues.falcon_client_id}
                            onChange={(event) =>
                              setFormValues((prev) => ({
                                ...prev,
                                falcon_client_id: event.target.value,
                              }))
                            }
                            placeholder={
                              editingConnector
                                ? 'Leave blank to keep saved Client ID'
                                : '32-char Falcon API Client ID'
                            }
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          />
                          {formErrors.falcon_client_id && (
                            <p className="mt-1 text-xs text-rose-700">
                              {formErrors.falcon_client_id}
                            </p>
                          )}
                        </div>

                        <div>
                          <label
                            htmlFor="connector-falcon-client-secret"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Falcon OAuth2 Client Secret
                          </label>
                          <input
                            id="connector-falcon-client-secret"
                            type="password"
                            autoComplete="new-password"
                            required={!editingConnector}
                            value={formValues.falcon_client_secret}
                            onChange={(event) =>
                              setFormValues((prev) => ({
                                ...prev,
                                falcon_client_secret: event.target.value,
                              }))
                            }
                            placeholder={
                              editingConnector
                                ? 'Leave blank to keep saved Client Secret'
                                : 'Falcon API Client Secret'
                            }
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          />
                          {formErrors.falcon_client_secret && (
                            <p className="mt-1 text-xs text-rose-700">
                              {formErrors.falcon_client_secret}
                            </p>
                          )}
                        </div>

                        <p className="text-[11px] text-slate-500">
                          {falconGuide.statusSemanticsNote}
                        </p>
                      </div>
                    </>
                  );
                })() : formValues.type.trim().toLowerCase() === 'microsoft_defender' ? (() => {
                  const defenderGuide = buildMicrosoftDefenderPermissionsGuide(
                    formValues.entra_client_id,
                  );
                  return (
                    <>
                      <p className="text-xs text-slate-600">
                        {editingConnector
                          ? 'Saved Entra ID client credentials are encrypted and never displayed. Leave all three fields blank to keep saved credentials, or enter all three to rotate them.'
                          : 'Register an Entra ID application with read-only permissions for Defender for Cloud (Azure Resource Graph) and/or Defender Vulnerability Management. Credentials are encrypted on save and never returned.'}
                      </p>
                      <div className="space-y-3">
                        <div>
                          <label
                            htmlFor="connector-entra-tenant-id"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Entra Directory (Tenant) ID
                          </label>
                          <input
                            id="connector-entra-tenant-id"
                            type="text"
                            autoComplete="off"
                            required={!editingConnector}
                            value={formValues.entra_tenant_id}
                            onChange={(event) =>
                              setFormValues((prev) => ({
                                ...prev,
                                entra_tenant_id: event.target.value,
                              }))
                            }
                            placeholder={
                              editingConnector
                                ? 'Leave blank to keep saved Tenant ID'
                                : '00000000-0000-0000-0000-000000000000'
                            }
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          />
                          {formErrors.entra_tenant_id && (
                            <p className="mt-1 text-xs text-rose-700">
                              {formErrors.entra_tenant_id}
                            </p>
                          )}
                        </div>

                        <div>
                          <label
                            htmlFor="connector-entra-client-id"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Entra Application (Client) ID
                          </label>
                          <input
                            id="connector-entra-client-id"
                            type="text"
                            autoComplete="off"
                            required={!editingConnector}
                            value={formValues.entra_client_id}
                            onChange={(event) =>
                              setFormValues((prev) => ({
                                ...prev,
                                entra_client_id: event.target.value,
                              }))
                            }
                            placeholder={
                              editingConnector
                                ? 'Leave blank to keep saved Client ID'
                                : '11111111-1111-1111-1111-111111111111'
                            }
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          />
                          {formErrors.entra_client_id && (
                            <p className="mt-1 text-xs text-rose-700">
                              {formErrors.entra_client_id}
                            </p>
                          )}
                        </div>

                        <div>
                          <label
                            htmlFor="connector-entra-client-secret"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Entra Client Secret Value
                          </label>
                          <input
                            id="connector-entra-client-secret"
                            type="password"
                            autoComplete="new-password"
                            required={!editingConnector}
                            value={formValues.entra_client_secret}
                            onChange={(event) =>
                              setFormValues((prev) => ({
                                ...prev,
                                entra_client_secret: event.target.value,
                              }))
                            }
                            placeholder={
                              editingConnector
                                ? 'Leave blank to keep saved Client Secret'
                                : 'Entra ID app client secret value'
                            }
                            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                          />
                          {formErrors.entra_client_secret && (
                            <p className="mt-1 text-xs text-rose-700">
                              {formErrors.entra_client_secret}
                            </p>
                          )}
                        </div>

                        {/* Minimum Read-Only Permissions Setup Guide */}
                        <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-800">
                              Minimum Read-Only Permissions
                            </span>
                            <div className="flex items-center gap-1">
                              {(
                                [
                                  { id: 'cloud', label: 'Cloud RBAC' },
                                  { id: 'endpoint', label: 'Endpoint API' },
                                  { id: 'cli', label: 'Azure CLI' },
                                ] as const
                              ).map((tab) => (
                                <button
                                  key={tab.id}
                                  type="button"
                                  onClick={() => setDefenderGuideTab(tab.id)}
                                  className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                                    defenderGuideTab === tab.id
                                      ? 'bg-slate-900 text-white'
                                      : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                                  }`}
                                >
                                  {tab.label}
                                </button>
                              ))}
                            </div>
                          </div>

                          {defenderGuideTab === 'cloud' && (
                            <div className="space-y-1.5 text-[11px] text-slate-600">
                              <p>
                                Scope:{' '}
                                <code className="font-mono text-slate-900">
                                  {defenderGuide.cloudScope}
                                </code>
                              </p>
                              <ul className="space-y-1 pl-4 list-disc">
                                {defenderGuide.azureRbacRoles.map((item) => (
                                  <li key={item.role}>
                                    <span className="font-mono font-semibold text-slate-900">
                                      {item.role}
                                    </span>{' '}
                                    ({item.scope}) — {item.purpose}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {defenderGuideTab === 'endpoint' && (
                            <div className="space-y-1.5 text-[11px] text-slate-600">
                              <p>
                                Scope:{' '}
                                <code className="font-mono text-slate-900">
                                  {defenderGuide.endpointScope}
                                </code>{' '}
                                (API: <span className="font-medium">WindowsDefenderATP</span>,
                                Application permissions + Admin Consent):
                              </p>
                              <ul className="space-y-1 pl-4 list-disc">
                                {defenderGuide.entraApplicationPermissions.map((item) => (
                                  <li key={item.permission}>
                                    <span className="font-mono font-semibold text-slate-900">
                                      {item.permission}
                                    </span>{' '}
                                    — {item.purpose}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {defenderGuideTab === 'cli' && (
                            <div className="space-y-1.5">
                              <div className="flex items-center justify-between">
                                <span className="text-[11px] text-slate-500">
                                  Assign read-only Azure RBAC roles
                                </span>
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleCopyText(
                                      'drawer-defender-cli',
                                      defenderGuide.azureCliSnippet,
                                    )
                                  }
                                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
                                >
                                  {copiedKey === 'drawer-defender-cli' ? (
                                    <>
                                      <Check
                                        className="h-3 w-3 text-emerald-600"
                                        aria-hidden="true"
                                      />
                                      <span>Copied</span>
                                    </>
                                  ) : (
                                    <>
                                      <Copy className="h-3 w-3" aria-hidden="true" />
                                      <span>Copy</span>
                                    </>
                                  )}
                                </button>
                              </div>
                              <pre className="max-h-44 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                                {defenderGuide.azureCliSnippet}
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>
                    </>
                  );
                })() : formValues.type.trim().toLowerCase() === 'aws_inspector' ? (
                  <>
                    <p className="text-xs text-slate-600">
                      {editingConnector
                        ? 'Cross-account IAM role ExternalId and optional webhook secret are encrypted and never displayed. Leave blank to keep saved credentials, or enter new values to rotate them.'
                        : 'Kavach assumes your read-only cross-account IAM role using sts:ExternalId. Long-lived AWS IAM user keys are never accepted or stored.'}
                    </p>
                    <div className="space-y-3">
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <label
                            htmlFor="connector-external-id"
                            className="block text-xs font-medium text-slate-700"
                          >
                            Cross-Account ExternalId
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setFormValues((prev) => ({
                                ...prev,
                                external_id: generateSecureExternalId(),
                              }))
                            }
                            className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
                          >
                            <Sparkles className="h-3 w-3" aria-hidden="true" />
                            <span>Generate</span>
                          </button>
                        </div>
                        <input
                          id="connector-external-id"
                          type="password"
                          autoComplete="new-password"
                          required={!editingConnector}
                          value={formValues.external_id}
                          onChange={(event) =>
                            setFormValues((prev) => ({ ...prev, external_id: event.target.value }))
                          }
                          placeholder={
                            editingConnector
                              ? 'Leave blank to keep saved ExternalId'
                              : 'kavach-ext-...'
                          }
                          className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                        />
                        {formErrors.external_id && (
                          <p className="mt-1 text-xs text-rose-700">{formErrors.external_id}</p>
                        )}
                      </div>

                      <div>
                        <label
                          htmlFor="connector-webhook-secret"
                          className="block text-xs font-medium text-slate-700"
                        >
                          EventBridge Webhook Secret (Optional, min 24 chars)
                        </label>
                        <input
                          id="connector-webhook-secret"
                          type="password"
                          autoComplete="new-password"
                          value={formValues.webhook_secret}
                          onChange={(event) =>
                            setFormValues((prev) => ({
                              ...prev,
                              webhook_secret: event.target.value,
                            }))
                          }
                          placeholder="Optional HMAC-SHA256 secret for real-time EventBridge push"
                          className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                        />
                        {formErrors.webhook_secret && (
                          <p className="mt-1 text-xs text-rose-700">{formErrors.webhook_secret}</p>
                        )}
                      </div>

                      {/* Copy-Paste AWS Policy & Trust Instructions */}
                      <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-800">
                            AWS Copy-Paste Setup
                          </span>
                          <div className="flex items-center gap-1">
                            {(
                              [
                                { id: 'iam', label: 'IAM Policy' },
                                { id: 'trust', label: 'Trust Policy' },
                                { id: 'eventbridge', label: 'EventBridge' },
                              ] as const
                            ).map((tab) => (
                              <button
                                key={tab.id}
                                type="button"
                                onClick={() => setAwsGuideTab(tab.id)}
                                className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                                  awsGuideTab === tab.id
                                    ? 'bg-slate-900 text-white'
                                    : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                                }`}
                              >
                                {tab.label}
                              </button>
                            ))}
                          </div>
                        </div>

                        {awsGuideTab === 'iam' && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between">
                              <span className="text-[11px] text-slate-500">
                                Least-privilege read-only permissions
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopyText(
                                    'drawer-iam',
                                    buildAwsInspectorIamPolicyJson(),
                                  )
                                }
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
                              >
                                {copiedKey === 'drawer-iam' ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre className="max-h-44 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                              {buildAwsInspectorIamPolicyJson()}
                            </pre>
                          </div>
                        )}

                        {awsGuideTab === 'trust' && (
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between">
                              <span className="text-[11px] text-slate-500">
                                Role trust policy bound to ExternalId
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopyText(
                                    'drawer-trust',
                                    buildAwsInspectorTrustPolicyJson(formValues.external_id),
                                  )
                                }
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
                              >
                                {copiedKey === 'drawer-trust' ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre className="max-h-44 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                              {buildAwsInspectorTrustPolicyJson(formValues.external_id)}
                            </pre>
                          </div>
                        )}

                        {awsGuideTab === 'eventbridge' && (
                          <div className="space-y-2">
                            <p className="text-[11px] text-slate-600">
                              Webhook URL:{' '}
                              <code className="break-all font-mono text-slate-900">
                                {buildAwsInspectorWebhookUrl(
                                  apiBaseUrl,
                                  tenant?.id ?? user?.organization_id ?? '<TENANT_ID>',
                                  editingConnector?.id,
                                )}
                              </code>
                            </p>
                            <div className="flex items-center justify-between">
                              <span className="text-[11px] text-slate-500">
                                EventBridge rule pattern (sign with X-Kavach-Timestamp &amp;
                                X-Kavach-Signature)
                              </span>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopyText(
                                    'drawer-eb',
                                    buildAwsInspectorEventBridgePatternJson(),
                                  )
                                }
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
                              >
                                {copiedKey === 'drawer-eb' ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre className="max-h-40 overflow-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                              {buildAwsInspectorEventBridgePatternJson()}
                            </pre>
                          </div>
                        )}
                      </div>
                    </div>
                  </>
                ) : formValues.type.trim().toLowerCase() === 'tenable' ? (
                  <>
                    <p className="text-xs text-slate-600">
                      {editingConnector
                        ? 'Saved Tenable API keys are encrypted and never displayed. Leave both fields blank to keep existing keys, or enter a new pair to rotate them.'
                        : 'Enter Tenable.io API keys from a dedicated least-privilege service account (export permissions required). Keys are encrypted on save and cannot be read back.'}
                    </p>
                    <div className="space-y-3">
                      <div>
                        <label
                          htmlFor="connector-access-key"
                          className="block text-xs font-medium text-slate-700"
                        >
                          Tenable Access Key
                        </label>
                        <input
                          id="connector-access-key"
                          type="password"
                          autoComplete="new-password"
                          required={!editingConnector}
                          value={formValues.access_key}
                          onChange={(event) =>
                            setFormValues((prev) => ({ ...prev, access_key: event.target.value }))
                          }
                          placeholder={
                            editingConnector ? 'Leave blank to keep saved access key' : 'access_key'
                          }
                          className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                        />
                        {formErrors.access_key && (
                          <p className="mt-1 text-xs text-rose-700">{formErrors.access_key}</p>
                        )}
                      </div>
                      <div>
                        <label
                          htmlFor="connector-secret-key"
                          className="block text-xs font-medium text-slate-700"
                        >
                          Tenable Secret Key
                        </label>
                        <input
                          id="connector-secret-key"
                          type="password"
                          autoComplete="new-password"
                          required={!editingConnector}
                          value={formValues.secret_key}
                          onChange={(event) =>
                            setFormValues((prev) => ({ ...prev, secret_key: event.target.value }))
                          }
                          placeholder={
                            editingConnector ? 'Leave blank to keep saved secret key' : 'secret_key'
                          }
                          className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                        />
                        {formErrors.secret_key && (
                          <p className="mt-1 text-xs text-rose-700">{formErrors.secret_key}</p>
                        )}
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <label htmlFor="connector-api-token" className="block text-xs text-slate-600">
                      {editingConnector
                        ? 'Saved credentials are encrypted and never displayed. Leave blank to keep existing credentials, or enter a new read-only token to replace them.'
                        : 'Enter a read-only API token. This value will be encrypted on save and cannot be read back.'}
                    </label>
                    <input
                      id="connector-api-token"
                      type="password"
                      autoComplete="new-password"
                      required={!editingConnector}
                      value={formValues.api_token}
                      onChange={(event) =>
                        setFormValues((prev) => ({ ...prev, api_token: event.target.value }))
                      }
                      placeholder={
                        editingConnector ? 'Leave blank to keep saved token' : 'ro_token_...'
                      }
                      className="block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                    />
                    {formErrors.api_token && (
                      <p className="text-xs text-rose-700">{formErrors.api_token}</p>
                    )}
                  </>
                )}
              </div>

              <div>
                <label
                  htmlFor="connector-config-json"
                  className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
                >
                  Non-Secret Configuration (JSON)
                </label>
                <textarea
                  id="connector-config-json"
                  rows={5}
                  value={formValues.configJson}
                  onChange={(event) =>
                    setFormValues((prev) => ({ ...prev, configJson: event.target.value }))
                  }
                  className="mt-1.5 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {formErrors.configJson && (
                  <p className="mt-1 text-xs text-rose-700">{formErrors.configJson}</p>
                )}
              </div>

              <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
                <button
                  type="button"
                  onClick={() => setDrawerOpen(false)}
                  className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  {submitting
                    ? 'Saving...'
                    : editingConnector
                      ? 'Save changes'
                      : 'Create connector'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </section>
  );
}
