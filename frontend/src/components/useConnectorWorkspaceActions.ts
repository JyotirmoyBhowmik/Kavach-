import { useCallback, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  formatConnectorStatusLabel,
  validateConnectorForm,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import {
  buildEditConnectorFormValues,
  buildInitialConnectorFormValues,
} from '../lib/connectorFormHelpers';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  ConnectorAlertRecord,
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorRotateCredentialsInput,
  ConnectorTestResult,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  SyncRunRecord,
  TeamRecord,
} from '../types/api';

interface ConnectorWorkspaceActionsArgs {
  connectors: readonly ConnectorRecord[];
  connectorDescriptors: readonly ConnectorDescriptor[];
  teams: readonly TeamRecord[];
  selectedConnectorId: string | null;
  setSelectedConnectorId: (id: string | null) => void;
  refreshConnectors: () => Promise<void>;
  refreshMappingTemplates: () => Promise<void>;
  loadConnectorRuns: (connectorId: string) => Promise<SyncRunRecord[]>;
  createConnector: (values: ConnectorFormValues) => Promise<ConnectorRecord>;
  updateConnector: (id: string, values: ConnectorFormValues) => Promise<ConnectorRecord>;
  rotateConnectorCredentials: (
    id: string,
    payload: ConnectorRotateCredentialsInput,
  ) => Promise<ConnectorRecord>;
  testConnector: (id: string) => Promise<ConnectorTestResult>;
  toggleConnectorStatus: (id: string, disable: boolean) => Promise<ConnectorRecord>;
  triggerConnectorSync: (
    id: string,
    opts?: { resumeRunId?: string; sources?: string[] },
  ) => Promise<SyncRunRecord>;
  acknowledgeConnectorAlert: (alertId: string) => Promise<void>;
  exportMappingTemplate: (id: string) => Promise<MappingTemplateExportPayload>;
  importMappingTemplate: (payload: Record<string, unknown>) => Promise<MappingTemplateRecord>;
  deleteMappingTemplate: (id: string) => Promise<void>;
}

export function useConnectorWorkspaceActions({
  connectors,
  connectorDescriptors,
  teams,
  setSelectedConnectorId,
  refreshConnectors,
  refreshMappingTemplates,
  loadConnectorRuns,
  createConnector,
  updateConnector,
  rotateConnectorCredentials,
  testConnector,
  toggleConnectorStatus,
  triggerConnectorSync,
  acknowledgeConnectorAlert,
  exportMappingTemplate,
  importMappingTemplate,
  deleteMappingTemplate,
}: ConnectorWorkspaceActionsArgs) {
  const [loadingConnectors, setLoadingConnectors] = useState(false);
  const [loadingRuns, setLoadingRuns] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingConnector, setEditingConnector] = useState<ConnectorRecord | null>(null);
  const [formValues, setFormValues] = useState<ConnectorFormValues>(() =>
    buildInitialConnectorFormValues(connectorDescriptors[0]?.type ?? 'generic', teams[0]?.id ?? ''),
  );
  const [formErrors, setFormErrors] = useState<ConnectorFormErrors>({});
  const [submitting, setSubmitting] = useState(false);
  const [busyConnectorId, setBusyConnectorId] = useState<string | null>(null);
  const [rotateTarget, setRotateTarget] = useState<ConnectorRecord | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'success' | 'error'; message: string } | null>(
    null,
  );

  const loadWorkspace = useCallback(async () => {
    setLoadingConnectors(true);
    try {
      await Promise.all([refreshConnectors(), refreshMappingTemplates()]);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Unable to load connectors workspace.'),
      });
    } finally {
      setLoadingConnectors(false);
    }
  }, [refreshConnectors, refreshMappingTemplates]);

  const handleRefreshRuns = useCallback(
    async (connectorId: string) => {
      setLoadingRuns(true);
      try {
        await loadConnectorRuns(connectorId);
      } catch (err) {
        setFeedback({
          kind: 'error',
          message: extractApiErrorMessage(err, 'Unable to load connector sync runs.'),
        });
      } finally {
        setLoadingRuns(false);
      }
    },
    [loadConnectorRuns],
  );

  const openCreateForm = (preferredType?: string) => {
    const nextType = preferredType ?? connectorDescriptors[0]?.type ?? 'generic';
    setEditingConnector(null);
    setFormErrors({});
    setFormValues(buildInitialConnectorFormValues(nextType, teams[0]?.id ?? ''));
    setDrawerOpen(true);
  };

  const openEditForm = (connector: ConnectorRecord) => {
    setEditingConnector(connector);
    setFormErrors({});
    setFormValues(buildEditConnectorFormValues(connector));
    setDrawerOpen(true);
  };

  const handleFormSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const errors = validateConnectorForm(formValues, connectors, editingConnector?.id ?? null);
    setFormErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setSubmitting(true);
    setFeedback(null);
    try {
      if (editingConnector) {
        const updated = await updateConnector(editingConnector.id, formValues);
        setSelectedConnectorId(updated.id);
        setFeedback({ kind: 'success', message: `Updated connector "${updated.name}".` });
      } else {
        const created = await createConnector(formValues);
        setSelectedConnectorId(created.id);
        setFeedback({
          kind: 'success',
          message: `Created connector "${created.name}" with encrypted write-only credentials.`,
        });
      }
      setFormValues(buildInitialConnectorFormValues(formValues.type, teams[0]?.id ?? ''));
      setDrawerOpen(false);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Unable to save connector.'),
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
        message: extractApiErrorMessage(err, 'Unable to export mapping template.'),
      });
    }
  };

  const handleTemplateCardImport = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
      const parsed: unknown = JSON.parse(await file.text());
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
        message: extractApiErrorMessage(err, 'Unable to import mapping template.'),
      });
    }
  };

  const handleTemplateCardDelete = async (templateId: string, templateName: string) => {
    try {
      await deleteMappingTemplate(templateId);
      setFeedback({ kind: 'success', message: `Deleted mapping template "${templateName}".` });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Unable to delete mapping template.'),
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
        message: `${connector.name}: ${result.message} (${String(result.latency_ms)} ms)`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Credential validation failed.'),
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  const handleRotateCredentials = async (
    connectorId: string,
    payload: ConnectorRotateCredentialsInput,
  ) => {
    setBusyConnectorId(connectorId);
    setFeedback(null);
    try {
      const updated = await rotateConnectorCredentials(connectorId, payload);
      setFeedback({
        kind: 'success',
        message: `Rotated encrypted credentials for "${updated.name}" (key:${updated.credentials_key_id}).`,
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  const handleToggleStatus = async (connector: ConnectorRecord) => {
    setBusyConnectorId(connector.id);
    setFeedback(null);
    try {
      const updated = await toggleConnectorStatus(connector.id, connector.status !== 'disabled');
      setFeedback({
        kind: 'success',
        message: `Connector "${updated.name}" is now ${formatConnectorStatusLabel(updated.status).toLowerCase()}.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Unable to update connector status.'),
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
            ? `${connector.name}${sourceLabel}: checkpoint saved (${String(run.new_count)} new, ${String(run.updated_count)} updated). Use Resume to finish remaining pages.`
            : `${connector.name}${sourceLabel}: sync ${run.status} — ${String(run.new_count)} new, ${String(run.updated_count)} updated, ${String(run.closed_count)} closed, ${String(run.failed_count)} failed.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Sync execution failed.'),
      });
    } finally {
      setBusyConnectorId(null);
    }
  };

  const handleAcknowledgeAlert = async (alert: ConnectorAlertRecord) => {
    try {
      await acknowledgeConnectorAlert(alert.id);
      setFeedback({
        kind: 'success',
        message: `Acknowledged scheduler alert for ${alert.connector_name ?? 'connector'}.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: extractApiErrorMessage(err, 'Failed to acknowledge alert.'),
      });
    }
  };

  return {
    loadingConnectors,
    loadingRuns,
    drawerOpen,
    setDrawerOpen,
    editingConnector,
    formValues,
    setFormValues,
    formErrors,
    setFormErrors,
    submitting,
    busyConnectorId,
    rotateTarget,
    setRotateTarget,
    feedback,
    setFeedback,
    loadWorkspace,
    handleRefreshRuns,
    openCreateForm,
    openEditForm,
    handleFormSubmit,
    handleTemplateCardExport,
    handleTemplateCardImport,
    handleTemplateCardDelete,
    handleTestConnector,
    handleRotateCredentials,
    handleToggleStatus,
    handleRunNow,
    handleAcknowledgeAlert,
  };
}
