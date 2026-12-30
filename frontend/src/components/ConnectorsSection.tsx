import { useEffect, useMemo, useRef, useState } from 'react';
import { Plus, RefreshCw, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { getConfiguredApiBaseUrl } from '../lib/apiOrigin';
import { canManageConnectors } from '../lib/connectorDomain';
import { formatConnectorTimestamp } from '../lib/connectorFormHelpers';
import { ConnectorFormDrawer } from './ConnectorFormDrawer';
import { ConnectorMappingTemplatesPanel } from './ConnectorMappingTemplatesPanel';
import { ConnectorRotateCredsModal } from './ConnectorRotateCredsModal';
import { ConnectorSetupGuidesStack } from './ConnectorSetupGuidesStack';
import { ConnectorsTablePanel } from './ConnectorsTablePanel';
import { ConnectorSyncHistoryPanel } from './ConnectorSyncHistoryPanel';
import { useConnectorWorkspaceActions } from './useConnectorWorkspaceActions';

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
    rotateConnectorCredentials,
    testConnector,
    toggleConnectorStatus,
    triggerConnectorSync,
  } = useAuth();

  const isAdmin = user ? canManageConnectors(user.role) : false;
  const apiBaseUrl =
    getConfiguredApiBaseUrl() ||
    (typeof window !== 'undefined' && window.location.origin ? window.location.origin : '');

  const [selectedConnectorId, setSelectedConnectorId] = useState<string | null>(
    () => connectors[0]?.id ?? null,
  );
  const [awsGuideTab, setAwsGuideTab] = useState<'iam' | 'trust' | 'eventbridge'>('iam');
  const [defenderGuideTab, setDefenderGuideTab] = useState<'cloud' | 'endpoint' | 'cli'>('cloud');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const templateImportRef = useRef<HTMLInputElement | null>(null);

  const actions = useConnectorWorkspaceActions({
    connectors,
    connectorDescriptors,
    teams,
    selectedConnectorId,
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
  });

  const { loadWorkspace, handleRefreshRuns, drawerOpen, setDrawerOpen } = actions;

  const handleCopyText = async (key: string, text: string) => {
    try {
      const nav: { clipboard?: Clipboard } = navigator;
      if (nav.clipboard) {
        await nav.clipboard.writeText(text);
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
    void loadWorkspace();
  }, [loadWorkspace]);

  useEffect(() => {
    const first = connectors[0];
    if (!selectedConnectorId && first) setSelectedConnectorId(first.id);
  }, [connectors, selectedConnectorId]);

  useEffect(() => {
    if (!selectedConnectorId) return;
    void handleRefreshRuns(selectedConnectorId);
  }, [handleRefreshRuns, selectedConnectorId]);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setDrawerOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [drawerOpen, setDrawerOpen]);

  const teamNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const team of teams) map.set(team.id, team.name);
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
      connectorDescriptors.find((item) => item.type === actions.formValues.type) ??
      connectorDescriptors[0] ??
      null,
    [connectorDescriptors, actions.formValues.type],
  );

  const stats = useMemo(() => {
    const activeCount = connectors.filter((c) => c.status === 'active').length;
    const attentionCount = connectors.filter((c) => c.status !== 'active').length;
    const resumableCount = syncRuns.filter((r) => r.status === 'partial').length;
    return { total: connectors.length, activeCount, attentionCount, resumableCount };
  }, [connectors, syncRuns]);

  return (
    <section aria-labelledby="connectors-heading" className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 id="connectors-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Connectors
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Configure read-only external vulnerability feeds with encrypted write-only credentials
            and resumable sync checkpoints.
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-3">
          {!isAdmin && (
            <span className="text-xs font-medium text-slate-500">Read-only auditor view</span>
          )}
          <button
            type="button"
            disabled={actions.loadingConnectors}
            onClick={() => void actions.loadWorkspace()}
            className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-4 w-4 ${actions.loadingConnectors ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => {
                setAwsGuideTab('iam');
                setDefenderGuideTab('cloud');
                actions.openCreateForm();
              }}
              className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800"
            >
              <Plus className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Add connector</span>
            </button>
          )}
        </div>
      </div>

      {actions.feedback && (
        <div
          role={actions.feedback.kind === 'error' ? 'alert' : 'status'}
          aria-live="polite"
          className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${
            actions.feedback.kind === 'error'
              ? 'border-rose-200 bg-rose-50 text-rose-800'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800'
          }`}
        >
          <span>{actions.feedback.message}</span>
          <button
            type="button"
            onClick={() => {
              actions.setFeedback(null);
            }}
            aria-label="Dismiss message"
            className="text-current opacity-70 hover:opacity-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}

      <ConnectorsTablePanel
        connectors={connectors}
        connectorAlerts={connectorAlerts}
        selectedConnectorId={selectedConnectorId}
        busyConnectorId={actions.busyConnectorId}
        loadingConnectors={actions.loadingConnectors}
        isAdmin={isAdmin}
        teamNameById={teamNameById}
        stats={stats}
        onSelectConnector={setSelectedConnectorId}
        onAcknowledgeAlert={actions.handleAcknowledgeAlert}
        onRunNow={actions.handleRunNow}
        onTestConnector={actions.handleTestConnector}
        onEditConnector={(c) => {
          setAwsGuideTab('iam');
          setDefenderGuideTab('cloud');
          actions.openEditForm(c);
        }}
        onRotateCredentials={actions.setRotateTarget}
        onToggleStatus={actions.handleToggleStatus}
        formatTimestamp={formatConnectorTimestamp}
      />

      {selectedConnector && (
        <ConnectorSyncHistoryPanel
          selectedConnector={selectedConnector}
          selectedRuns={selectedRuns}
          loadingRuns={actions.loadingRuns}
          isAdmin={isAdmin}
          busyConnectorId={actions.busyConnectorId}
          onRunNow={actions.handleRunNow}
          onRefreshRuns={actions.handleRefreshRuns}
          formatTimestamp={formatConnectorTimestamp}
        />
      )}

      <ConnectorSetupGuidesStack
        selectedConnector={selectedConnector}
        apiBaseUrl={apiBaseUrl}
        isAdmin={isAdmin}
        awsGuideTab={awsGuideTab}
        defenderGuideTab={defenderGuideTab}
        copiedKey={copiedKey}
        onChangeAwsGuideTab={setAwsGuideTab}
        onChangeDefenderGuideTab={setDefenderGuideTab}
        onCopyText={handleCopyText}
        onOpenBuilder={actions.openEditForm}
      />

      <ConnectorMappingTemplatesPanel
        templates={mappingTemplates}
        isAdmin={isAdmin}
        importInputRef={templateImportRef}
        onImport={actions.handleTemplateCardImport}
        onExport={actions.handleTemplateCardExport}
        onDelete={actions.handleTemplateCardDelete}
        onNewGenericConnector={() => {
          actions.openCreateForm('generic');
        }}
        formatTimestamp={formatConnectorTimestamp}
      />

      <ConnectorFormDrawer
        open={actions.drawerOpen}
        editingConnector={actions.editingConnector}
        formValues={actions.formValues}
        formErrors={actions.formErrors}
        connectorDescriptors={connectorDescriptors}
        activeDescriptor={activeDescriptor}
        teams={teams}
        mappingTemplates={mappingTemplates}
        apiBaseUrl={apiBaseUrl}
        tenantId={tenant?.id ?? user?.organization_id ?? '<TENANT_ID>'}
        submitting={actions.submitting}
        awsGuideTab={awsGuideTab}
        defenderGuideTab={defenderGuideTab}
        copiedKey={copiedKey}
        onChangeAwsGuideTab={setAwsGuideTab}
        onChangeDefenderGuideTab={setDefenderGuideTab}
        onCopyText={handleCopyText}
        onChangeFormValues={actions.setFormValues}
        onClearFormErrors={() => {
          actions.setFormErrors({});
        }}
        onClose={() => {
          actions.setDrawerOpen(false);
        }}
        onSubmit={actions.handleFormSubmit}
        onPreviewMapping={previewGenericMapping}
        onSaveTemplate={createMappingTemplate}
        onExportTemplate={exportMappingTemplate}
        onImportTemplate={importMappingTemplate}
        onTestRunConnector={
          actions.editingConnector
            ? async () => {
                if (!actions.editingConnector) return;
                await actions.handleTestConnector(actions.editingConnector);
                await actions.handleRunNow(actions.editingConnector);
              }
            : undefined
        }
      />

      {actions.rotateTarget && (
        <ConnectorRotateCredsModal
          connector={actions.rotateTarget}
          onClose={() => {
            actions.setRotateTarget(null);
          }}
          onRotate={actions.handleRotateCredentials}
        />
      )}
    </section>
  );
}
