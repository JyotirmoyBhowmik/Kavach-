import type { Dispatch, FormEvent, SetStateAction } from 'react';
import { KeyRound, X } from 'lucide-react';
import {
  CONNECTOR_SCHEDULES,
  defaultConfigJsonForType,
  generateSecureExternalId,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type {
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorSchedule,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
  TeamRecord,
} from '../types/api';
import { ConnectorProviderCredentials } from './ConnectorProviderCredentials';

interface ConnectorFormDrawerProps {
  open: boolean;
  editingConnector: ConnectorRecord | null;
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  connectorDescriptors: readonly ConnectorDescriptor[];
  activeDescriptor: ConnectorDescriptor | null;
  teams: readonly TeamRecord[];
  mappingTemplates: readonly MappingTemplateRecord[];
  apiBaseUrl: string;
  tenantId: string;
  submitting: boolean;
  awsGuideTab: 'iam' | 'trust' | 'eventbridge';
  defenderGuideTab: 'cloud' | 'endpoint' | 'cli';
  copiedKey: string | null;
  onChangeAwsGuideTab: (tab: 'iam' | 'trust' | 'eventbridge') => void;
  onChangeDefenderGuideTab: (tab: 'cloud' | 'endpoint' | 'cli') => void;
  onCopyText: (key: string, value: string) => Promise<void>;
  onChangeFormValues: Dispatch<SetStateAction<ConnectorFormValues>>;
  onClearFormErrors: () => void;
  onClose: () => void;
  onSubmit: (event: FormEvent) => Promise<void>;
  onPreviewMapping: (input: {
    mapping: Record<string, unknown>;
    sample_payload: unknown;
    payload_format: 'json' | 'csv';
    csv_delimiter?: string;
  }) => Promise<GenericMappingPreviewResponse>;
  onSaveTemplate: (input: {
    name: string;
    description?: string | null;
    mode: GenericConnectorMode;
    vendor_hint?: string | null;
    definition: Record<string, unknown>;
  }) => Promise<MappingTemplateRecord>;
  onExportTemplate: (templateId: string) => Promise<MappingTemplateExportPayload>;
  onImportTemplate: (payload: Record<string, unknown>) => Promise<MappingTemplateRecord>;
  onTestRunConnector?: () => Promise<void>;
}

export function ConnectorFormDrawer({
  open,
  editingConnector,
  formValues,
  formErrors,
  connectorDescriptors,
  activeDescriptor,
  teams,
  mappingTemplates,
  apiBaseUrl,
  tenantId,
  submitting,
  awsGuideTab,
  defenderGuideTab,
  copiedKey,
  onChangeAwsGuideTab,
  onChangeDefenderGuideTab,
  onCopyText,
  onChangeFormValues,
  onClearFormErrors,
  onClose,
  onSubmit,
  onPreviewMapping,
  onSaveTemplate,
  onExportTemplate,
  onImportTemplate,
  onTestRunConnector,
}: ConnectorFormDrawerProps) {
  if (!open) return null;

  return (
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
            <h2 id="connector-dialog-title" className="text-base font-semibold text-slate-900">
              {editingConnector ? `Edit Connector · ${editingConnector.name}` : 'Add Connector'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Credentials are write-only and encrypted at rest using AES-256-GCM.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close connector form"
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <form
          onSubmit={(event) => void onSubmit(event)}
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
                onClearFormErrors();
                onChangeFormValues((prev) => ({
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({ ...prev, name: event.target.value }));
              }}
              placeholder="e.g., Production Cloud Feed"
              className="mt-1.5 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.name && <p className="mt-1 text-xs text-rose-700">{formErrors.name}</p>}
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
                onChange={(event) => {
                  onChangeFormValues((prev) => ({ ...prev, owner_group_id: event.target.value }));
                }}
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
                onChange={(event) => {
                  onChangeFormValues((prev) => ({
                    ...prev,
                    schedule: event.target.value as ConnectorSchedule,
                  }));
                }}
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

            <ConnectorProviderCredentials
              formValues={formValues}
              formErrors={formErrors}
              editingConnector={editingConnector}
              apiBaseUrl={apiBaseUrl}
              tenantId={tenantId}
              mappingTemplates={mappingTemplates}
              awsGuideTab={awsGuideTab}
              defenderGuideTab={defenderGuideTab}
              copiedKey={copiedKey}
              onChangeAwsGuideTab={onChangeAwsGuideTab}
              onChangeDefenderGuideTab={onChangeDefenderGuideTab}
              onCopyText={onCopyText}
              onChangeFormValues={onChangeFormValues}
              onPreviewMapping={onPreviewMapping}
              onSaveTemplate={onSaveTemplate}
              onExportTemplate={onExportTemplate}
              onImportTemplate={onImportTemplate}
              onTestRunConnector={onTestRunConnector}
            />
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({ ...prev, configJson: event.target.value }));
              }}
              className="mt-1.5 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.configJson && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.configJson}</p>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Saving...' : editingConnector ? 'Save changes' : 'Create connector'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
