import type { Dispatch, SetStateAction } from 'react';
import {
  CROWDSTRIKE_FALCON_CLOUDS,
  buildCrowdStrikeFalconSetupGuide,
  parseConnectorConfigJson,
  resolveCrowdStrikeCloudOption,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
} from '../types/api';
import { AwsInspectorCredentialFields } from './AwsInspectorCredentialFields';
import { GenericConnectorBuilder } from './GenericConnectorBuilder';
import { MicrosoftDefenderCredentialFields } from './MicrosoftDefenderCredentialFields';

interface ConnectorProviderCredentialsProps {
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  apiBaseUrl: string;
  tenantId: string;
  mappingTemplates: readonly MappingTemplateRecord[];
  awsGuideTab: 'iam' | 'trust' | 'eventbridge';
  defenderGuideTab: 'cloud' | 'endpoint' | 'cli';
  copiedKey: string | null;
  onChangeAwsGuideTab: (tab: 'iam' | 'trust' | 'eventbridge') => void;
  onChangeDefenderGuideTab: (tab: 'cloud' | 'endpoint' | 'cli') => void;
  onCopyText: (key: string, value: string) => Promise<void>;
  onChangeFormValues: Dispatch<SetStateAction<ConnectorFormValues>>;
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

export function ConnectorProviderCredentials({
  formValues,
  formErrors,
  editingConnector,
  apiBaseUrl,
  tenantId,
  mappingTemplates,
  awsGuideTab,
  defenderGuideTab,
  copiedKey,
  onChangeAwsGuideTab,
  onChangeDefenderGuideTab,
  onCopyText,
  onChangeFormValues,
  onPreviewMapping,
  onSaveTemplate,
  onExportTemplate,
  onImportTemplate,
  onTestRunConnector,
}: ConnectorProviderCredentialsProps) {
  const providerType = formValues.type.trim().toLowerCase();

  if (providerType === 'generic') {
    return (
      <GenericConnectorBuilder
        formValues={formValues}
        formErrors={formErrors}
        editingConnector={editingConnector}
        apiBaseUrl={apiBaseUrl}
        tenantId={tenantId}
        mappingTemplates={mappingTemplates}
        onChangeFormValues={onChangeFormValues}
        onPreviewMapping={onPreviewMapping}
        onSaveTemplate={onSaveTemplate}
        onExportTemplate={onExportTemplate}
        onImportTemplate={onImportTemplate}
        onTestRunConnector={onTestRunConnector}
      />
    );
  }

  if (providerType === 'crowdstrike_falcon') {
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
            <span className="font-mono font-semibold text-slate-900">Hosts: Read</span> if used).
            Grant <span className="font-semibold">zero write scopes</span>.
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
                const cloudOpt = resolveCrowdStrikeCloudOption(event.target.value);
                onChangeFormValues((prev) => {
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({ ...prev, falcon_client_id: event.target.value }));
              }}
              placeholder={
                editingConnector
                  ? 'Leave blank to keep saved Client ID'
                  : '32-char Falcon API Client ID'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.falcon_client_id && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.falcon_client_id}</p>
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({
                  ...prev,
                  falcon_client_secret: event.target.value,
                }));
              }}
              placeholder={
                editingConnector
                  ? 'Leave blank to keep saved Client Secret'
                  : 'Falcon API Client Secret'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.falcon_client_secret && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.falcon_client_secret}</p>
            )}
          </div>
          <p className="text-[11px] text-slate-500">{falconGuide.statusSemanticsNote}</p>
        </div>
      </>
    );
  }

  if (providerType === 'microsoft_defender') {
    return (
      <MicrosoftDefenderCredentialFields
        formValues={formValues}
        formErrors={formErrors}
        editingConnector={editingConnector}
        defenderGuideTab={defenderGuideTab}
        onChangeDefenderGuideTab={onChangeDefenderGuideTab}
        copiedKey={copiedKey}
        onCopyText={onCopyText}
        onChangeFormValues={onChangeFormValues}
      />
    );
  }

  if (providerType === 'aws_inspector') {
    return (
      <AwsInspectorCredentialFields
        formValues={formValues}
        formErrors={formErrors}
        editingConnector={editingConnector}
        apiBaseUrl={apiBaseUrl}
        tenantId={tenantId}
        awsGuideTab={awsGuideTab}
        onChangeAwsGuideTab={onChangeAwsGuideTab}
        copiedKey={copiedKey}
        onCopyText={onCopyText}
        onChangeFormValues={onChangeFormValues}
      />
    );
  }

  if (providerType === 'tenable') {
    return (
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({ ...prev, access_key: event.target.value }));
              }}
              placeholder={editingConnector ? 'Leave blank to keep saved access key' : 'access_key'}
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
              onChange={(event) => {
                onChangeFormValues((prev) => ({ ...prev, secret_key: event.target.value }));
              }}
              placeholder={editingConnector ? 'Leave blank to keep saved secret key' : 'secret_key'}
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.secret_key && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.secret_key}</p>
            )}
          </div>
        </div>
      </>
    );
  }

  return (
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
        onChange={(event) => {
          onChangeFormValues((prev) => ({ ...prev, api_token: event.target.value }));
        }}
        placeholder={editingConnector ? 'Leave blank to keep saved token' : 'ro_token_...'}
        className="block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
      />
      {formErrors.api_token && <p className="text-xs text-rose-700">{formErrors.api_token}</p>}
    </>
  );
}
