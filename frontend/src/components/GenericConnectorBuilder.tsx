import { useMemo, useState } from 'react';
import {
  GENERIC_MODES,
  GENERIC_SAMPLE_CSV_PAYLOAD,
  GENERIC_SAMPLE_JSON_PAYLOAD,
  buildGenericWebhookUrl,
  parseConnectorConfigJson,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
} from '../types/api';
import { GenericConnectionSettings } from './GenericConnectionSettings';
import { GenericMappingPreviewPanel } from './GenericMappingPreviewPanel';
import { GenericTemplatesBar } from './GenericTemplatesBar';

interface GenericConnectorBuilderProps {
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  apiBaseUrl: string;
  tenantId: string;
  mappingTemplates: readonly MappingTemplateRecord[];
  onChangeFormValues: (updater: (prev: ConnectorFormValues) => ConnectorFormValues) => void;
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

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

export function GenericConnectorBuilder({
  formValues,
  formErrors,
  editingConnector,
  apiBaseUrl,
  tenantId,
  mappingTemplates,
  onChangeFormValues,
  onPreviewMapping,
  onSaveTemplate,
  onExportTemplate,
  onImportTemplate,
  onTestRunConnector,
}: GenericConnectorBuilderProps) {
  const parsedConfig = useMemo(() => {
    const res = parseConnectorConfigJson(formValues.configJson);
    return res.config ?? {};
  }, [formValues.configJson]);

  const rawMode = asStringValue(parsedConfig.mode, 'rest_pull').toLowerCase();
  const mode: GenericConnectorMode =
    rawMode === 'file_fetch' || rawMode === 'webhook' ? rawMode : 'rest_pull';
  const mappingCfg = asRecord(parsedConfig.mapping);
  const fileFormat =
    asStringValue(parsedConfig.file_format, 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
  const csvDelimiter = asStringValue(parsedConfig.csv_delimiter, ',');

  const [sampleFormat, setSampleFormat] = useState<'json' | 'csv'>(
    mode === 'file_fetch' && fileFormat === 'csv' ? 'csv' : 'json',
  );
  const [sampleText, setSampleText] = useState<string>(() =>
    mode === 'file_fetch' && fileFormat === 'csv'
      ? GENERIC_SAMPLE_CSV_PAYLOAD
      : GENERIC_SAMPLE_JSON_PAYLOAD,
  );
  const [previewResult, setPreviewResult] = useState<GenericMappingPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const updateConfig = (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => {
    onChangeFormValues((prev) => {
      const parsed = parseConnectorConfigJson(prev.configJson);
      const current = parsed.config ? { ...parsed.config } : {};
      const next = mutator(current);
      return { ...prev, configJson: JSON.stringify(next, null, 2) };
    });
  };

  const handleModeChange = (nextMode: GenericConnectorMode) => {
    updateConfig((draft) => {
      const next: Record<string, unknown> = {
        ...draft,
        mode: nextMode,
        mapping: asRecord(draft.mapping).field_mapping
          ? draft.mapping
          : {
              records_path: nextMode === 'file_fetch' ? '$' : '$.items[*]',
              field_mapping: {
                source_finding_id: '$.id',
                title: '$.title',
                severity: '$.severity',
                status: '$.status',
                cve_id: '$.cve',
                cvss_score: '$.cvss',
                asset_name: '$.asset.name',
                hostname: '$.asset.hostname',
                ip_address: '$.asset.ip',
                remediation: '$.solution',
              },
              default_environment: 'prod',
              default_asset_type: 'host',
            },
      };
      if (nextMode === 'rest_pull') {
        next.allowed_hosts =
          Array.isArray(draft.allowed_hosts) && draft.allowed_hosts.length > 0
            ? draft.allowed_hosts
            : ['api.scanner.example.com'];
        next.base_url = draft.base_url || 'https://api.scanner.example.com';
        next.endpoint_path = draft.endpoint_path || '/v2/findings';
        next.auth =
          asRecord(draft.auth).type && asRecord(draft.auth).type !== 'none'
            ? draft.auth
            : { type: 'api_key_header', header_name: 'X-API-Key' };
        next.pagination = asRecord(draft.pagination).style
          ? draft.pagination
          : {
              style: 'cursor',
              cursor_param: 'cursor',
              cursor_path: '$.meta.next_cursor',
              page_size_param: 'limit',
              page_size: 100,
            };
        delete next.file_url;
        delete next.file_format;
        delete next.csv_delimiter;
      } else if (nextMode === 'file_fetch') {
        next.allowed_hosts =
          Array.isArray(draft.allowed_hosts) && draft.allowed_hosts.length > 0
            ? draft.allowed_hosts
            : ['exports.scanner.example.com'];
        next.file_url = draft.file_url || 'https://exports.scanner.example.com/reports/latest.csv';
        next.file_format = draft.file_format || 'csv';
        next.csv_delimiter = draft.csv_delimiter || ',';
        next.auth = asRecord(draft.auth).type ? draft.auth : { type: 'bearer' };
        delete next.base_url;
        delete next.endpoint_path;
        delete next.pagination;
      } else {
        next.auth = { type: 'none' };
        delete next.allowed_hosts;
        delete next.base_url;
        delete next.endpoint_path;
        delete next.pagination;
        delete next.file_url;
        delete next.file_format;
        delete next.csv_delimiter;
      }
      return next;
    });
    const nextFmt = nextMode === 'file_fetch' ? 'csv' : 'json';
    setSampleFormat(nextFmt);
    setSampleText(nextFmt === 'csv' ? GENERIC_SAMPLE_CSV_PAYLOAD : GENERIC_SAMPLE_JSON_PAYLOAD);
    setPreviewResult(null);
    setPreviewError(null);
  };

  const handleApplyTemplate = (found: MappingTemplateRecord) => {
    const def: Record<string, unknown> = { ...found.definition, mode: found.mode };
    updateConfig(() => def);
    const fmt =
      found.mode === 'file_fetch' && asStringValue(def.file_format) === 'csv' ? 'csv' : 'json';
    setSampleFormat(fmt);
    setSampleText(fmt === 'csv' ? GENERIC_SAMPLE_CSV_PAYLOAD : GENERIC_SAMPLE_JSON_PAYLOAD);
    setPreviewResult(null);
    setPreviewError(null);
  };

  const webhookUrl = buildGenericWebhookUrl(apiBaseUrl, tenantId, editingConnector?.id);

  return (
    <div className="space-y-4">
      <GenericTemplatesBar
        mode={mode}
        parsedConfig={parsedConfig}
        mappingTemplates={mappingTemplates}
        onApplyTemplate={handleApplyTemplate}
        onSaveTemplate={onSaveTemplate}
        onExportTemplate={onExportTemplate}
        onImportTemplate={onImportTemplate}
      />

      <div className="space-y-2">
        <p
          id="generic-integration-mode-label"
          className="block text-xs font-semibold uppercase tracking-wide text-slate-700"
        >
          Integration Mode
        </p>
        <div
          role="group"
          aria-labelledby="generic-integration-mode-label"
          className="grid grid-cols-1 gap-2 sm:grid-cols-3"
        >
          {GENERIC_MODES.map((item) => {
            const active = mode === item.value;
            return (
              <button
                key={item.value}
                type="button"
                onClick={() => {
                  handleModeChange(item.value);
                }}
                className={`rounded-md border p-2.5 text-left transition-colors ${
                  active
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-white text-slate-800 hover:border-slate-400'
                }`}
              >
                <span className="block text-xs font-semibold">{item.label}</span>
                <span
                  className={`mt-0.5 block text-[11px] ${active ? 'text-slate-300' : 'text-slate-500'}`}
                >
                  {item.summary}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <GenericConnectionSettings
        mode={mode}
        parsedConfig={parsedConfig}
        formValues={formValues}
        formErrors={formErrors}
        editingConnector={editingConnector}
        webhookUrl={webhookUrl}
        onUpdateConfig={updateConfig}
        onChangeFormValues={onChangeFormValues}
        onFileFormatChange={setSampleFormat}
      />

      <GenericMappingPreviewPanel
        mappingCfg={mappingCfg}
        csvDelimiter={csvDelimiter}
        sampleFormat={sampleFormat}
        sampleText={sampleText}
        previewResult={previewResult}
        previewError={previewError}
        hasTestRun={Boolean(editingConnector && onTestRunConnector)}
        onChangeSampleFormat={setSampleFormat}
        onChangeSampleText={setSampleText}
        onSetPreviewResult={setPreviewResult}
        onSetPreviewError={setPreviewError}
        onUpdateConfig={updateConfig}
        onPreviewMapping={onPreviewMapping}
        onTestRunConnector={onTestRunConnector}
      />
    </div>
  );
}
