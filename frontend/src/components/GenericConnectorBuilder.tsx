import { useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  FileJson,
  Play,
  Save,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  GENERIC_AUTH_TYPES,
  GENERIC_CANONICAL_FIELDS,
  GENERIC_MODES,
  GENERIC_PAGINATION_STYLES,
  GENERIC_SAMPLE_CSV_PAYLOAD,
  GENERIC_SAMPLE_JSON_PAYLOAD,
  buildGenericWebhookUrl,
  generateSecureExternalId,
  parseConnectorConfigJson,
  validateSafeJsonPathClient,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  GenericAuthType,
  GenericConnectorMode,
  GenericMappingPreviewResponse,
  GenericPaginationStyle,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
} from '../types/api';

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

  const mode = (String(parsedConfig.mode ?? 'rest_pull').toLowerCase() as GenericConnectorMode) || 'rest_pull';
  const authCfg = asRecord(parsedConfig.auth);
  const authType = (String(
    authCfg.type ?? (mode === 'webhook' ? 'none' : 'api_key_header'),
  ).toLowerCase() as GenericAuthType) || 'api_key_header';
  const pagCfg = asRecord(parsedConfig.pagination);
  const pagStyle = (String(pagCfg.style ?? 'none').toLowerCase() as GenericPaginationStyle) || 'none';
  const mappingCfg = asRecord(parsedConfig.mapping);
  const fieldMapping = asRecord(mappingCfg.field_mapping);
  const fileFormat = (String(parsedConfig.file_format ?? 'json').toLowerCase() === 'csv'
    ? 'csv'
    : 'json') as 'json' | 'csv';
  const csvDelimiter = String(parsedConfig.csv_delimiter ?? ',');

  const allowedHostsText = Array.isArray(parsedConfig.allowed_hosts)
    ? (parsedConfig.allowed_hosts as unknown[]).map((h) => String(h ?? '')).join(', ')
    : '';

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
  const [previewLoading, setPreviewLoading] = useState(false);

  const [selectedTemplateId, setSelectedTemplateId] = useState<string>('');
  const [saveTemplateOpen, setSaveTemplateOpen] = useState(false);
  const [templateName, setTemplateName] = useState('');
  const [templateVendor, setTemplateVendor] = useState('');
  const [templateFeedback, setTemplateFeedback] = useState<{
    kind: 'success' | 'error';
    message: string;
  } | null>(null);
  const [copiedWebhook, setCopiedWebhook] = useState(false);
  const [testingRun, setTestingRun] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const updateConfig = (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => {
    onChangeFormValues((prev) => {
      const parsed = parseConnectorConfigJson(prev.configJson);
      const current = parsed.config ? { ...parsed.config } : {};
      const next = mutator(current);
      return {
        ...prev,
        configJson: JSON.stringify(next, null, 2),
      };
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
        // Signed webhook receiver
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
    if (nextMode === 'file_fetch') {
      setSampleFormat('csv');
      setSampleText(GENERIC_SAMPLE_CSV_PAYLOAD);
    } else {
      setSampleFormat('json');
      setSampleText(GENERIC_SAMPLE_JSON_PAYLOAD);
    }
    setPreviewResult(null);
    setPreviewError(null);
  };

  const handleApplyTemplate = (templateId: string) => {
    setSelectedTemplateId(templateId);
    const found = mappingTemplates.find((item) => item.id === templateId);
    if (!found) return;
    const def: Record<string, unknown> = { ...found.definition, mode: found.mode };
    updateConfig(() => def);
    const fmt = found.mode === 'file_fetch' && String(def.file_format) === 'csv' ? 'csv' : 'json';
    setSampleFormat(fmt);
    setSampleText(fmt === 'csv' ? GENERIC_SAMPLE_CSV_PAYLOAD : GENERIC_SAMPLE_JSON_PAYLOAD);
    setTemplateFeedback({
      kind: 'success',
      message: `Loaded template "${found.name}" into builder (credentials remain write-only).`,
    });
  };

  const handleSaveTemplateSubmit = async () => {
    const trimmed = templateName.trim();
    if (trimmed.length < 2) {
      setTemplateFeedback({ kind: 'error', message: 'Template name must be at least 2 characters.' });
      return;
    }
    setTemplateFeedback(null);
    try {
      const cleanDef = { ...parsedConfig };
      delete cleanDef.credentials;
      const saved = await onSaveTemplate({
        name: trimmed,
        mode,
        vendor_hint: templateVendor.trim() || null,
        definition: cleanDef,
      });
      setSelectedTemplateId(saved.id);
      setTemplateName('');
      setTemplateVendor('');
      setSaveTemplateOpen(false);
      setTemplateFeedback({
        kind: 'success',
        message: `Saved mapping template "${saved.name}" for this tenant.`,
      });
    } catch (err) {
      setTemplateFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to save mapping template.',
      });
    }
  };

  const handleExportSelectedTemplate = async () => {
    if (!selectedTemplateId) return;
    setTemplateFeedback(null);
    try {
      const exported = await onExportTemplate(selectedTemplateId);
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${exported.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-template.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setTemplateFeedback({
        kind: 'success',
        message: `Exported "${exported.name}" as credential-free JSON.`,
      });
    } catch (err) {
      setTemplateFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Export failed.',
      });
    }
  };

  const handleImportTemplateFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setTemplateFeedback(null);
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Template file must contain a JSON object.');
      }
      const imported = await onImportTemplate(parsed as Record<string, unknown>);
      setSelectedTemplateId(imported.id);
      updateConfig(() => ({ ...imported.definition, mode: imported.mode }));
      setTemplateFeedback({
        kind: 'success',
        message: `Imported and applied template "${imported.name}".`,
      });
    } catch (err) {
      setTemplateFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Template import failed.',
      });
    }
  };

  const handleRunPreview = async () => {
    setPreviewLoading(true);
    setPreviewError(null);
    try {
      let samplePayload: unknown = sampleText;
      if (sampleFormat === 'json') {
        samplePayload = JSON.parse(sampleText);
      }
      const result = await onPreviewMapping({
        mapping: mappingCfg,
        sample_payload: samplePayload,
        payload_format: sampleFormat,
        csv_delimiter: csvDelimiter || ',',
      });
      setPreviewResult(result);
    } catch (err) {
      setPreviewResult(null);
      setPreviewError(err instanceof Error ? err.message : 'Preview failed.');
    } finally {
      setPreviewLoading(false);
    }
  };

  const webhookUrl = buildGenericWebhookUrl(apiBaseUrl, tenantId, editingConnector?.id);
  const recordsPathVal = String(mappingCfg.records_path ?? '$');
  const recordsPathErr = validateSafeJsonPathClient(recordsPathVal);

  return (
    <div className="space-y-4">
      {/* Tenant Mapping Templates Bar */}
      <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-slate-700">
            <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Tenant Mapping Templates</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSaveTemplateOpen((prev) => !prev)}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
            >
              <Save className="h-3 w-3" aria-hidden="true" />
              <span>Save as Template</span>
            </button>
            <button
              type="button"
              disabled={!selectedTemplateId}
              onClick={() => void handleExportSelectedTemplate()}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              <span>Export</span>
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
            >
              <Upload className="h-3 w-3" aria-hidden="true" />
              <span>Import JSON</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={(event) => void handleImportTemplateFile(event)}
              className="hidden"
            />
          </div>
        </div>

        <select
          aria-label="Load saved mapping template"
          value={selectedTemplateId}
          onChange={(event) => handleApplyTemplate(event.target.value)}
          className="block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
        >
          <option value="">Load a saved tenant template...</option>
          {mappingTemplates.map((tpl) => (
            <option key={tpl.id} value={tpl.id}>
              {tpl.name} ({tpl.mode}
              {tpl.vendor_hint ? ` · ${tpl.vendor_hint}` : ''})
            </option>
          ))}
        </select>

        {saveTemplateOpen && (
          <div className="rounded border border-slate-200 bg-slate-50 p-2.5 space-y-2">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                value={templateName}
                onChange={(e) => setTemplateName(e.target.value)}
                placeholder="Template name (e.g. Wiz REST Pull)"
                className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <input
                type="text"
                value={templateVendor}
                onChange={(e) => setTemplateVendor(e.target.value)}
                placeholder="Vendor hint (optional)"
                className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setSaveTemplateOpen(false)}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleSaveTemplateSubmit()}
                className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
              >
                Save Template
              </button>
            </div>
          </div>
        )}

        {templateFeedback && (
          <p
            className={`text-xs ${
              templateFeedback.kind === 'error' ? 'text-rose-700' : 'text-emerald-700'
            }`}
          >
            {templateFeedback.message}
          </p>
        )}
      </div>

      {/* Mode Selector */}
      <div className="space-y-2">
        <label className="block text-xs font-semibold uppercase tracking-wide text-slate-700">
          Integration Mode
        </label>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {GENERIC_MODES.map((item) => {
            const active = mode === item.value;
            return (
              <button
                key={item.value}
                type="button"
                onClick={() => handleModeChange(item.value)}
                className={`rounded-md border p-2.5 text-left transition-colors ${
                  active
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-white text-slate-800 hover:border-slate-400'
                }`}
              >
                <span className="block text-xs font-semibold">{item.label}</span>
                <span
                  className={`mt-0.5 block text-[11px] ${
                    active ? 'text-slate-300' : 'text-slate-500'
                  }`}
                >
                  {item.summary}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Connection & Allowlist Settings */}
      {(mode === 'rest_pull' || mode === 'file_fetch') && (
        <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-3">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Endpoint &amp; Host Allowlist (SSRF Protection)
          </p>
          <div>
            <label
              htmlFor="generic-allowed-hosts"
              className="block text-xs font-medium text-slate-700"
            >
              Allowed Public Vendor Hostnames (comma-separated, no wildcards or IPs)
            </label>
            <input
              id="generic-allowed-hosts"
              type="text"
              value={allowedHostsText}
              onChange={(event) => {
                const hosts = event.target.value
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean);
                updateConfig((draft) => ({ ...draft, allowed_hosts: hosts }));
              }}
              placeholder="api.vendor.example.com"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>

          {mode === 'rest_pull' ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="generic-base-url" className="block text-xs font-medium text-slate-700">
                  Base URL (HTTPS)
                </label>
                <input
                  id="generic-base-url"
                  type="url"
                  value={String(parsedConfig.base_url ?? '')}
                  onChange={(e) => updateConfig((d) => ({ ...d, base_url: e.target.value }))}
                  placeholder="https://api.vendor.example.com"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="generic-endpoint-path"
                  className="block text-xs font-medium text-slate-700"
                >
                  Endpoint Path
                </label>
                <input
                  id="generic-endpoint-path"
                  type="text"
                  value={String(parsedConfig.endpoint_path ?? '/')}
                  onChange={(e) => updateConfig((d) => ({ ...d, endpoint_path: e.target.value }))}
                  placeholder="/v2/findings"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <label htmlFor="generic-file-url" className="block text-xs font-medium text-slate-700">
                  HTTPS File URL (Max 5 MiB)
                </label>
                <input
                  id="generic-file-url"
                  type="url"
                  value={String(parsedConfig.file_url ?? '')}
                  onChange={(e) => updateConfig((d) => ({ ...d, file_url: e.target.value }))}
                  placeholder="https://exports.vendor.example.com/vulns.csv"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="generic-file-fmt" className="block text-xs font-medium text-slate-700">
                  File Format
                </label>
                <select
                  id="generic-file-fmt"
                  value={fileFormat}
                  onChange={(e) => {
                    const fmt = e.target.value === 'csv' ? 'csv' : 'json';
                    updateConfig((d) => ({ ...d, file_format: fmt }));
                    setSampleFormat(fmt);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                >
                  <option value="json">JSON</option>
                  <option value="csv">CSV</option>
                </select>
              </div>
              {fileFormat === 'csv' && (
                <div>
                  <label
                    htmlFor="generic-csv-delim"
                    className="block text-xs font-medium text-slate-700"
                  >
                    CSV Delimiter
                  </label>
                  <select
                    id="generic-csv-delim"
                    value={csvDelimiter}
                    onChange={(e) => updateConfig((d) => ({ ...d, csv_delimiter: e.target.value }))}
                    className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  >
                    <option value=",">Comma (,)</option>
                    <option value=";">Semicolon (;)</option>
                    <option value="|">Pipe (|)</option>
                    <option value={'\t'}>Tab (\t)</option>
                  </select>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Signed Webhook Mode Box */}
      {mode === 'webhook' && (
        <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide text-slate-700">
              Signed Webhook Receiver Endpoint
            </span>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(webhookUrl);
                setCopiedWebhook(true);
                window.setTimeout(() => setCopiedWebhook(false), 1800);
              }}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
            >
              {copiedWebhook ? (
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
          <code className="block break-all rounded bg-slate-950 px-3 py-2 font-mono text-[11px] text-slate-100">
            POST {webhookUrl}
          </code>
          <p className="text-[11px] text-slate-600">
            Send <code className="font-mono">X-Kavach-Timestamp</code> (Unix seconds, ±300s) and{' '}
            <code className="font-mono">
              X-Kavach-Signature: sha256=HMAC_SHA256(webhook_secret, &quot;timestamp.raw_body&quot;)
            </code>
            .
          </p>
          <div>
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="generic-webhook-secret"
                className="block text-xs font-medium text-slate-700"
              >
                Webhook HMAC Secret (Write-Only, min 24 chars)
              </label>
              <button
                type="button"
                onClick={() =>
                  onChangeFormValues((prev) => ({
                    ...prev,
                    generic_webhook_secret: `whsec_${generateSecureExternalId().replace('kavach-ext-', '')}`,
                  }))
                }
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
              >
                <Sparkles className="h-3 w-3" aria-hidden="true" />
                <span>Generate</span>
              </button>
            </div>
            <input
              id="generic-webhook-secret"
              type="password"
              autoComplete="new-password"
              value={formValues.generic_webhook_secret}
              onChange={(e) =>
                onChangeFormValues((prev) => ({ ...prev, generic_webhook_secret: e.target.value }))
              }
              placeholder={
                editingConnector ? 'Leave blank to keep saved secret' : 'whsec_... (min 24 chars)'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            {formErrors.generic_webhook_secret && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.generic_webhook_secret}</p>
            )}
          </div>
        </div>
      )}

      {/* Auth Configuration (REST Pull & File Fetch) */}
      {(mode === 'rest_pull' || mode === 'file_fetch') && (
        <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="generic-auth-type" className="block text-xs font-medium text-slate-700">
                Authentication Type
              </label>
              <select
                id="generic-auth-type"
                value={authType}
                onChange={(event) => {
                  const nextAuth = event.target.value as GenericAuthType;
                  updateConfig((d) => ({
                    ...d,
                    auth:
                      nextAuth === 'api_key_header'
                        ? { type: 'api_key_header', header_name: String(authCfg.header_name ?? 'X-API-Key') }
                        : nextAuth === 'oauth_client_credentials'
                          ? {
                              type: 'oauth_client_credentials',
                              token_url: String(authCfg.token_url ?? ''),
                              scope: String(authCfg.scope ?? ''),
                            }
                          : { type: nextAuth },
                  }));
                }}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              >
                {GENERIC_AUTH_TYPES.filter(
                  (opt) => mode === 'file_fetch' || opt.value !== 'none',
                ).map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            {authType === 'api_key_header' && (
              <div>
                <label
                  htmlFor="generic-header-name"
                  className="block text-xs font-medium text-slate-700"
                >
                  Header Name
                </label>
                <input
                  id="generic-header-name"
                  type="text"
                  value={String(authCfg.header_name ?? 'X-API-Key')}
                  onChange={(e) =>
                    updateConfig((d) => ({
                      ...d,
                      auth: { ...asRecord(d.auth), type: 'api_key_header', header_name: e.target.value },
                    }))
                  }
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
            )}
          </div>

          {authType === 'api_key_header' && (
            <div>
              <label htmlFor="generic-api-key" className="block text-xs font-medium text-slate-700">
                API Key (Write-Only)
              </label>
              <input
                id="generic-api-key"
                type="password"
                autoComplete="new-password"
                value={formValues.generic_api_key}
                onChange={(e) =>
                  onChangeFormValues((prev) => ({ ...prev, generic_api_key: e.target.value }))
                }
                placeholder={editingConnector ? 'Leave blank to keep saved API key' : 'Read-only API key'}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              {formErrors.generic_api_key && (
                <p className="mt-1 text-xs text-rose-700">{formErrors.generic_api_key}</p>
              )}
            </div>
          )}

          {authType === 'bearer' && (
            <div>
              <label
                htmlFor="generic-bearer-token"
                className="block text-xs font-medium text-slate-700"
              >
                Bearer Token (Write-Only)
              </label>
              <input
                id="generic-bearer-token"
                type="password"
                autoComplete="new-password"
                value={formValues.generic_bearer_token}
                onChange={(e) =>
                  onChangeFormValues((prev) => ({ ...prev, generic_bearer_token: e.target.value }))
                }
                placeholder={
                  editingConnector ? 'Leave blank to keep saved bearer token' : 'Read-only bearer token'
                }
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              {formErrors.generic_bearer_token && (
                <p className="mt-1 text-xs text-rose-700">{formErrors.generic_bearer_token}</p>
              )}
            </div>
          )}

          {authType === 'basic' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="generic-basic-user"
                  className="block text-xs font-medium text-slate-700"
                >
                  Basic Username (Write-Only)
                </label>
                <input
                  id="generic-basic-user"
                  type="text"
                  autoComplete="off"
                  value={formValues.generic_basic_username}
                  onChange={(e) =>
                    onChangeFormValues((prev) => ({
                      ...prev,
                      generic_basic_username: e.target.value,
                    }))
                  }
                  placeholder={editingConnector ? 'Leave blank to keep saved' : 'ro-service-user'}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {formErrors.generic_basic_username && (
                  <p className="mt-1 text-xs text-rose-700">{formErrors.generic_basic_username}</p>
                )}
              </div>
              <div>
                <label
                  htmlFor="generic-basic-pass"
                  className="block text-xs font-medium text-slate-700"
                >
                  Basic Password (Write-Only)
                </label>
                <input
                  id="generic-basic-pass"
                  type="password"
                  autoComplete="new-password"
                  value={formValues.generic_basic_password}
                  onChange={(e) =>
                    onChangeFormValues((prev) => ({
                      ...prev,
                      generic_basic_password: e.target.value,
                    }))
                  }
                  placeholder={editingConnector ? 'Leave blank to keep saved' : 'Read-only password'}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {formErrors.generic_basic_password && (
                  <p className="mt-1 text-xs text-rose-700">{formErrors.generic_basic_password}</p>
                )}
              </div>
            </div>
          )}

          {authType === 'oauth_client_credentials' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="generic-oauth-token-url"
                    className="block text-xs font-medium text-slate-700"
                  >
                    OAuth Token URL (HTTPS, Allowlisted)
                  </label>
                  <input
                    id="generic-oauth-token-url"
                    type="url"
                    value={String(authCfg.token_url ?? '')}
                    onChange={(e) =>
                      updateConfig((d) => ({
                        ...d,
                        auth: {
                          ...asRecord(d.auth),
                          type: 'oauth_client_credentials',
                          token_url: e.target.value,
                        },
                      }))
                    }
                    placeholder="https://api.vendor.example.com/oauth2/token"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="generic-oauth-scope"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Read-Only Scope (Optional)
                  </label>
                  <input
                    id="generic-oauth-scope"
                    type="text"
                    value={String(authCfg.scope ?? '')}
                    onChange={(e) =>
                      updateConfig((d) => ({
                        ...d,
                        auth: {
                          ...asRecord(d.auth),
                          type: 'oauth_client_credentials',
                          scope: e.target.value,
                        },
                      }))
                    }
                    placeholder="findings:read"
                    className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="generic-oauth-client-id"
                    className="block text-xs font-medium text-slate-700"
                  >
                    OAuth Client ID (Write-Only)
                  </label>
                  <input
                    id="generic-oauth-client-id"
                    type="text"
                    autoComplete="off"
                    value={formValues.generic_oauth_client_id}
                    onChange={(e) =>
                      onChangeFormValues((prev) => ({
                        ...prev,
                        generic_oauth_client_id: e.target.value,
                      }))
                    }
                    placeholder={editingConnector ? 'Leave blank to keep saved' : 'client_id'}
                    className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                  {formErrors.generic_oauth_client_id && (
                    <p className="mt-1 text-xs text-rose-700">
                      {formErrors.generic_oauth_client_id}
                    </p>
                  )}
                </div>
                <div>
                  <label
                    htmlFor="generic-oauth-client-secret"
                    className="block text-xs font-medium text-slate-700"
                  >
                    OAuth Client Secret (Write-Only)
                  </label>
                  <input
                    id="generic-oauth-client-secret"
                    type="password"
                    autoComplete="new-password"
                    value={formValues.generic_oauth_client_secret}
                    onChange={(e) =>
                      onChangeFormValues((prev) => ({
                        ...prev,
                        generic_oauth_client_secret: e.target.value,
                      }))
                    }
                    placeholder={editingConnector ? 'Leave blank to keep saved' : 'client_secret'}
                    className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                  {formErrors.generic_oauth_client_secret && (
                    <p className="mt-1 text-xs text-rose-700">
                      {formErrors.generic_oauth_client_secret}
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Pagination Settings (REST Pull only) */}
      {mode === 'rest_pull' && (
        <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="generic-pagination-style"
                className="block text-xs font-medium text-slate-700"
              >
                Pagination Style
              </label>
              <select
                id="generic-pagination-style"
                value={pagStyle}
                onChange={(e) => {
                  const style = e.target.value as GenericPaginationStyle;
                  updateConfig((d) => {
                    if (style === 'cursor') {
                      return {
                        ...d,
                        pagination: {
                          style: 'cursor',
                          cursor_param: 'cursor',
                          cursor_path: '$.meta.next_cursor',
                          page_size_param: 'limit',
                          page_size: 100,
                        },
                      };
                    }
                    if (style === 'page_number') {
                      return {
                        ...d,
                        pagination: {
                          style: 'page_number',
                          page_param: 'page',
                          page_size_param: 'per_page',
                          page_size: 100,
                        },
                      };
                    }
                    if (style === 'offset') {
                      return {
                        ...d,
                        pagination: {
                          style: 'offset',
                          offset_param: 'offset',
                          limit_param: 'limit',
                          page_size: 100,
                        },
                      };
                    }
                    if (style === 'next_url') {
                      return {
                        ...d,
                        pagination: {
                          style: 'next_url',
                          next_url_path: '$.links.next',
                        },
                      };
                    }
                    return { ...d, pagination: { style } };
                  });
                }}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
              >
                {GENERIC_PAGINATION_STYLES.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            {pagStyle === 'cursor' && (
              <div>
                <label
                  htmlFor="generic-cursor-path"
                  className="block text-xs font-medium text-slate-700"
                >
                  Next Cursor JSONPath
                </label>
                <input
                  id="generic-cursor-path"
                  type="text"
                  value={String(pagCfg.cursor_path ?? '')}
                  onChange={(e) =>
                    updateConfig((d) => ({
                      ...d,
                      pagination: { ...asRecord(d.pagination), style: 'cursor', cursor_path: e.target.value },
                    }))
                  }
                  placeholder="$.meta.next_cursor"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
            )}

            {pagStyle === 'next_url' && (
              <div>
                <label
                  htmlFor="generic-next-url-path"
                  className="block text-xs font-medium text-slate-700"
                >
                  Next URL JSONPath (Re-verified Against Allowlist)
                </label>
                <input
                  id="generic-next-url-path"
                  type="text"
                  value={String(pagCfg.next_url_path ?? '')}
                  onChange={(e) =>
                    updateConfig((d) => ({
                      ...d,
                      pagination: {
                        ...asRecord(d.pagination),
                        style: 'next_url',
                        next_url_path: e.target.value,
                      },
                    }))
                  }
                  placeholder="$.links.next"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
            )}
          </div>
        </div>
      )}

      {/* Safe JSONPath Mapping Builder */}
      <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Safe JSONPath Field Mapping (No Code Execution)
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            Supports root <code className="font-mono">$</code>, dot keys, quoted brackets, integer
            indexes, and <code className="font-mono">[*]</code>. Scripts, filters, and recursive
            descent are blocked.
          </p>
        </div>

        <div>
          <label
            htmlFor="generic-records-path"
            className="block text-xs font-medium text-slate-700"
          >
            Records Array JSONPath (use <code className="font-mono">$</code> for CSV or root array)
          </label>
          <input
            id="generic-records-path"
            type="text"
            value={recordsPathVal}
            onChange={(e) =>
              updateConfig((d) => ({
                ...d,
                mapping: { ...asRecord(d.mapping), records_path: e.target.value },
              }))
            }
            placeholder="$.items[*]"
            className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {recordsPathErr && <p className="mt-1 text-xs text-rose-700">{recordsPathErr}</p>}
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {GENERIC_CANONICAL_FIELDS.map((field) => {
            const val = String(fieldMapping[field.key] ?? '');
            const err = val.trim() ? validateSafeJsonPathClient(val) : null;
            return (
              <div key={field.key}>
                <label
                  htmlFor={`generic-map-${field.key}`}
                  className="block text-[11px] font-medium text-slate-700"
                >
                  {field.label}
                </label>
                <input
                  id={`generic-map-${field.key}`}
                  type="text"
                  value={val}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    updateConfig((d) => {
                      const prevMap = asRecord(d.mapping);
                      const prevFields = { ...asRecord(prevMap.field_mapping) };
                      if (nextVal.trim()) {
                        prevFields[field.key] = nextVal;
                      } else {
                        delete prevFields[field.key];
                      }
                      return {
                        ...d,
                        mapping: { ...prevMap, field_mapping: prevFields },
                      };
                    });
                  }}
                  placeholder={field.placeholder}
                  className="mt-0.5 block w-full rounded border border-slate-300 px-2.5 py-1 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {err && <p className="mt-0.5 text-[11px] text-rose-700">{err}</p>}
              </div>
            );
          })}
        </div>
      </div>

      {/* Live Sample Preview & Test Run */}
      <div className="rounded-md border border-slate-200 bg-white p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-700">
              Live Mapping Preview &amp; Test Run
            </p>
            <p className="text-[11px] text-slate-500">
              Paste sample JSON or CSV data to verify canonical normalization before saving.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded border border-slate-200 bg-slate-50 p-0.5">
            {(['json', 'csv'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => {
                  setSampleFormat(fmt);
                  setSampleText(
                    fmt === 'csv' ? GENERIC_SAMPLE_CSV_PAYLOAD : GENERIC_SAMPLE_JSON_PAYLOAD,
                  );
                  setPreviewResult(null);
                  setPreviewError(null);
                }}
                className={`rounded px-2 py-0.5 text-[11px] font-medium uppercase ${
                  sampleFormat === fmt
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {fmt}
              </button>
            ))}
          </div>
        </div>

        <textarea
          aria-label="Sample vendor payload"
          rows={5}
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
          className="block w-full rounded-md border border-slate-300 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100 focus:border-slate-700 focus:outline-none"
        />

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={previewLoading}
            onClick={() => void handleRunPreview()}
            className="inline-flex min-h-8 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{previewLoading ? 'Evaluating...' : 'Preview Mapping'}</span>
          </button>

          {editingConnector && onTestRunConnector && (
            <button
              type="button"
              disabled={testingRun}
              onClick={() => {
                setTestingRun(true);
                void onTestRunConnector().finally(() => setTestingRun(false));
              }}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{testingRun ? 'Running test...' : 'Test Run'}</span>
            </button>
          )}
        </div>

        {previewError && (
          <p role="alert" className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {previewError}
          </p>
        )}

        {previewResult && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <span>
                Extracted <strong className="text-slate-900">{previewResult.total_extracted}</strong>{' '}
                record(s):{' '}
                <strong className="text-emerald-700">{previewResult.preview_count}</strong>{' '}
                normalized,{' '}
                <strong className="text-rose-700">{previewResult.failed_count}</strong> failed.
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                sha256: {previewResult.payload_sha256.slice(0, 14)}…
              </span>
            </div>

            {previewResult.errors.length > 0 && (
              <ul className="rounded border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900 list-disc pl-6">
                {previewResult.errors.map((err, idx) => (
                  <li key={idx}>{err}</li>
                ))}
              </ul>
            )}

            {previewResult.findings.length > 0 && (
              <div className="overflow-x-auto rounded border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-[11px]">
                  <thead className="bg-slate-50 font-semibold text-slate-700">
                    <tr>
                      <th className="px-2.5 py-1.5">Finding ID</th>
                      <th className="px-2.5 py-1.5">Title</th>
                      <th className="px-2.5 py-1.5">Sev / State</th>
                      <th className="px-2.5 py-1.5">CVE</th>
                      <th className="px-2.5 py-1.5">Asset</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {previewResult.findings.map((finding, idx) => (
                      <tr key={`${finding.source_finding_id}-${idx}`}>
                        <td className="px-2.5 py-1.5 font-mono text-slate-700">
                          {finding.source_finding_id}
                        </td>
                        <td className="px-2.5 py-1.5 text-slate-900">{finding.title}</td>
                        <td className="px-2.5 py-1.5 font-mono text-slate-700">
                          {finding.severity} / {finding.state}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-slate-600">
                          {finding.cve_id ?? '—'}
                        </td>
                        <td className="px-2.5 py-1.5 text-slate-700">
                          {finding.asset_name}
                          {finding.ip ? ` (${finding.ip})` : ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
