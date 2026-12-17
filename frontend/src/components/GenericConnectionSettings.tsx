import { useState } from 'react';
import { Check, Copy, Sparkles } from 'lucide-react';
import { generateSecureExternalId, type ConnectorFormErrors } from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  GenericConnectorMode,
  GenericPaginationStyle,
} from '../types/api';
import { GenericAuthSettings } from './GenericAuthSettings';
import { GenericPaginationSettings } from './GenericPaginationSettings';

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

const INPUT_CLASS =
  'mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none';
const SELECT_CLASS =
  'mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none';

interface GenericConnectionSettingsProps {
  mode: GenericConnectorMode;
  parsedConfig: Record<string, unknown>;
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  webhookUrl: string;
  onUpdateConfig: (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => void;
  onChangeFormValues: (updater: (prev: ConnectorFormValues) => ConnectorFormValues) => void;
  onFileFormatChange: (fmt: 'json' | 'csv') => void;
}

export function GenericConnectionSettings({
  mode,
  parsedConfig,
  formValues,
  formErrors,
  editingConnector,
  webhookUrl,
  onUpdateConfig,
  onChangeFormValues,
  onFileFormatChange,
}: GenericConnectionSettingsProps) {
  const [copiedWebhook, setCopiedWebhook] = useState(false);

  const pagCfg = asRecord(parsedConfig.pagination);
  const rawPagStyle = asStringValue(pagCfg.style, 'none').toLowerCase();
  const pagStyle: GenericPaginationStyle =
    rawPagStyle === 'cursor' ||
    rawPagStyle === 'page_number' ||
    rawPagStyle === 'offset' ||
    rawPagStyle === 'next_url'
      ? rawPagStyle
      : 'none';
  const fileFormat: 'json' | 'csv' =
    asStringValue(parsedConfig.file_format, 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
  const csvDelimiter = asStringValue(parsedConfig.csv_delimiter, ',');
  const allowedHostsText = Array.isArray(parsedConfig.allowed_hosts)
    ? (parsedConfig.allowed_hosts as unknown[]).map((h) => asStringValue(h)).join(', ')
    : '';

  if (mode === 'webhook') {
    return (
      <div className="space-y-2.5 rounded-md border border-slate-200 bg-white p-3.5">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Signed Webhook Receiver Endpoint
          </span>
          <button
            type="button"
            onClick={() => {
              void navigator.clipboard.writeText(webhookUrl);
              setCopiedWebhook(true);
              window.setTimeout(() => {
                setCopiedWebhook(false);
              }, 1800);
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
              onClick={() => {
                onChangeFormValues((prev) => ({
                  ...prev,
                  generic_webhook_secret: `whsec_${generateSecureExternalId().replace('kavach-ext-', '')}`,
                }));
              }}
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
            onChange={(e) => {
              onChangeFormValues((prev) => ({ ...prev, generic_webhook_secret: e.target.value }));
            }}
            placeholder={
              editingConnector ? 'Leave blank to keep saved secret' : 'whsec_... (min 24 chars)'
            }
            className={`${INPUT_CLASS} bg-white`}
          />
          {formErrors.generic_webhook_secret && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.generic_webhook_secret}</p>
          )}
        </div>
      </div>
    );
  }

  return (
    <>
      <div className="space-y-3 rounded-md border border-slate-200 bg-white p-3.5">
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
              onUpdateConfig((draft) => ({ ...draft, allowed_hosts: hosts }));
            }}
            placeholder="api.vendor.example.com"
            className={INPUT_CLASS}
          />
        </div>

        {mode === 'rest_pull' ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="generic-base-url"
                className="block text-xs font-medium text-slate-700"
              >
                Base URL (HTTPS)
              </label>
              <input
                id="generic-base-url"
                type="url"
                value={asStringValue(parsedConfig.base_url)}
                onChange={(e) => {
                  onUpdateConfig((d) => ({ ...d, base_url: e.target.value }));
                }}
                placeholder="https://api.vendor.example.com"
                className={INPUT_CLASS}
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
                value={asStringValue(parsedConfig.endpoint_path, '/')}
                onChange={(e) => {
                  onUpdateConfig((d) => ({ ...d, endpoint_path: e.target.value }));
                }}
                placeholder="/v2/findings"
                className={INPUT_CLASS}
              />
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label
                htmlFor="generic-file-url"
                className="block text-xs font-medium text-slate-700"
              >
                HTTPS File URL (Max 5 MiB)
              </label>
              <input
                id="generic-file-url"
                type="url"
                value={asStringValue(parsedConfig.file_url)}
                onChange={(e) => {
                  onUpdateConfig((d) => ({ ...d, file_url: e.target.value }));
                }}
                placeholder="https://exports.vendor.example.com/vulns.csv"
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label
                htmlFor="generic-file-fmt"
                className="block text-xs font-medium text-slate-700"
              >
                File Format
              </label>
              <select
                id="generic-file-fmt"
                value={fileFormat}
                onChange={(e) => {
                  const fmt = e.target.value === 'csv' ? 'csv' : 'json';
                  onUpdateConfig((d) => ({ ...d, file_format: fmt }));
                  onFileFormatChange(fmt);
                }}
                className={SELECT_CLASS}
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
                  onChange={(e) => {
                    onUpdateConfig((d) => ({ ...d, csv_delimiter: e.target.value }));
                  }}
                  className={SELECT_CLASS}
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

      <GenericAuthSettings
        mode={mode}
        parsedConfig={parsedConfig}
        formValues={formValues}
        formErrors={formErrors}
        editingConnector={editingConnector}
        onUpdateConfig={onUpdateConfig}
        onChangeFormValues={onChangeFormValues}
      />

      {mode === 'rest_pull' && (
        <GenericPaginationSettings
          pagStyle={pagStyle}
          pagCfg={pagCfg}
          onUpdateConfig={onUpdateConfig}
        />
      )}
    </>
  );
}
