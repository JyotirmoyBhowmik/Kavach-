import { Check, Copy, Pencil } from 'lucide-react';
import {
  buildCrowdStrikeFalconSetupGuide,
  buildGenericWebhookUrl,
  buildMicrosoftDefenderPermissionsGuide,
  resolveCrowdStrikeCloudOption,
} from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import type { ConnectorRecord } from '../types/api';

interface MicrosoftDefenderSetupPanelProps {
  connector: ConnectorRecord;
  activeTab: 'cloud' | 'endpoint' | 'cli';
  onChangeTab: (tab: 'cloud' | 'endpoint' | 'cli') => void;
  copiedKey: string | null;
  onCopyText: (key: string, value: string) => Promise<void>;
}

const DEFENDER_TABS: ReadonlyArray<{ id: 'cloud' | 'endpoint' | 'cli'; label: string }> = [
  { id: 'cloud', label: 'Defender for Cloud' },
  { id: 'endpoint', label: 'Defender Endpoint' },
  { id: 'cli', label: 'Azure CLI' },
];

export function MicrosoftDefenderSetupPanel({
  connector,
  activeTab,
  onChangeTab,
  copiedKey,
  onCopyText,
}: MicrosoftDefenderSetupPanelProps) {
  const defenderGuide = buildMicrosoftDefenderPermissionsGuide();

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Microsoft Entra ID &amp; Defender Setup · {connector.name}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Minimum read-only permissions required for Defender for Cloud (Azure Resource Graph) and
            Defender Vulnerability Management / Defender for Endpoint.
          </p>
        </div>
        <div className="flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 p-0.5">
          {DEFENDER_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                onChangeTab(tab.id);
              }}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                activeTab === tab.id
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
        {activeTab === 'cloud' && (
          <div className="space-y-3">
            <p className="text-xs text-slate-600">
              Token scope:{' '}
              <code className="font-mono text-slate-900">{defenderGuide.cloudScope}</code>. Assign
              these read-only Azure RBAC roles to the Entra ID Enterprise Application at the
              Management Group or Subscription level:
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

        {activeTab === 'endpoint' && (
          <div className="space-y-3">
            <p className="text-xs text-slate-600">
              Token scope:{' '}
              <code className="font-mono text-slate-900">{defenderGuide.endpointScope}</code>. Grant
              these Application permissions under{' '}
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
                      <td className="px-3.5 py-2 text-slate-700">{item.type} (Admin consent)</td>
                      <td className="px-3.5 py-2 text-slate-600">{item.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'cli' && (
          <>
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs text-slate-600">
                Copy-paste Azure CLI commands to assign minimum read-only RBAC roles.
              </p>
              <button
                type="button"
                onClick={() => void onCopyText('panel-defender-cli', defenderGuide.azureCliSnippet)}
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
}

export function CrowdStrikeSetupPanel({ connector }: { connector: ConnectorRecord }) {
  const falconGuide = buildCrowdStrikeFalconSetupGuide();
  const cloudInput =
    typeof connector.config.cloud === 'string'
      ? connector.config.cloud
      : typeof connector.config.base_url === 'string'
        ? connector.config.base_url
        : undefined;
  const activeCloud = resolveCrowdStrikeCloudOption(cloudInput);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            CrowdStrike Falcon Spotlight Setup · {connector.name}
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
                  <td className="px-3.5 py-2 font-mono font-medium text-slate-900">{item.scope}</td>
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
}

interface GenericConnectorSummaryPanelProps {
  connector: ConnectorRecord;
  apiBaseUrl: string;
  isAdmin: boolean;
  copiedKey: string | null;
  onCopyText: (key: string, value: string) => Promise<void>;
  onOpenBuilder: (connector: ConnectorRecord) => void;
}

export function GenericConnectorSummaryPanel({
  connector,
  apiBaseUrl,
  isAdmin,
  copiedKey,
  onCopyText,
  onOpenBuilder,
}: GenericConnectorSummaryPanelProps) {
  const cfg = connector.config;
  const mode = asStringValue(cfg.mode, 'rest_pull');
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
  const webhookUrl = buildGenericWebhookUrl(apiBaseUrl, connector.tenant_id, connector.id);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Generic Connector Summary · {connector.name}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Mode: <code className="font-mono text-slate-900">{mode}</code> · Auth:{' '}
            <code className="font-mono text-slate-900">{asStringValue(authObj.type, 'none')}</code>
            {mode === 'rest_pull' && (
              <>
                {' '}
                · Pagination:{' '}
                <code className="font-mono text-slate-900">
                  {asStringValue(pagObj.style, 'none')}
                </code>
              </>
            )}
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={() => {
              onOpenBuilder(connector);
            }}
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
                onClick={() => void onCopyText('panel-generic-webhook', webhookUrl)}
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
}
