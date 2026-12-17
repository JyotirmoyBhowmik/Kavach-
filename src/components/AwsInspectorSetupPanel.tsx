import { Check, Copy } from 'lucide-react';
import {
  buildAwsInspectorEventBridgePatternJson,
  buildAwsInspectorIamPolicyJson,
  buildAwsInspectorTrustPolicyJson,
  buildAwsInspectorWebhookUrl,
} from '../lib/connectorDomain';
import type { ConnectorRecord } from '../types/api';

interface AwsInspectorSetupPanelProps {
  connector: ConnectorRecord;
  apiBaseUrl: string;
  activeTab: 'iam' | 'trust' | 'eventbridge';
  onChangeTab: (tab: 'iam' | 'trust' | 'eventbridge') => void;
  copiedKey: string | null;
  onCopyText: (key: string, value: string) => Promise<void>;
}

const AWS_TABS: ReadonlyArray<{ id: 'iam' | 'trust' | 'eventbridge'; label: string }> = [
  { id: 'iam', label: 'IAM Policy' },
  { id: 'trust', label: 'Trust Policy' },
  { id: 'eventbridge', label: 'EventBridge Push' },
];

export function AwsInspectorSetupPanel({
  connector,
  apiBaseUrl,
  activeTab,
  onChangeTab,
  copiedKey,
  onCopyText,
}: AwsInspectorSetupPanelProps) {
  const webhookUrl = buildAwsInspectorWebhookUrl(apiBaseUrl, connector.tenant_id, connector.id);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            AWS IAM &amp; EventBridge Setup · {connector.name}
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Copy-paste least-privilege IAM role policy, ExternalId trust policy, and signed
            EventBridge push webhook configuration.
          </p>
        </div>
        <div className="flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 p-0.5">
          {AWS_TABS.map((tab) => (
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
        {activeTab === 'iam' && (
          <>
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs text-slate-600">
                Attach this read-only inline policy to the cross-account IAM role in each AWS
                account.
              </p>
              <button
                type="button"
                onClick={() => void onCopyText('panel-iam', buildAwsInspectorIamPolicyJson())}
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

        {activeTab === 'trust' && (
          <>
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs text-slate-600">
                Configure this Trust Relationship on the IAM role and substitute your saved
                write-only ExternalId.
              </p>
              <button
                type="button"
                onClick={() =>
                  void onCopyText(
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

        {activeTab === 'eventbridge' && (
          <div className="space-y-3">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-700">
                  Signed Webhook Endpoint (POST)
                </span>
                <button
                  type="button"
                  onClick={() => void onCopyText('panel-webhook-url', webhookUrl)}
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
              <code className="block break-all font-mono text-xs text-slate-900">{webhookUrl}</code>
              <p className="text-xs text-slate-600">
                Sign each EventBridge delivery using a signing Lambda forwarder sending{' '}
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
                  void onCopyText('panel-eb', buildAwsInspectorEventBridgePatternJson())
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
  );
}
