import type { Dispatch, SetStateAction } from 'react';
import { Check, Copy, Sparkles } from 'lucide-react';
import {
  buildAwsInspectorEventBridgePatternJson,
  buildAwsInspectorIamPolicyJson,
  buildAwsInspectorTrustPolicyJson,
  buildAwsInspectorWebhookUrl,
  generateSecureExternalId,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type { ConnectorFormValues, ConnectorRecord } from '../types/api';

interface AwsInspectorCredentialFieldsProps {
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  apiBaseUrl: string;
  tenantId: string;
  awsGuideTab: 'iam' | 'trust' | 'eventbridge';
  onChangeAwsGuideTab: (tab: 'iam' | 'trust' | 'eventbridge') => void;
  copiedKey: string | null;
  onCopyText: (key: string, value: string) => Promise<void>;
  onChangeFormValues: Dispatch<SetStateAction<ConnectorFormValues>>;
}

const AWS_DRAWER_TABS: ReadonlyArray<{ id: 'iam' | 'trust' | 'eventbridge'; label: string }> = [
  { id: 'iam', label: 'IAM Policy' },
  { id: 'trust', label: 'Trust Policy' },
  { id: 'eventbridge', label: 'EventBridge' },
];

export function AwsInspectorCredentialFields({
  formValues,
  formErrors,
  editingConnector,
  apiBaseUrl,
  tenantId,
  awsGuideTab,
  onChangeAwsGuideTab,
  copiedKey,
  onCopyText,
  onChangeFormValues,
}: AwsInspectorCredentialFieldsProps) {
  return (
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
              onClick={() => {
                onChangeFormValues((prev) => ({
                  ...prev,
                  external_id: generateSecureExternalId(),
                }));
              }}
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
            onChange={(event) => {
              onChangeFormValues((prev) => ({ ...prev, external_id: event.target.value }));
            }}
            placeholder={
              editingConnector ? 'Leave blank to keep saved ExternalId' : 'kavach-ext-...'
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
            onChange={(event) => {
              onChangeFormValues((prev) => ({
                ...prev,
                webhook_secret: event.target.value,
              }));
            }}
            placeholder="Optional HMAC-SHA256 secret for real-time EventBridge push"
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {formErrors.webhook_secret && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.webhook_secret}</p>
          )}
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-800">AWS Copy-Paste Setup</span>
            <div className="flex items-center gap-1">
              {AWS_DRAWER_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    onChangeAwsGuideTab(tab.id);
                  }}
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
                  onClick={() => void onCopyText('drawer-iam', buildAwsInspectorIamPolicyJson())}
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
                    void onCopyText(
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
                  {buildAwsInspectorWebhookUrl(apiBaseUrl, tenantId, editingConnector?.id)}
                </code>
              </p>
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-slate-500">
                  EventBridge rule pattern (sign with X-Kavach-Timestamp &amp; X-Kavach-Signature)
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void onCopyText('drawer-eb', buildAwsInspectorEventBridgePatternJson())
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
  );
}
