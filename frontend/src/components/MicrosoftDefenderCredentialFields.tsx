import type { Dispatch, SetStateAction } from 'react';
import { Check, Copy } from 'lucide-react';
import {
  buildMicrosoftDefenderPermissionsGuide,
  type ConnectorFormErrors,
} from '../lib/connectorDomain';
import type { ConnectorFormValues, ConnectorRecord } from '../types/api';

interface MicrosoftDefenderCredentialFieldsProps {
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  defenderGuideTab: 'cloud' | 'endpoint' | 'cli';
  onChangeDefenderGuideTab: (tab: 'cloud' | 'endpoint' | 'cli') => void;
  copiedKey: string | null;
  onCopyText: (key: string, value: string) => Promise<void>;
  onChangeFormValues: Dispatch<SetStateAction<ConnectorFormValues>>;
}

const TABS: ReadonlyArray<{ id: 'cloud' | 'endpoint' | 'cli'; label: string }> = [
  { id: 'cloud', label: 'Cloud RBAC' },
  { id: 'endpoint', label: 'Endpoint API' },
  { id: 'cli', label: 'Azure CLI' },
];

export function MicrosoftDefenderCredentialFields({
  formValues,
  formErrors,
  editingConnector,
  defenderGuideTab,
  onChangeDefenderGuideTab,
  copiedKey,
  onCopyText,
  onChangeFormValues,
}: MicrosoftDefenderCredentialFieldsProps) {
  const defenderGuide = buildMicrosoftDefenderPermissionsGuide(formValues.entra_client_id);

  return (
    <>
      <p className="text-xs text-slate-600">
        {editingConnector
          ? 'Saved Entra ID client credentials are encrypted and never displayed. Leave all three fields blank to keep saved credentials, or enter all three to rotate them.'
          : 'Register an Entra ID application with read-only permissions for Defender for Cloud (Azure Resource Graph) and/or Defender Vulnerability Management. Credentials are encrypted on save and never returned.'}
      </p>
      <div className="space-y-3">
        <div>
          <label
            htmlFor="connector-entra-tenant-id"
            className="block text-xs font-medium text-slate-700"
          >
            Entra Directory (Tenant) ID
          </label>
          <input
            id="connector-entra-tenant-id"
            type="text"
            autoComplete="off"
            required={!editingConnector}
            value={formValues.entra_tenant_id}
            onChange={(event) => {
              onChangeFormValues((prev) => ({
                ...prev,
                entra_tenant_id: event.target.value,
              }));
            }}
            placeholder={
              editingConnector
                ? 'Leave blank to keep saved Tenant ID'
                : '00000000-0000-0000-0000-000000000000'
            }
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {formErrors.entra_tenant_id && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.entra_tenant_id}</p>
          )}
        </div>

        <div>
          <label
            htmlFor="connector-entra-client-id"
            className="block text-xs font-medium text-slate-700"
          >
            Entra Application (Client) ID
          </label>
          <input
            id="connector-entra-client-id"
            type="text"
            autoComplete="off"
            required={!editingConnector}
            value={formValues.entra_client_id}
            onChange={(event) => {
              onChangeFormValues((prev) => ({
                ...prev,
                entra_client_id: event.target.value,
              }));
            }}
            placeholder={
              editingConnector
                ? 'Leave blank to keep saved Client ID'
                : '11111111-1111-1111-1111-111111111111'
            }
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {formErrors.entra_client_id && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.entra_client_id}</p>
          )}
        </div>

        <div>
          <label
            htmlFor="connector-entra-client-secret"
            className="block text-xs font-medium text-slate-700"
          >
            Entra Client Secret Value
          </label>
          <input
            id="connector-entra-client-secret"
            type="password"
            autoComplete="new-password"
            required={!editingConnector}
            value={formValues.entra_client_secret}
            onChange={(event) => {
              onChangeFormValues((prev) => ({
                ...prev,
                entra_client_secret: event.target.value,
              }));
            }}
            placeholder={
              editingConnector
                ? 'Leave blank to keep saved Client Secret'
                : 'Entra ID app client secret value'
            }
            className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {formErrors.entra_client_secret && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.entra_client_secret}</p>
          )}
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-800">
              Minimum Read-Only Permissions
            </span>
            <div className="flex items-center gap-1">
              {TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    onChangeDefenderGuideTab(tab.id);
                  }}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                    defenderGuideTab === tab.id
                      ? 'bg-slate-900 text-white'
                      : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {defenderGuideTab === 'cloud' && (
            <div className="space-y-1.5 text-[11px] text-slate-600">
              <p>
                Scope: <code className="font-mono text-slate-900">{defenderGuide.cloudScope}</code>
              </p>
              <ul className="space-y-1 pl-4 list-disc">
                {defenderGuide.azureRbacRoles.map((item) => (
                  <li key={item.role}>
                    <span className="font-mono font-semibold text-slate-900">{item.role}</span> (
                    {item.scope}) — {item.purpose}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {defenderGuideTab === 'endpoint' && (
            <div className="space-y-1.5 text-[11px] text-slate-600">
              <p>
                Scope:{' '}
                <code className="font-mono text-slate-900">{defenderGuide.endpointScope}</code>{' '}
                (API: <span className="font-medium">WindowsDefenderATP</span>, Application
                permissions + Admin Consent):
              </p>
              <ul className="space-y-1 pl-4 list-disc">
                {defenderGuide.entraApplicationPermissions.map((item) => (
                  <li key={item.permission}>
                    <span className="font-mono font-semibold text-slate-900">
                      {item.permission}
                    </span>{' '}
                    — {item.purpose}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {defenderGuideTab === 'cli' && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-slate-500">
                  Assign read-only Azure RBAC roles
                </span>
                <button
                  type="button"
                  onClick={() =>
                    void onCopyText('drawer-defender-cli', defenderGuide.azureCliSnippet)
                  }
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
                >
                  {copiedKey === 'drawer-defender-cli' ? (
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
                {defenderGuide.azureCliSnippet}
              </pre>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
