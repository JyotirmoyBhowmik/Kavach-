import { useState, type FormEvent } from 'react';
import { Copy, KeyRound, Plus } from 'lucide-react';
import {
  ALLOWED_API_KEY_SCOPES,
  API_KEY_SCOPE_LABELS,
  getApiKeyStatusLabel,
  validateApiKeyCreate,
} from '../lib/integrationDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  ApiKeyCreatedResult,
  ApiKeyCreateInput,
  ApiKeyRecord,
  ApiKeyRole,
  ApiKeyUpdateInput,
} from '../types/api';
import { ApiKeyEditModal } from './ApiKeyEditModal';
import { ConfirmActionModal } from './ConfirmActionModal';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

interface ApiKeysTabProps {
  apiKeys: readonly ApiKeyRecord[];
  canManage: boolean;
  isBusy: boolean;
  onSetBusy: (busy: boolean) => void;
  onStatus: (msg: string | null) => void;
  onError: (msg: string | null) => void;
  onCopy: (label: string, value: string) => void;
  onCreateKey: (payload: ApiKeyCreateInput) => Promise<ApiKeyCreatedResult>;
  onUpdateKey: (keyId: string, payload: ApiKeyUpdateInput) => Promise<ApiKeyRecord>;
  onRevokeKey: (keyId: string) => Promise<ApiKeyRecord>;
}

export function ApiKeysTab({
  apiKeys,
  canManage,
  isBusy,
  onSetBusy,
  onStatus,
  onError,
  onCopy,
  onCreateKey,
  onUpdateKey,
  onRevokeKey,
}: ApiKeysTabProps) {
  const [keyName, setKeyName] = useState('');
  const [keyDescription, setKeyDescription] = useState('');
  const [keyRole, setKeyRole] = useState<ApiKeyRole>('analyst');
  const [keyExpiresDays, setKeyExpiresDays] = useState<string>('90');
  const [keyScopes, setKeyScopes] = useState<string[]>(['findings:read', 'scans:write']);
  const [createdKeySecret, setCreatedKeySecret] = useState<{
    name: string;
    plaintext: string;
  } | null>(null);
  const [editingKey, setEditingKey] = useState<ApiKeyRecord | null>(null);
  const [revokingKey, setRevokingKey] = useState<ApiKeyRecord | null>(null);

  const toggleScope = (scope: string) => {
    setKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope],
    );
  };

  const handleCreateApiKey = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onError(null);
    onStatus(null);
    const parsedDays = keyExpiresDays.trim() === '' ? null : Number.parseInt(keyExpiresDays, 10);
    if (keyExpiresDays.trim() !== '' && Number.isNaN(parsedDays)) {
      onError('Expiry days must be a valid integer or blank for no expiry.');
      return;
    }
    const payload = {
      name: keyName.trim(),
      description: keyDescription.trim() || null,
      role: keyRole,
      scopes: keyScopes,
      expires_in_days: parsedDays,
    };
    const err = validateApiKeyCreate(payload);
    if (err) {
      onError(err);
      return;
    }
    onSetBusy(true);
    try {
      const created = await onCreateKey(payload);
      setCreatedKeySecret({ name: created.api_key.name, plaintext: created.plaintext_key });
      setKeyName('');
      setKeyDescription('');
      onStatus('API key created. Copy the plaintext secret now; it is hashed at rest.');
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleConfirmRevokeKey = async (keyId: string) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const updated = await onRevokeKey(keyId);
      onStatus(`API key "${updated.name}" revoked.`);
      setRevokingKey(null);
    } finally {
      onSetBusy(false);
    }
  };

  const handleSaveEditedKey = async (keyId: string, payload: ApiKeyUpdateInput) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      const updated = await onUpdateKey(keyId, payload);
      onStatus(`Updated API key "${updated.name}".`);
    } finally {
      onSetBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {createdKeySecret && (
        <div
          role="status"
          className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-5 text-xs text-amber-950"
        >
          <p className="text-sm font-semibold">
            One-time API Key for &ldquo;{createdKeySecret.name}&rdquo;
          </p>
          <p>
            Copy this key immediately. Kavach stores only a SHA-256 digest and cannot recover it
            once dismissed. Authenticate via <code className="font-mono">X-API-Key</code> or{' '}
            <code className="font-mono">Authorization: Bearer ...</code>.
          </p>
          <div className="flex items-center justify-between gap-2 rounded border border-amber-200 bg-white px-3 py-2 font-mono text-sm text-slate-900">
            <span className="select-all break-all">{createdKeySecret.plaintext}</span>
            <button
              type="button"
              onClick={() => {
                onCopy('API key', createdKeySecret.plaintext);
              }}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-300 px-2.5 py-1 font-sans text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy Key</span>
            </button>
          </div>
        </div>
      )}

      {canManage && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-slate-700" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-900">Issue Automation API Key</h2>
          </div>
          <form onSubmit={(e) => void handleCreateApiKey(e)} className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label htmlFor="api-key-name" className="block text-xs font-medium text-slate-700">
                  Key name
                </label>
                <input
                  id="api-key-name"
                  type="text"
                  value={keyName}
                  onChange={(e) => {
                    setKeyName(e.target.value);
                  }}
                  placeholder="GitHub Actions CI Scanner"
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="api-key-role" className="block text-xs font-medium text-slate-700">
                  Effective role
                </label>
                <select
                  id="api-key-role"
                  value={keyRole}
                  onChange={(e) => {
                    setKeyRole(e.target.value as ApiKeyRole);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
                >
                  <option value="analyst">analyst</option>
                  <option value="remediator">remediator</option>
                  <option value="auditor">auditor</option>
                  <option value="tenant_admin">tenant_admin</option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="api-key-expiry"
                  className="block text-xs font-medium text-slate-700"
                >
                  Expires in days (1–365 or blank)
                </label>
                <input
                  id="api-key-expiry"
                  type="number"
                  min={1}
                  max={365}
                  value={keyExpiresDays}
                  onChange={(e) => {
                    setKeyExpiresDays(e.target.value);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm tabular-nums text-slate-900"
                />
              </div>
            </div>

            <div>
              <label htmlFor="api-key-desc" className="block text-xs font-medium text-slate-700">
                Description (optional)
              </label>
              <input
                id="api-key-desc"
                type="text"
                value={keyDescription}
                onChange={(e) => {
                  setKeyDescription(e.target.value);
                }}
                placeholder="Uploads SARIF / Trivy reports and reads remediation SLA state"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>

            <div>
              <span className="mb-2 block text-xs font-medium text-slate-700">
                Scoped Permissions
              </span>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {ALLOWED_API_KEY_SCOPES.map((scope) => (
                  <div
                    key={scope}
                    className="flex items-start gap-2 rounded border border-slate-200 px-3 py-2 text-xs text-slate-700"
                  >
                    <input
                      id={`api-key-scope-${scope}`}
                      type="checkbox"
                      checked={keyScopes.includes(scope)}
                      onChange={() => {
                        toggleScope(scope);
                      }}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300"
                    />
                    <label htmlFor={`api-key-scope-${scope}`} className="cursor-pointer">
                      <span className="block font-mono font-semibold text-slate-900">{scope}</span>
                      <span className="block text-slate-500">{API_KEY_SCOPE_LABELS[scope]}</span>
                    </label>
                  </div>
                ))}
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={isBusy}
                className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Generate API Key</span>
              </button>
            </div>
          </form>
        </section>
      )}

      <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 className="text-base font-semibold text-slate-900">
            Issued API Keys ({apiKeys.length})
          </h2>
        </div>
        {apiKeys.length === 0 ? (
          <p className="p-6 text-sm text-slate-500">No automation API keys issued yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-3 font-semibold">Name &amp; Prefix</th>
                  <th className="px-4 py-3 font-semibold">Role &amp; Scopes</th>
                  <th className="px-4 py-3 font-semibold">Last Used</th>
                  <th className="px-4 py-3 font-semibold">Expiry / Status</th>
                  <th className="px-4 py-3 text-right font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {apiKeys.map((key) => {
                  const statusLabel = getApiKeyStatusLabel(key);
                  return (
                    <tr key={key.id}>
                      <td className="px-4 py-3 align-top">
                        <p className="font-semibold text-slate-900">{key.name}</p>
                        <p className="font-mono text-slate-500">{key.key_prefix}…</p>
                        {key.description && (
                          <p className="mt-0.5 text-slate-500">{key.description}</p>
                        )}
                      </td>
                      <td className="px-4 py-3 align-top">
                        <p className="font-mono font-semibold text-slate-800">{key.role}</p>
                        <p className="mt-0.5 font-mono text-slate-600">{key.scopes.join(', ')}</p>
                      </td>
                      <td className="px-4 py-3 align-top font-mono tabular-nums text-slate-600">
                        <p>{formatDateTime(key.last_used_at)}</p>
                        {key.last_used_ip && <p className="text-slate-500">{key.last_used_ip}</p>}
                      </td>
                      <td className="px-4 py-3 align-top font-mono tabular-nums">
                        <p
                          className={`font-semibold ${
                            statusLabel === 'Active'
                              ? 'text-emerald-700'
                              : statusLabel === 'Expired'
                                ? 'text-amber-700'
                                : 'text-red-700'
                          }`}
                        >
                          {statusLabel}
                        </p>
                        <p className="text-slate-500">
                          {key.expires_at
                            ? `Expires ${formatDateTime(key.expires_at)}`
                            : 'No expiry'}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-right align-top">
                        {canManage && statusLabel === 'Active' && (
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => {
                                setEditingKey(key);
                              }}
                              className="inline-flex min-h-8 shrink-0 items-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => {
                                setRevokingKey(key);
                              }}
                              className="inline-flex min-h-8 shrink-0 items-center whitespace-nowrap rounded-md border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60"
                            >
                              Revoke
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {editingKey && (
        <ApiKeyEditModal
          apiKey={editingKey}
          onClose={() => {
            setEditingKey(null);
          }}
          onSave={handleSaveEditedKey}
        />
      )}

      {revokingKey && (
        <ConfirmActionModal
          title={`Revoke API key "${revokingKey.name}"?`}
          description="Requests authenticating with this key will immediately fail with 401. This action cannot be undone."
          confirmLabel="Revoke API Key"
          variant="danger"
          onCancel={() => {
            setRevokingKey(null);
          }}
          onConfirm={async () => {
            await handleConfirmRevokeKey(revokingKey.id);
          }}
        />
      )}
    </div>
  );
}
