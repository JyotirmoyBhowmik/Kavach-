import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { ConnectorRecord, ConnectorRotateCredentialsInput } from '../types/api';

interface FieldSpec {
  key: string;
  label: string;
  required: boolean;
  secret?: boolean;
}

function getCredentialFieldsForConnector(connector: ConnectorRecord): FieldSpec[] {
  const type = connector.type.toLowerCase();
  if (type === 'tenable') {
    return [
      { key: 'access_key', label: 'Tenable Access Key', required: true, secret: true },
      { key: 'secret_key', label: 'Tenable Secret Key', required: true, secret: true },
    ];
  }
  if (type === 'aws_inspector') {
    return [
      { key: 'external_id', label: 'IAM Role External ID', required: true },
      {
        key: 'webhook_secret',
        label: 'EventBridge Webhook Secret (optional)',
        required: false,
        secret: true,
      },
    ];
  }
  if (type === 'microsoft_defender') {
    return [
      { key: 'tenant_id', label: 'Entra Tenant ID', required: true },
      { key: 'client_id', label: 'Entra Client ID', required: true },
      { key: 'client_secret', label: 'Entra Client Secret', required: true, secret: true },
    ];
  }
  if (type === 'crowdstrike_falcon') {
    return [
      { key: 'client_id', label: 'Falcon API Client ID', required: true },
      { key: 'client_secret', label: 'Falcon API Client Secret', required: true, secret: true },
    ];
  }
  if (type === 'generic') {
    const rawMode =
      typeof connector.config.mode === 'string' ? connector.config.mode.toLowerCase() : 'rest_pull';
    const authObj =
      connector.config.auth &&
      typeof connector.config.auth === 'object' &&
      !Array.isArray(connector.config.auth)
        ? (connector.config.auth as Record<string, unknown>)
        : {};
    const authType = typeof authObj.type === 'string' ? authObj.type.toLowerCase() : 'bearer';
    if (rawMode === 'webhook') {
      return [
        { key: 'webhook_secret', label: 'Webhook HMAC Secret', required: true, secret: true },
      ];
    }
    if (authType === 'api_key_header') {
      return [{ key: 'api_key', label: 'API Key Header Value', required: true, secret: true }];
    }
    if (authType === 'basic') {
      return [
        { key: 'basic_username', label: 'Basic Auth Username', required: true },
        { key: 'basic_password', label: 'Basic Auth Password', required: true, secret: true },
      ];
    }
    if (authType === 'oauth_client_credentials') {
      return [
        { key: 'oauth_client_id', label: 'OAuth Client ID', required: true },
        { key: 'oauth_client_secret', label: 'OAuth Client Secret', required: true, secret: true },
      ];
    }
    return [{ key: 'bearer_token', label: 'Bearer Token', required: true, secret: true }];
  }
  return [{ key: 'api_token', label: 'API Token', required: true, secret: true }];
}

export function ConnectorRotateCredsModal({
  connector,
  onClose,
  onRotate,
}: {
  connector: ConnectorRecord;
  onClose: () => void;
  onRotate: (connectorId: string, payload: ConnectorRotateCredentialsInput) => Promise<void>;
}) {
  const fields = getCredentialFieldsForConnector(connector);
  const [values, setValues] = useState<Record<string, string>>({});
  const [clearLastError, setClearLastError] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const credentials: Record<string, string> = {};
    for (const f of fields) {
      const val = (values[f.key] ?? '').trim();
      if (f.required && !val) {
        setError(`${f.label} is required.`);
        return;
      }
      if (val) credentials[f.key] = val;
    }
    setSaving(true);
    try {
      await onRotate(connector.id, { credentials, clear_last_error: clearLastError });
      onClose();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="rotate-creds-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="rotate-creds-title" className="text-base font-bold text-slate-900">
          Rotate Credentials — {connector.name}
        </h2>
        <p className="mt-1 font-mono text-xs text-slate-500">
          {connector.type} · current key:{connector.credentials_key_id}
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          {fields.map((f) => (
            <div key={f.key}>
              <label
                htmlFor={`rotate-field-${f.key}`}
                className="block text-xs font-medium text-slate-700"
              >
                {f.label}
              </label>
              <input
                id={`rotate-field-${f.key}`}
                type={f.secret ? 'password' : 'text'}
                required={f.required}
                autoComplete="off"
                value={values[f.key] ?? ''}
                onChange={(e) => {
                  setValues((prev) => ({ ...prev, [f.key]: e.target.value }));
                }}
                className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
              />
            </div>
          ))}
          <label className="flex items-center gap-2 pt-1 text-xs text-slate-700">
            <input
              type="checkbox"
              checked={clearLastError}
              onChange={(e) => {
                setClearLastError(e.target.checked);
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Clear last error and reset consecutive failures</span>
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              disabled={saving}
              onClick={onClose}
              className="rounded border border-slate-300 px-3.5 py-1.5 text-sm text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {saving ? 'Rotating…' : 'Rotate Credentials'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
