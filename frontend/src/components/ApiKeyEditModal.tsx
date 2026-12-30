import { useState, type FormEvent } from 'react';
import { ALLOWED_API_KEY_SCOPES, API_KEY_SCOPE_LABELS } from '../lib/integrationDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { ApiKeyRecord, ApiKeyRole, ApiKeyUpdateInput } from '../types/api';

const API_KEY_ROLES: readonly ApiKeyRole[] = ['analyst', 'remediator', 'auditor', 'tenant_admin'];

export function ApiKeyEditModal({
  apiKey,
  onClose,
  onSave,
}: {
  apiKey: ApiKeyRecord;
  onClose: () => void;
  onSave: (keyId: string, payload: ApiKeyUpdateInput) => Promise<void>;
}) {
  const initialRole: ApiKeyRole = API_KEY_ROLES.includes(apiKey.role as ApiKeyRole)
    ? (apiKey.role as ApiKeyRole)
    : 'analyst';
  const [name, setName] = useState(apiKey.name);
  const [description, setDescription] = useState(apiKey.description ?? '');
  const [role, setRole] = useState<ApiKeyRole>(initialRole);
  const [scopes, setScopes] = useState<string[]>(apiKey.scopes);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleScope = (scope: string) => {
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((item) => item !== scope) : [...prev, scope],
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (name.trim().length < 2) {
      setError('API key name must be at least 2 characters.');
      return;
    }
    if (scopes.length === 0) {
      setError('Select at least one permission scope.');
      return;
    }
    setSaving(true);
    try {
      await onSave(apiKey.id, {
        name: name.trim(),
        description: description.trim() || null,
        role,
        scopes,
      });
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
      aria-labelledby="edit-api-key-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="edit-api-key-title" className="text-base font-bold text-slate-900">
          Edit API Key — {apiKey.name}
        </h2>
        <p className="mt-1 font-mono text-xs text-slate-500">Prefix: {apiKey.key_prefix}…</p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="edit-apikey-name"
                className="block text-xs font-medium text-slate-700"
              >
                Key Name
              </label>
              <input
                id="edit-apikey-name"
                type="text"
                required
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                }}
                className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
            <div>
              <label
                htmlFor="edit-apikey-role"
                className="block text-xs font-medium text-slate-700"
              >
                Effective Role
              </label>
              <select
                id="edit-apikey-role"
                value={role}
                onChange={(e) => {
                  setRole(e.target.value as ApiKeyRole);
                }}
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900"
              >
                {API_KEY_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="edit-apikey-desc" className="block text-xs font-medium text-slate-700">
              Description (optional)
            </label>
            <input
              id="edit-apikey-desc"
              type="text"
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <fieldset>
            <legend className="mb-2 text-xs font-medium text-slate-700">
              Scoped Permissions ({scopes.length} selected)
            </legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {ALLOWED_API_KEY_SCOPES.map((scope) => {
                const scopeId = `edit-apikey-scope-${scope}`;
                return (
                  <div
                    key={scope}
                    className="flex items-start gap-2 rounded border border-slate-200 px-3 py-2 text-xs text-slate-700"
                  >
                    <input
                      id={scopeId}
                      type="checkbox"
                      checked={scopes.includes(scope)}
                      onChange={() => {
                        toggleScope(scope);
                      }}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300"
                    />
                    <label htmlFor={scopeId} className="cursor-pointer">
                      <span className="block font-mono font-semibold text-slate-900">{scope}</span>
                      <span className="block text-slate-500">{API_KEY_SCOPE_LABELS[scope]}</span>
                    </label>
                  </div>
                );
              })}
            </div>
          </fieldset>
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
              {saving ? 'Saving…' : 'Save API Key'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
