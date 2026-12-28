import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { validateActAsInput, validateSuspendReason } from '../lib/platformDomain';
import type { ActAsStartInput, ActingSessionState, PlatformTenantCounts } from '../types/api';

interface ActAsTenantModalProps {
  tenant: PlatformTenantCounts;
  onClose: () => void;
  onStartActing: (input: ActAsStartInput) => Promise<ActingSessionState>;
  onSuccess: () => void;
}

export function ActAsTenantModal({
  tenant,
  onClose,
  onStartActing,
  onSuccess,
}: ActAsTenantModalProps) {
  const [readOnly, setReadOnly] = useState(true);
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    const validationErr = validateActAsInput({ tenantId: tenant.id, reason, readOnly });
    if (validationErr) {
      setError(validationErr);
      return;
    }
    setSubmitting(true);
    try {
      await onStartActing({ tenant_id: tenant.id, reason: reason.trim(), read_only: readOnly });
      onSuccess();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="act-as-heading"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6">
        <h2 id="act-as-heading" className="text-lg font-bold text-slate-900">
          Open as {tenant.name}
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Issues a 30-minute scoped acting session bound to{' '}
          <span className="font-mono">{tenant.slug}</span>. All actions are recorded in both the
          target tenant audit log and the platform audit log.
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div className="flex items-start gap-2.5 text-sm text-slate-800">
            <input
              id="act-as-read-only"
              type="checkbox"
              checked={readOnly}
              onChange={(e) => {
                setReadOnly(e.target.checked);
              }}
              className="mt-1 h-4 w-4 rounded border-slate-300"
            />
            <label htmlFor="act-as-read-only" className="cursor-pointer">
              <span className="font-medium">Read-only session (recommended default)</span>
              <span className="block text-xs text-slate-500">
                {readOnly
                  ? 'Blocks all POST, PATCH, PUT, and DELETE mutations inside the target tenant.'
                  : 'Write access enabled: mutations will be executed inside the target tenant.'}
              </span>
            </label>
          </div>
          <div>
            <label htmlFor="act-as-reason" className="block text-xs font-medium text-slate-700">
              Audit reason (required)
            </label>
            <textarea
              id="act-as-reason"
              required
              rows={3}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="Describe the support ticket or investigation scope"
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              {submitting ? 'Starting…' : 'Start acting session'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

interface TenantLifecycleModalProps {
  tenant: PlatformTenantCounts;
  mode: 'suspend' | 'reactivate';
  onClose: () => void;
  onConfirm: (tenantId: string, mode: 'suspend' | 'reactivate', reason: string) => Promise<void>;
}

export function TenantLifecycleModal({
  tenant,
  mode,
  onClose,
  onConfirm,
}: TenantLifecycleModalProps) {
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    if (mode === 'suspend') {
      const msg = validateSuspendReason(reason);
      if (msg) {
        setError(msg);
        return;
      }
    }
    setSubmitting(true);
    try {
      await onConfirm(tenant.id, mode, reason.trim());
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="lifecycle-heading"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6">
        <h2 id="lifecycle-heading" className="text-lg font-bold text-slate-900">
          {mode === 'suspend' ? `Suspend ${tenant.name}` : `Reactivate ${tenant.name}`}
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          {mode === 'suspend'
            ? 'Retains all tenant data while immediately blocking user logins and endpoint agent check-ins.'
            : 'Restores user login, session refresh, and endpoint agent check-ins for this tenant.'}
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div>
            <label htmlFor="lifecycle-reason" className="block text-xs font-medium text-slate-700">
              {mode === 'suspend' ? 'Suspension reason (required)' : 'Reactivation note (optional)'}
            </label>
            <textarea
              id="lifecycle-reason"
              required={mode === 'suspend'}
              rows={2}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder={
                mode === 'suspend'
                  ? 'e.g. Security hold or billing delinquency'
                  : 'e.g. Operator verification complete'
              }
              className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              {submitting
                ? 'Saving…'
                : mode === 'suspend'
                  ? 'Confirm suspension'
                  : 'Reactivate tenant'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
