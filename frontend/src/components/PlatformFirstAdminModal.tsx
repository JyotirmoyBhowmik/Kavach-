import { useEffect, useState, type FormEvent } from 'react';
import { validatePasswordStrength } from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  PlatformTenantCounts,
  TenantFirstAdminInput,
  TenantInviteResponse,
  UserSummary,
} from '../types/api';

export function CreateFirstAdminModal({
  tenant,
  onClose,
  onCreate,
  onLoadInvites,
  onResendInvite,
}: {
  tenant: PlatformTenantCounts;
  onClose: () => void;
  onCreate: (tenantId: string, payload: TenantFirstAdminInput) => Promise<UserSummary>;
  onLoadInvites: (tenantId: string) => Promise<TenantInviteResponse[]>;
  onResendInvite: (tenantId: string, inviteId: string) => Promise<TenantInviteResponse>;
}) {
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [invites, setInvites] = useState<TenantInviteResponse[]>([]);
  const [loadingInvites, setLoadingInvites] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setLoadingInvites(true);
    onLoadInvites(tenant.id)
      .then(setInvites)
      .catch(() => {
        setInvites([]);
      })
      .finally(() => {
        setLoadingInvites(false);
      });
  }, [onLoadInvites, tenant.id]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const pwErr = validatePasswordStrength(password);
    if (pwErr) {
      setError(pwErr);
      return;
    }
    setSubmitting(true);
    try {
      const created = await onCreate(tenant.id, {
        email: email.trim(),
        full_name: fullName.trim(),
        password,
        must_change_password: mustChange,
      });
      setNotice(`Created tenant_admin "${created.email}".`);
      setEmail('');
      setFullName('');
      setPassword('');
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleResend = async (inviteId: string) => {
    setError(null);
    setNotice(null);
    try {
      const refreshed = await onResendInvite(tenant.id, inviteId);
      setInvites((prev) => prev.map((inv) => (inv.id === inviteId ? refreshed : inv)));
      setNotice(
        `Re-sent invite to ${refreshed.email} (expires ${refreshed.expires_at.slice(0, 10)}).`,
      );
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="first-admin-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <h2 id="first-admin-title" className="text-lg font-bold text-slate-900">
            Admin Onboarding &amp; Invites — {tenant.name}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700"
          >
            Close
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-3 rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
          >
            {error}
          </div>
        )}
        {notice && (
          <div
            role="status"
            className="mt-3 rounded border border-emerald-200 bg-emerald-50 p-2.5 text-xs text-emerald-900"
          >
            {notice}
          </div>
        )}

        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="mt-4 space-y-3 border-b border-slate-200 pb-4"
        >
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
            Create First / Emergency Tenant Admin
          </h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => {
                setFullName(e.target.value);
              }}
              placeholder="Admin full name"
              className="rounded border border-slate-300 px-3 py-2 text-sm"
            />
            <input
              type="email"
              required
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
              }}
              placeholder="admin@tenant.example"
              className="rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <input
            type="password"
            required
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
            placeholder="Initial strong password (min 12 chars)"
            className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
          />
          <label className="flex items-center gap-2 text-xs text-slate-700">
            <input
              type="checkbox"
              checked={mustChange}
              onChange={(e) => {
                setMustChange(e.target.checked);
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Require password change on first login</span>
          </label>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {submitting ? 'Creating…' : 'Create Tenant Admin'}
          </button>
        </form>

        <div className="mt-4 space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
            Tenant Invitations ({invites.length})
          </h3>
          {loadingInvites ? (
            <p className="text-xs text-slate-500">Loading invites…</p>
          ) : invites.length === 0 ? (
            <p className="text-xs text-slate-500">No invitations recorded for this tenant.</p>
          ) : (
            <ul className="divide-y divide-slate-200 text-xs">
              {invites.map((inv) => (
                <li key={inv.id} className="flex items-center justify-between gap-2 py-2">
                  <div>
                    <p className="font-medium text-slate-900">
                      {inv.full_name} ({inv.email})
                    </p>
                    <p className="font-mono text-slate-500">
                      {inv.role} ·{' '}
                      {inv.accepted_at ? 'Accepted' : `Expires ${inv.expires_at.slice(0, 10)}`}
                    </p>
                  </div>
                  {!inv.accepted_at && (
                    <button
                      type="button"
                      onClick={() => void handleResend(inv.id)}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      Resend
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
