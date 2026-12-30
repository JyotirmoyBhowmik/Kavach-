import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { GroupRecord, Role, TenantInviteResponse, UserSummary } from '../types/api';

const ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

export function EditUserProfileModal({
  targetUser,
  onClose,
  onSave,
}: {
  targetUser: UserSummary;
  onClose: () => void;
  onSave: (userId: string, payload: { fullName?: string; email?: string }) => Promise<void>;
}) {
  const [fullName, setFullName] = useState(targetUser.full_name);
  const [email, setEmail] = useState(targetUser.email);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (fullName.trim().length < 2) {
      setError('Full name must be at least 2 characters.');
      return;
    }
    if (!email.trim().includes('@')) {
      setError('Enter a valid email address.');
      return;
    }
    setSaving(true);
    try {
      await onSave(targetUser.id, {
        fullName: fullName.trim(),
        email: email.trim(),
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
      aria-labelledby="edit-user-profile-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="edit-user-profile-title" className="text-base font-bold text-slate-900">
          Edit User Profile — {targetUser.full_name}
        </h2>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div>
            <label
              htmlFor="edit-user-fullname"
              className="block text-xs font-medium text-slate-700"
            >
              Full Name
            </label>
            <input
              id="edit-user-fullname"
              type="text"
              required
              value={fullName}
              onChange={(e) => {
                setFullName(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="edit-user-email" className="block text-xs font-medium text-slate-700">
              Corporate Email
            </label>
            <input
              id="edit-user-email"
              type="email"
              required
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
            />
          </div>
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
              {saving ? 'Saving…' : 'Save Profile'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function UserGroupsModal({
  targetUser,
  groups,
  onClose,
  onSave,
}: {
  targetUser: UserSummary;
  groups: GroupRecord[];
  onClose: () => void;
  onSave: (userId: string, groupIds: string[], role?: Role) => Promise<void>;
}) {
  const initialIds = targetUser.group_ids ?? targetUser.team_ids;
  const [selectedIds, setSelectedIds] = useState<string[]>(initialIds);
  const [groupRole, setGroupRole] = useState<Role>(targetUser.role);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleGroup = (groupId: string) => {
    setSelectedIds((prev) =>
      prev.includes(groupId) ? prev.filter((id) => id !== groupId) : [...prev, groupId],
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      await onSave(targetUser.id, selectedIds, groupRole);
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
      aria-labelledby="user-groups-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="max-h-[85vh] w-full max-w-md overflow-y-auto rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="user-groups-title" className="text-base font-bold text-slate-900">
          Move Groups — {targetUser.full_name}
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Select the groups this account should belong to within the tenant.
        </p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 p-2.5 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          <div>
            <label htmlFor="user-groups-role" className="block text-xs font-medium text-slate-700">
              Role inside assigned groups
            </label>
            <select
              id="user-groups-role"
              value={groupRole}
              onChange={(e) => {
                setGroupRole(e.target.value as Role);
              }}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <fieldset className="space-y-2">
            <legend className="text-xs font-medium text-slate-700">
              Groups ({selectedIds.length} selected)
            </legend>
            {groups.length === 0 ? (
              <p className="text-xs text-slate-500">No groups available in this tenant.</p>
            ) : (
              <div className="max-h-56 space-y-1.5 overflow-y-auto rounded border border-slate-200 p-2.5">
                {groups.map((grp) => (
                  <label key={grp.id} className="flex items-center gap-2 text-xs text-slate-800">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(grp.id)}
                      onChange={() => {
                        toggleGroup(grp.id);
                      }}
                      className="h-4 w-4 rounded border-slate-300"
                    />
                    <span className="font-medium">{grp.name}</span>
                    <span className="font-mono text-slate-500">({grp.slug})</span>
                  </label>
                ))}
              </div>
            )}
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
              {saving ? 'Updating…' : 'Update Groups'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function TenantInvitesPanel({
  invites,
  loading,
  resendingId,
  onResend,
}: {
  invites: TenantInviteResponse[];
  loading: boolean;
  resendingId: string | null;
  onResend: (inviteId: string) => Promise<void>;
}) {
  return (
    <section
      aria-labelledby="tenant-invites-heading"
      className="rounded-lg border border-slate-200 bg-white"
    >
      <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
        <h2 id="tenant-invites-heading" className="text-base font-semibold text-slate-900">
          Pending &amp; Recent Invitations ({invites.length})
        </h2>
        <span className="text-xs text-slate-500">Re-sending rotates expiry &amp; token</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th scope="col" className="px-6 py-3">
                Invitee
              </th>
              <th scope="col" className="px-6 py-3">
                Role
              </th>
              <th scope="col" className="px-6 py-3">
                Status
              </th>
              <th scope="col" className="px-6 py-3 text-right">
                Action
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-xs">
            {loading && invites.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-6 py-6 text-center text-slate-500">
                  Loading invitations…
                </td>
              </tr>
            ) : invites.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-6 py-6 text-center text-slate-500">
                  No tenant invitations issued yet.
                </td>
              </tr>
            ) : (
              invites.map((inv) => (
                <tr key={inv.id} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3">
                    <p className="font-medium text-slate-900">{inv.full_name}</p>
                    <p className="font-mono text-slate-600">{inv.email}</p>
                  </td>
                  <td className="px-6 py-3 font-mono text-slate-800">{inv.role}</td>
                  <td className="px-6 py-3 font-mono text-slate-600">
                    {inv.accepted_at ? (
                      <span className="font-semibold text-emerald-800">Accepted</span>
                    ) : (
                      <span>Expires {inv.expires_at.slice(0, 10)}</span>
                    )}
                  </td>
                  <td className="px-6 py-3 text-right">
                    {!inv.accepted_at && (
                      <button
                        type="button"
                        disabled={resendingId === inv.id}
                        onClick={() => void onResend(inv.id)}
                        className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        {resendingId === inv.id ? 'Sending…' : 'Resend Invite'}
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
