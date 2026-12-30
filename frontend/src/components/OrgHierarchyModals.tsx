import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { DomainRecord, MembershipRoleEntry, Role, UserSummary } from '../types/api';

const ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

export interface OrgEntityDescriptor {
  kind: 'domain' | 'group' | 'team';
  id: string;
  name: string;
  slug: string;
  description: string | null;
  domainId?: string;
  members: MembershipRoleEntry[];
}

export function EditOrgEntityModal({
  entity,
  domains,
  onClose,
  onSave,
}: {
  entity: OrgEntityDescriptor;
  domains?: DomainRecord[];
  onClose: () => void;
  onSave: (payload: {
    name: string;
    slug: string;
    description: string | null;
    domainId?: string;
  }) => Promise<void>;
}) {
  const [name, setName] = useState(entity.name);
  const [slug, setSlug] = useState(entity.slug);
  const [description, setDescription] = useState(entity.description ?? '');
  const [domainId, setDomainId] = useState(entity.domainId ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      await onSave({
        name: name.trim(),
        slug: slug.trim(),
        description: description.trim() || null,
        ...(entity.kind !== 'domain' && domainId ? { domainId } : {}),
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
      aria-labelledby="edit-org-entity-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="edit-org-entity-title" className="text-base font-bold text-slate-900">
          Edit {entity.kind} — {entity.name}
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
            <label htmlFor="org-edit-name" className="block text-xs font-medium text-slate-700">
              Name
            </label>
            <input
              id="org-edit-name"
              type="text"
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="org-edit-slug" className="block text-xs font-medium text-slate-700">
              Slug
            </label>
            <input
              id="org-edit-slug"
              type="text"
              required
              value={slug}
              onChange={(e) => {
                setSlug(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 font-mono text-sm"
            />
          </div>
          {entity.kind !== 'domain' && domains && domains.length > 0 && (
            <div>
              <label htmlFor="org-edit-domain" className="block text-xs font-medium text-slate-700">
                Parent Domain
              </label>
              <select
                id="org-edit-domain"
                value={domainId}
                onChange={(e) => {
                  setDomainId(e.target.value);
                }}
                className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                {domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label htmlFor="org-edit-desc" className="block text-xs font-medium text-slate-700">
              Description
            </label>
            <input
              id="org-edit-desc"
              type="text"
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-slate-300 px-3.5 py-1.5 text-sm text-slate-700"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded bg-slate-900 px-4 py-1.5 text-sm font-medium text-white disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function DeleteOrgEntityModal({
  entity,
  alternatives,
  onClose,
  onConfirm,
}: {
  entity: OrgEntityDescriptor;
  alternatives: { id: string; name: string }[];
  onClose: () => void;
  onConfirm: (reassignId?: string) => Promise<void>;
}) {
  const [reassignId, setReassignId] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await onConfirm(reassignId || undefined);
      onClose();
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
      aria-labelledby="delete-org-entity-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="delete-org-entity-title" className="text-base font-bold text-slate-900">
          Delete {entity.kind} &ldquo;{entity.name}&rdquo;?
        </h2>
        <p className="mt-1.5 text-xs text-slate-600">
          If members, groups, assets, or agents still belong to this {entity.kind}, deletion will be
          blocked unless you select a reassignment target below.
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
            <label
              htmlFor="reassign-target-select"
              className="block text-xs font-medium text-slate-700"
            >
              Reassign members &amp; assets to (optional)
            </label>
            <select
              id="reassign-target-select"
              value={reassignId}
              onChange={(e) => {
                setReassignId(e.target.value);
              }}
              className="mt-1 block w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="">None (refuse if non-empty)</option>
              {alternatives
                .filter((alt) => alt.id !== entity.id)
                .map((alt) => (
                  <option key={alt.id} value={alt.id}>
                    {alt.name}
                  </option>
                ))}
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-slate-300 px-3.5 py-1.5 text-sm text-slate-700"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded bg-red-700 px-4 py-1.5 text-sm font-medium text-white hover:bg-red-800 disabled:opacity-50"
            >
              {submitting ? 'Deleting…' : 'Confirm Delete'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function ManageOrgMembersModal({
  entity,
  users,
  onClose,
  onChangeRole,
  onRemoveMember,
}: {
  entity: OrgEntityDescriptor;
  users: UserSummary[];
  onClose: () => void;
  onChangeRole: (userId: string, role: Role) => Promise<void>;
  onRemoveMember: (userId: string) => Promise<void>;
}) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const userLookup = new Map(users.map((u) => [u.id, u]));

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="org-members-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="max-h-[85vh] w-full max-w-lg overflow-y-auto rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <h2 id="org-members-title" className="text-base font-bold text-slate-900">
            Members of {entity.name} ({entity.members.length})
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
        <ul className="mt-3 divide-y divide-slate-200 text-xs">
          {entity.members.length === 0 ? (
            <li className="py-4 text-slate-500">No explicit members assigned.</li>
          ) : (
            entity.members.map((m) => {
              const memberUser = userLookup.get(m.user_id);
              return (
                <li key={m.user_id} className="flex items-center justify-between gap-2 py-2.5">
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 truncate">
                      {memberUser?.full_name ?? m.user_id}
                    </p>
                    <p className="font-mono text-slate-500 truncate">
                      {memberUser?.email ?? m.user_id}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <select
                      aria-label={`Role for ${memberUser?.email ?? m.user_id}`}
                      value={m.role}
                      disabled={busyId === m.user_id}
                      onChange={(e) => {
                        setError(null);
                        setBusyId(m.user_id);
                        void onChangeRole(m.user_id, e.target.value as Role)
                          .catch((err: unknown) => {
                            setError(extractApiErrorMessage(err));
                          })
                          .finally(() => {
                            setBusyId(null);
                          });
                      }}
                      className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={busyId === m.user_id}
                      onClick={() => {
                        setError(null);
                        setBusyId(m.user_id);
                        void onRemoveMember(m.user_id)
                          .catch((err: unknown) => {
                            setError(extractApiErrorMessage(err));
                          })
                          .finally(() => {
                            setBusyId(null);
                          });
                      }}
                      className="rounded border border-red-200 px-2 py-1 text-xs text-red-700 hover:bg-red-50 disabled:opacity-50"
                    >
                      Remove
                    </button>
                  </div>
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>
  );
}
