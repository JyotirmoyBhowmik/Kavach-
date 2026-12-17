import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { Role } from '../types/api';

const ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

export function TenantHierarchyPanel() {
  const {
    user,
    users,
    tenantSettings,
    domains,
    groups,
    refreshTenantSettings,
    updateTenantSettings,
    refreshDomains,
    createDomain,
    assignDomainMember,
    refreshGroups,
    createGroup,
    assignGroupMember,
  } = useAuth();

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [enforceMfa, setEnforceMfa] = useState(false);
  const [sessionTimeout, setSessionTimeout] = useState(60);
  const [domainName, setDomainName] = useState('');
  const [domainSlug, setDomainSlug] = useState('');
  const [groupName, setGroupName] = useState('');
  const [groupSlug, setGroupSlug] = useState('');
  const [groupDomainId, setGroupDomainId] = useState('');
  const [assignTargetUser, setAssignTargetUser] = useState('');
  const [assignRole, setAssignRole] = useState<Role>('remediator');

  const isAdmin = user?.role === 'admin';

  const loadGovernance = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      await Promise.all([refreshTenantSettings(), refreshDomains(), refreshGroups()]);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshDomains, refreshGroups, refreshTenantSettings]);

  useEffect(() => {
    void loadGovernance();
  }, [loadGovernance]);

  useEffect(() => {
    if (!tenantSettings?.settings) return;
    setEnforceMfa(Boolean(tenantSettings.settings.mfa_required_for_admins));
    if (typeof tenantSettings.settings.session_timeout_minutes === 'number') {
      setSessionTimeout(tenantSettings.settings.session_timeout_minutes);
    }
  }, [tenantSettings]);

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await updateTenantSettings({
        mfa_required_for_admins: enforceMfa,
        session_timeout_minutes: sessionTimeout,
      });
      setNotice('Tenant security policies saved.');
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleCreateDomain = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const created = await createDomain({
        name: domainName,
        slug: domainSlug || domainName.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
      });
      setDomainName('');
      setDomainSlug('');
      setNotice(`Created domain ${created.name}.`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleCreateGroup = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const created = await createGroup({
        name: groupName,
        slug: groupSlug || groupName.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        domainId: groupDomainId || undefined,
      });
      setGroupName('');
      setGroupSlug('');
      setNotice(`Created group ${created.name}.`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-base font-semibold text-slate-900">
          Tenant Security Policy, Domains &amp; Groups
        </h2>
        <button
          type="button"
          onClick={() => void loadGovernance()}
          disabled={loading}
          className="inline-flex min-h-9 items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Sync</span>
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{notice}</span>
        </div>
      )}

      <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
        <h3 className="text-sm font-semibold text-slate-900">Tenant Security Defaults</h3>
        <form
          onSubmit={(e) => void handleSaveSettings(e)}
          className="grid grid-cols-1 gap-4 sm:grid-cols-3 items-end"
        >
          <label className="inline-flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={enforceMfa}
              onChange={(e) => {
                setEnforceMfa(e.target.checked);
              }}
              className="h-4 w-4 rounded border-slate-300"
            />
            <span>Enforce tenant-wide MFA</span>
          </label>
          <div>
            <label htmlFor="tenant-timeout" className="block text-xs font-medium text-slate-700">
              Session Timeout (minutes)
            </label>
            <input
              id="tenant-timeout"
              type="number"
              min={15}
              max={1440}
              disabled={!isAdmin}
              value={sessionTimeout}
              onChange={(e) => {
                setSessionTimeout(Number(e.target.value) || 60);
              }}
              className="mt-1 block w-full min-h-9 rounded border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          {isAdmin && (
            <button
              type="submit"
              className="min-h-9 rounded bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
            >
              Save Policy
            </button>
          )}
        </form>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900">
            Security Domains ({domains.length})
          </h3>
          {isAdmin && (
            <form onSubmit={(e) => void handleCreateDomain(e)} className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                value={domainName}
                onChange={(e) => {
                  setDomainName(e.target.value);
                }}
                placeholder="Domain name"
                className="flex-1 min-h-9 rounded border border-slate-300 px-3 py-1.5 text-sm"
              />
              <input
                type="text"
                value={domainSlug}
                onChange={(e) => {
                  setDomainSlug(e.target.value);
                }}
                placeholder="slug"
                className="w-32 min-h-9 rounded border border-slate-300 px-3 py-1.5 font-mono text-xs"
              />
              <button
                type="submit"
                className="min-h-9 rounded bg-slate-900 px-3 py-1.5 text-xs font-medium text-white"
              >
                Add Domain
              </button>
            </form>
          )}
          <ul className="divide-y divide-slate-200 text-sm">
            {domains.length === 0 ? (
              <li className="py-4 text-slate-500">No domains configured yet.</li>
            ) : (
              domains.map((dom) => (
                <li key={dom.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div>
                    <p className="font-medium text-slate-900">{dom.name}</p>
                    <p className="text-xs font-mono text-slate-500">{dom.slug}</p>
                  </div>
                  {isAdmin && users.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        const uid = assignTargetUser || users[0]?.id;
                        if (uid)
                          void assignDomainMember(dom.id, uid, assignRole).catch((err: unknown) => {
                            setError(extractApiErrorMessage(err));
                          });
                      }}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs text-slate-700 hover:bg-slate-50"
                    >
                      Assign User
                    </button>
                  )}
                </li>
              ))
            )}
          </ul>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Groups ({groups.length})</h3>
            {isAdmin && users.length > 0 && (
              <div className="flex items-center gap-2">
                <select
                  aria-label="Member to assign"
                  value={assignTargetUser || users[0]?.id || ''}
                  onChange={(e) => {
                    setAssignTargetUser(e.target.value);
                  }}
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.email}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Member role"
                  value={assignRole}
                  onChange={(e) => {
                    setAssignRole(e.target.value as Role);
                  }}
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>
          {isAdmin && (
            <form onSubmit={(e) => void handleCreateGroup(e)} className="flex flex-wrap gap-2">
              <input
                type="text"
                required
                value={groupName}
                onChange={(e) => {
                  setGroupName(e.target.value);
                }}
                placeholder="Group name"
                className="flex-1 min-h-9 rounded border border-slate-300 px-3 py-1.5 text-sm"
              />
              <select
                value={groupDomainId}
                onChange={(e) => {
                  setGroupDomainId(e.target.value);
                }}
                className="rounded border border-slate-300 bg-white px-2 py-1.5 text-xs"
              >
                <option value="">Default domain</option>
                {domains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                className="min-h-9 rounded bg-slate-900 px-3 py-1.5 text-xs font-medium text-white"
              >
                Add Group
              </button>
            </form>
          )}
          <ul className="divide-y divide-slate-200 text-sm">
            {groups.length === 0 ? (
              <li className="py-4 text-slate-500">No groups configured yet.</li>
            ) : (
              groups.map((grp) => (
                <li key={grp.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div>
                    <p className="font-medium text-slate-900">{grp.name}</p>
                    <p className="text-xs font-mono text-slate-500">
                      {grp.slug} · {grp.member_ids.length} members
                    </p>
                  </div>
                  {isAdmin && users.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        const uid = assignTargetUser || users[0]?.id;
                        if (uid)
                          void assignGroupMember(grp.id, uid, assignRole).catch((err: unknown) => {
                            setError(extractApiErrorMessage(err));
                          });
                      }}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs text-slate-700 hover:bg-slate-50"
                    >
                      Assign User
                    </button>
                  )}
                </li>
              ))
            )}
          </ul>
        </section>
      </div>
    </div>
  );
}
