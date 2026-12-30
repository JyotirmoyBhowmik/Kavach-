import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, MailPlus, RefreshCw, UserPlus } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  filterVisibleTeams,
  filterVisibleUsers,
  validatePasswordStrength,
} from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { Role, TenantInviteResponse, UserSummary } from '../types/api';
import { ConfirmActionModal } from './ConfirmActionModal';
import { TeamDirectoryPanel } from './TeamDirectoryPanel';
import { UserCreationForm } from './UserCreationForm';
import { EditUserProfileModal, TenantInvitesPanel, UserGroupsModal } from './UserLifecycleModals';

const ALL_ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

type PendingSecurityConfirm =
  | { kind: 'reset_mfa'; user: UserSummary }
  | { kind: 'force_password'; user: UserSummary }
  | { kind: 'revoke_sessions'; user: UserSummary }
  | { kind: 'deactivate'; user: UserSummary };

export function UsersTeamsSection() {
  const {
    user,
    actingSession,
    users,
    teams,
    groups,
    refreshUsers,
    refreshTeams,
    refreshGroups,
    createUser,
    createTenantInvite,
    listCurrentTenantInvites,
    resendCurrentTenantInvite,
    updateUserRole,
    updateUserStatus,
    updateUserProfile,
    resetUserMfa,
    forceUserPasswordReset,
    revokeAllUserSessions,
    updateUserGroups,
  } = useAuth();
  const [showAddForm, setShowAddForm] = useState(false);
  const [inviteMode, setInviteMode] = useState(false);
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [selectedTeamIds, setSelectedTeamIds] = useState<string[]>([]);
  const [invites, setInvites] = useState<TenantInviteResponse[]>([]);
  const [resendingInviteId, setResendingInviteId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [editProfileTarget, setEditProfileTarget] = useState<UserSummary | null>(null);
  const [groupsTarget, setGroupsTarget] = useState<UserSummary | null>(null);
  const [securityConfirm, setSecurityConfirm] = useState<PendingSecurityConfirm | null>(null);

  const isAdmin = user?.role === 'admin';

  const loadDirectory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const tasks: Promise<unknown>[] = [refreshUsers(), refreshTeams(), refreshGroups()];
      if (isAdmin) {
        tasks.push(
          listCurrentTenantInvites()
            .then(setInvites)
            .catch(() => {
              setInvites([]);
            }),
        );
      }
      await Promise.all(tasks);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, listCurrentTenantInvites, refreshGroups, refreshTeams, refreshUsers]);

  useEffect(() => {
    void loadDirectory();
  }, [loadDirectory]);

  if (!user) return null;

  const visibleUsers = filterVisibleUsers(user, users, actingSession?.target_tenant_id ?? null);
  const visibleTeams = filterVisibleTeams(user, teams, actingSession?.target_tenant_id ?? null);
  const teamNameLookup = new Map(teams.map((t) => [t.id, t.name]));

  const toggleTeamSelection = (teamId: string) => {
    setSelectedTeamIds((prev) =>
      prev.includes(teamId) ? prev.filter((id) => id !== teamId) : [...prev, teamId],
    );
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setFeedback(null);
    if (!fullName.trim() || !email.trim().includes('@')) {
      setError('Provide a valid full name and corporate email address.');
      return;
    }
    if (!inviteMode) {
      const pwError = validatePasswordStrength(password);
      if (pwError) {
        setError(pwError);
        return;
      }
    }
    try {
      if (inviteMode) {
        const inv = await createTenantInvite({ email, full_name: fullName, role });
        setInvites((prev) => [inv, ...prev]);
        setFeedback(`Invitation issued for ${inv.email} (expires ${inv.expires_at.slice(0, 10)}).`);
      } else {
        const created = await createUser({
          fullName,
          email,
          password,
          role,
          teamIds: selectedTeamIds,
        });
        setFeedback(`Created ${created.email} with role ${created.role}.`);
      }
      setFullName('');
      setEmail('');
      setPassword('');
      setRole('analyst');
      setSelectedTeamIds([]);
      setShowAddForm(false);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleRoleChange = async (userId: string, nextRole: Role) => {
    setError(null);
    setFeedback(null);
    try {
      await updateUserRole(userId, nextRole);
      setFeedback(`Updated role to ${nextRole}.`);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    }
  };

  const handleResendInvite = async (inviteId: string) => {
    setError(null);
    setFeedback(null);
    setResendingInviteId(inviteId);
    try {
      const updated = await resendCurrentTenantInvite(inviteId);
      setInvites((prev) => prev.map((inv) => (inv.id === inviteId ? updated : inv)));
      setFeedback(
        `Re-sent invite to ${updated.email} (expires ${updated.expires_at.slice(0, 10)}).`,
      );
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setResendingInviteId(null);
    }
  };

  const executeSecurityConfirm = async () => {
    if (!securityConfirm) return;
    setError(null);
    setFeedback(null);
    if (securityConfirm.kind === 'reset_mfa') {
      const res = await resetUserMfa(securityConfirm.user.id);
      setFeedback(
        `Reset MFA for ${securityConfirm.user.email} and revoked ${String(res.revoked_sessions)} session(s).`,
      );
    } else if (securityConfirm.kind === 'force_password') {
      const res = await forceUserPasswordReset(securityConfirm.user.id);
      setFeedback(
        `Forced password reset for ${securityConfirm.user.email} and revoked ${String(res.revoked_sessions)} session(s).`,
      );
    } else if (securityConfirm.kind === 'revoke_sessions') {
      const res = await revokeAllUserSessions(securityConfirm.user.id);
      setFeedback(
        `Revoked ${String(res.revoked_sessions)} session(s) for ${securityConfirm.user.email}.`,
      );
    } else {
      await updateUserStatus(securityConfirm.user.id, false);
      setFeedback(`Deactivated ${securityConfirm.user.email}.`);
    }
    setSecurityConfirm(null);
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Users &amp; Teams</h1>
          <p className="mt-1 text-sm text-slate-600">
            {isAdmin
              ? 'Organization-wide identity administration with invitations, security resets, and group memberships.'
              : user.role === 'auditor'
                ? 'Organization-wide read-only visibility across users and security teams.'
                : 'Object-level isolation active: only teams and peers within your assigned teams are visible.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadDirectory()}
            disabled={loading}
            className="inline-flex min-h-10 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
          {isAdmin && (
            <>
              <button
                type="button"
                onClick={() => {
                  setInviteMode(true);
                  setShowAddForm(true);
                  setError(null);
                }}
                className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
              >
                <MailPlus className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Invite User</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setInviteMode(false);
                  setShowAddForm((prev) => !prev || inviteMode);
                  setError(null);
                }}
                className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
              >
                <UserPlus className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Add User</span>
              </button>
            </>
          )}
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {feedback && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
          <span>{feedback}</span>
        </div>
      )}

      {isAdmin && showAddForm && (
        <UserCreationForm
          inviteMode={inviteMode}
          fullName={fullName}
          email={email}
          password={password}
          role={role}
          selectedTeamIds={selectedTeamIds}
          teams={teams}
          roles={ALL_ROLES}
          onChangeFullName={setFullName}
          onChangeEmail={setEmail}
          onChangePassword={setPassword}
          onChangeRole={setRole}
          onToggleTeam={toggleTeamSelection}
          onSubmit={(e) => void handleSubmit(e)}
          onCancel={() => {
            setShowAddForm(false);
          }}
        />
      )}

      <section
        aria-labelledby="users-table-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <h2 id="users-table-heading" className="text-base font-semibold text-slate-900">
            Directory ({visibleUsers.length})
          </h2>
          <span className="text-xs font-mono text-slate-600">
            Scope: {isAdmin || user.role === 'auditor' ? 'Organization' : 'Assigned Teams'}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">
                  User
                </th>
                <th scope="col" className="px-6 py-3">
                  Role
                </th>
                <th scope="col" className="px-6 py-3">
                  Teams
                </th>
                <th scope="col" className="px-6 py-3">
                  MFA
                </th>
                <th scope="col" className="px-6 py-3">
                  Status
                </th>
                {isAdmin && (
                  <th scope="col" className="px-6 py-3 text-right">
                    Actions
                  </th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {loading && visibleUsers.length === 0 ? (
                <tr>
                  <td
                    colSpan={isAdmin ? 6 : 5}
                    className="px-6 py-8 text-center text-sm text-slate-500"
                  >
                    Loading user directory…
                  </td>
                </tr>
              ) : visibleUsers.length === 0 ? (
                <tr>
                  <td
                    colSpan={isAdmin ? 6 : 5}
                    className="px-6 py-8 text-center text-sm text-slate-500"
                  >
                    No users found in your active scope.
                  </td>
                </tr>
              ) : (
                visibleUsers.map((row) => {
                  const isSelf = row.id === user.id;
                  const teamLabel =
                    row.team_ids.length > 0
                      ? row.team_ids.map((id) => teamNameLookup.get(id) ?? id).join(', ')
                      : '—';
                  return (
                    <tr key={row.id} className="hover:bg-slate-50/70">
                      <td className="px-6 py-3.5">
                        <p className="font-medium text-slate-900">{row.full_name}</p>
                        <p className="font-mono text-xs text-slate-600">{row.email}</p>
                      </td>
                      <td className="px-6 py-3.5 whitespace-nowrap">
                        {isAdmin ? (
                          <select
                            aria-label={`Change role for ${row.email}`}
                            value={row.role}
                            disabled={isSelf}
                            onChange={(e) => void handleRoleChange(row.id, e.target.value as Role)}
                            className="min-h-9 rounded border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 disabled:bg-slate-100"
                          >
                            {ALL_ROLES.map((r) => (
                              <option key={r} value={r}>
                                {r}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="font-mono text-xs font-medium text-slate-900">
                            {row.role}
                          </span>
                        )}
                      </td>
                      <td className="px-6 py-3.5 text-slate-700">{teamLabel}</td>
                      <td className="px-6 py-3.5 whitespace-nowrap">
                        <span
                          className={`text-xs font-medium ${row.mfa_enabled ? 'text-emerald-800' : 'text-amber-800'}`}
                        >
                          {row.mfa_enabled ? 'Enrolled' : 'Pending'}
                        </span>
                      </td>
                      <td className="px-6 py-3.5 whitespace-nowrap">
                        <span
                          className={`text-xs font-medium ${row.is_active ? 'text-slate-900' : 'text-red-700'}`}
                        >
                          {row.is_active ? 'Active' : 'Inactive'}
                        </span>
                      </td>
                      {isAdmin && (
                        <td className="px-6 py-3.5 text-right">
                          <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                setEditProfileTarget(row);
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setGroupsTarget(row);
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                            >
                              Groups
                            </button>
                            <button
                              type="button"
                              disabled={isSelf}
                              onClick={() => {
                                setSecurityConfirm({ kind: 'reset_mfa', user: row });
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                            >
                              Reset MFA
                            </button>
                            <button
                              type="button"
                              disabled={isSelf}
                              onClick={() => {
                                setSecurityConfirm({ kind: 'force_password', user: row });
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                            >
                              Force PW Reset
                            </button>
                            <button
                              type="button"
                              disabled={isSelf}
                              onClick={() => {
                                setSecurityConfirm({ kind: 'revoke_sessions', user: row });
                              }}
                              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                            >
                              Revoke Sessions
                            </button>
                            {row.is_active ? (
                              <button
                                type="button"
                                disabled={isSelf}
                                onClick={() => {
                                  setSecurityConfirm({ kind: 'deactivate', user: row });
                                }}
                                className="rounded border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-40"
                              >
                                Deactivate
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isSelf}
                                onClick={() => {
                                  void updateUserStatus(row.id, true)
                                    .then(() => {
                                      setFeedback(`Re-activated ${row.email}.`);
                                    })
                                    .catch((err: unknown) => {
                                      setError(extractApiErrorMessage(err));
                                    });
                                }}
                                className="rounded border border-emerald-300 bg-white px-2.5 py-1 text-xs font-medium text-emerald-800 hover:bg-emerald-50 disabled:opacity-40"
                              >
                                Activate
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {isAdmin && (
        <TenantInvitesPanel
          invites={invites}
          loading={loading}
          resendingId={resendingInviteId}
          onResend={handleResendInvite}
        />
      )}

      <TeamDirectoryPanel
        visibleTeams={visibleTeams}
        visibleUsers={visibleUsers}
        isAdmin={isAdmin}
        onFeedback={setFeedback}
        onError={setError}
      />

      {editProfileTarget && (
        <EditUserProfileModal
          targetUser={editProfileTarget}
          onClose={() => {
            setEditProfileTarget(null);
          }}
          onSave={async (userId, payload) => {
            const updated = await updateUserProfile(userId, payload);
            setFeedback(`Updated profile for ${updated.email}.`);
          }}
        />
      )}

      {groupsTarget && (
        <UserGroupsModal
          targetUser={groupsTarget}
          groups={
            groups.length > 0
              ? groups
              : teams.map((t) => ({
                  id: t.id,
                  tenant_id: user.organization_id,
                  domain_id: t.domain_id ?? '',
                  name: t.name,
                  slug: t.slug,
                  description: t.description,
                  members: t.members ?? [],
                  member_ids: t.member_ids,
                  created_at: t.created_at,
                }))
          }
          onClose={() => {
            setGroupsTarget(null);
          }}
          onSave={async (userId, groupIds, nextRole) => {
            const updated = await updateUserGroups(userId, groupIds, nextRole);
            setFeedback(`Updated group assignments for ${updated.email}.`);
          }}
        />
      )}

      {securityConfirm && (
        <ConfirmActionModal
          title={
            securityConfirm.kind === 'reset_mfa'
              ? `Reset MFA for ${securityConfirm.user.email}?`
              : securityConfirm.kind === 'force_password'
                ? `Force password reset for ${securityConfirm.user.email}?`
                : securityConfirm.kind === 'revoke_sessions'
                  ? `Revoke all active sessions for ${securityConfirm.user.email}?`
                  : `Deactivate ${securityConfirm.user.email}?`
          }
          description={
            securityConfirm.kind === 'reset_mfa'
              ? 'Clears TOTP enrollment, revokes all active sessions, and requires re-enrollment at next sign-in.'
              : securityConfirm.kind === 'force_password'
                ? 'Requires the user to change their password on next login and immediately terminates active sessions.'
                : securityConfirm.kind === 'revoke_sessions'
                  ? 'Immediately revokes all refresh and access sessions across all devices for this account.'
                  : 'Prevents sign-in and revokes active tokens until re-activated by an administrator.'
          }
          confirmLabel={
            securityConfirm.kind === 'reset_mfa'
              ? 'Reset MFA'
              : securityConfirm.kind === 'force_password'
                ? 'Force Password Reset'
                : securityConfirm.kind === 'revoke_sessions'
                  ? 'Revoke All Sessions'
                  : 'Deactivate Account'
          }
          variant="danger"
          onCancel={() => {
            setSecurityConfirm(null);
          }}
          onConfirm={executeSecurityConfirm}
        />
      )}
    </div>
  );
}
