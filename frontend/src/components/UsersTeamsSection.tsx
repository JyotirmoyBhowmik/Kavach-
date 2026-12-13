import { useState, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, UserPlus, Users } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  filterVisibleTeams,
  filterVisibleUsers,
  validatePasswordStrength,
} from '../lib/authDomain';
import type { Role } from '../types/api';

const ALL_ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

export function UsersTeamsSection() {
  const { user, users, teams, createUser, updateUserRole, updateUserStatus } = useAuth();
  const [showAddForm, setShowAddForm] = useState(false);
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [selectedTeamIds, setSelectedTeamIds] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  if (!user) return null;

  const isAdmin = user.role === 'admin';
  const visibleUsers = filterVisibleUsers(user, users);
  const visibleTeams = filterVisibleTeams(user, teams);

  const toggleTeamSelection = (teamId: string) => {
    setSelectedTeamIds((prev) =>
      prev.includes(teamId) ? prev.filter((id) => id !== teamId) : [...prev, teamId],
    );
  };

  const handleCreateUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setFeedback(null);

    if (!fullName.trim() || !email.trim().includes('@')) {
      setError('Provide a valid full name and corporate email address.');
      return;
    }
    const pwError = validatePasswordStrength(password);
    if (pwError) {
      setError(pwError);
      return;
    }

    try {
      const created = await createUser({
        fullName,
        email,
        password,
        role,
        teamIds: selectedTeamIds,
      });
      setFullName('');
      setEmail('');
      setPassword('');
      setRole('analyst');
      setSelectedTeamIds([]);
      setShowAddForm(false);
      setFeedback(`Created ${created.email} with role ${created.role} (recorded in audit log).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create user.');
    }
  };

  const handleRoleChange = async (userId: string, nextRole: Role) => {
    setError(null);
    setFeedback(null);
    try {
      await updateUserRole(userId, nextRole);
      setFeedback(`Updated role to ${nextRole} and appended audit event.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update role.');
    }
  };

  const handleStatusToggle = async (userId: string, nextActive: boolean) => {
    setError(null);
    setFeedback(null);
    try {
      await updateUserStatus(userId, nextActive);
      setFeedback(nextActive ? 'User account re-activated.' : 'User account deactivated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update account status.');
    }
  };

  const teamNameLookup = new Map(teams.map((t) => [t.id, t.name]));

  return (
    <div className="space-y-6">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Users &amp; Teams</h1>
          <p className="mt-1 text-sm text-slate-600">
            {isAdmin
              ? 'Organization-wide identity administration with mandatory role-change audit logging.'
              : user.role === 'auditor'
                ? 'Organization-wide read-only visibility across users and security teams.'
                : 'Object-level isolation active: only teams and peers within your assigned teams are visible.'}
          </p>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={() => {
              setShowAddForm((prev) => !prev);
              setError(null);
            }}
            aria-expanded={showAddForm}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <UserPlus className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{showAddForm ? 'Close Form' : 'Add User'}</span>
          </button>
        )}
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
        <section
          aria-labelledby="create-user-heading"
          className="rounded-lg border border-slate-200 bg-white p-6"
        >
          <h2 id="create-user-heading" className="text-base font-semibold text-slate-900">
            Provision new user
          </h2>
          <form onSubmit={handleCreateUser} noValidate className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="new-user-name" className="block text-sm font-medium text-slate-900">
                  Full name
                </label>
                <input
                  id="new-user-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Priya Nair"
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-700 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="new-user-email" className="block text-sm font-medium text-slate-900">
                  Work email
                </label>
                <input
                  id="new-user-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="priya.nair@acme.sec"
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-700 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="new-user-password"
                  className="block text-sm font-medium text-slate-900"
                >
                  Initial password
                </label>
                <input
                  id="new-user-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 12 chars, mixed case, digit, symbol"
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-700 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="new-user-role" className="block text-sm font-medium text-slate-900">
                  Role
                </label>
                <select
                  id="new-user-role"
                  value={role}
                  onChange={(e) => setRole(e.target.value as Role)}
                  className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-700 focus:outline-none"
                >
                  {ALL_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <fieldset>
              <legend className="text-sm font-medium text-slate-900">Team assignments</legend>
              <div className="mt-2 flex flex-wrap gap-4">
                {teams.map((team) => (
                  <label
                    key={team.id}
                    className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={selectedTeamIds.includes(team.id)}
                      onChange={() => toggleTeamSelection(team.id)}
                      className="h-4 w-4 rounded border-slate-300 text-slate-900"
                    />
                    <span>{team.name}</span>
                  </label>
                ))}
              </div>
            </fieldset>

            <div className="flex items-center gap-3 pt-2">
              <button
                type="submit"
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
              >
                Create User
              </button>
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Users Table */}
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
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  User
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Role
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Teams
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  MFA
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Status
                </th>
                {isAdmin && (
                  <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                    Action
                  </th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {visibleUsers.map((row) => {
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
                          className="min-h-9 rounded border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 disabled:bg-slate-100 disabled:text-slate-500"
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
                        className={`text-xs font-medium ${
                          row.mfa_enabled ? 'text-emerald-800' : 'text-amber-800'
                        }`}
                      >
                        {row.mfa_enabled ? 'Enrolled' : 'Pending'}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <span
                        className={`text-xs font-medium ${
                          row.is_active ? 'text-slate-900' : 'text-red-700'
                        }`}
                      >
                        {row.is_active ? 'Active' : 'Inactive'}
                      </span>
                    </td>
                    {isAdmin && (
                      <td className="px-6 py-3.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() => void handleStatusToggle(row.id, !row.is_active)}
                          className="min-h-9 rounded border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap"
                        >
                          {row.is_active ? 'Deactivate' : 'Activate'}
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Scoped Teams List */}
      <section
        aria-labelledby="teams-table-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
            <h2 id="teams-table-heading" className="text-base font-semibold text-slate-900">
              Scoped teams ({visibleTeams.length})
            </h2>
          </div>
          <span className="text-xs text-slate-500">
            Team boundaries enforce object-level IDOR protection
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Team Name
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Slug
                </th>
                <th scope="col" className="px-6 py-3">
                  Scope Description
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                  Members
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {visibleTeams.map((team) => (
                <tr key={team.id} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3.5 font-medium text-slate-900 whitespace-nowrap">
                    {team.name}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-600 whitespace-nowrap">
                    {team.slug}
                  </td>
                  <td className="px-6 py-3.5 text-slate-700">{team.description ?? '—'}</td>
                  <td className="px-6 py-3.5 text-right font-mono tabular-nums text-slate-900">
                    {team.member_ids.length}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
