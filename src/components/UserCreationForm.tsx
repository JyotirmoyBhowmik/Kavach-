import type { FormEvent } from 'react';
import type { Role, TeamRecord } from '../types/api';

interface UserCreationFormProps {
  inviteMode: boolean;
  fullName: string;
  email: string;
  password: string;
  role: Role;
  selectedTeamIds: string[];
  teams: readonly TeamRecord[];
  roles: readonly Role[];
  onChangeFullName: (val: string) => void;
  onChangeEmail: (val: string) => void;
  onChangePassword: (val: string) => void;
  onChangeRole: (role: Role) => void;
  onToggleTeam: (teamId: string) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onCancel: () => void;
}

export function UserCreationForm({
  inviteMode,
  fullName,
  email,
  password,
  role,
  selectedTeamIds,
  teams,
  roles,
  onChangeFullName,
  onChangeEmail,
  onChangePassword,
  onChangeRole,
  onToggleTeam,
  onSubmit,
  onCancel,
}: UserCreationFormProps) {
  return (
    <section
      aria-labelledby="create-user-heading"
      className="rounded-lg border border-slate-200 bg-white p-6"
    >
      <h2 id="create-user-heading" className="text-base font-semibold text-slate-900">
        {inviteMode ? 'Send tenant invitation' : 'Provision new user'}
      </h2>
      <form onSubmit={onSubmit} noValidate className="mt-4 space-y-4">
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
              onChange={(e) => {
                onChangeFullName(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm"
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
              onChange={(e) => {
                onChangeEmail(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          {!inviteMode && (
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
                onChange={(e) => {
                  onChangePassword(e.target.value);
                }}
                placeholder="Min 12 chars, mixed case, digit, symbol"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
          )}
          <div>
            <label htmlFor="new-user-role" className="block text-sm font-medium text-slate-900">
              Role
            </label>
            <select
              id="new-user-role"
              value={role}
              onChange={(e) => {
                onChangeRole(e.target.value as Role);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              {roles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
        </div>

        {!inviteMode && (
          <fieldset>
            <legend className="text-sm font-medium text-slate-900">Team assignments</legend>
            <div className="mt-2 flex flex-wrap gap-4">
              {teams.map((team) => (
                <label
                  key={team.id}
                  className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700"
                >
                  <input
                    type="checkbox"
                    checked={selectedTeamIds.includes(team.id)}
                    onChange={() => {
                      onToggleTeam(team.id);
                    }}
                    className="h-4 w-4 rounded border-slate-300"
                  />
                  <span>{team.name}</span>
                </label>
              ))}
            </div>
          </fieldset>
        )}

        <div className="flex items-center gap-3 pt-2">
          <button
            type="submit"
            className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            {inviteMode ? 'Issue Invitation' : 'Create User'}
          </button>
          <button
            type="button"
            onClick={onCancel}
            className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Cancel
          </button>
        </div>
      </form>
    </section>
  );
}
