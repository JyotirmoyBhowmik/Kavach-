import { useMemo, useState } from 'react';
import type { Role } from '../types/api';
import { evaluateObjectAccess, filterCapabilities, ROLES } from '../lib/kavachDomain';

const ROLE_LABELS: Record<Role | 'all', string> = {
  all: 'All Roles',
  admin: 'Admin',
  analyst: 'Analyst',
  remediator: 'Remediator',
  auditor: 'Auditor',
  executive: 'Executive',
};

export function AccessControlSection() {
  const [roleFilter, setRoleFilter] = useState<Role | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Interactive IDOR & RBAC policy simulator state
  const [simRole, setSimRole] = useState<Role>('remediator');
  const [actorOrg, setActorOrg] = useState('org-acme');
  const [actorTeam, setActorTeam] = useState('team-platform');
  const [resourceOrg, setResourceOrg] = useState('org-acme');
  const [resourceTeam, setResourceTeam] = useState('team-payments');
  const [action, setAction] = useState<'read' | 'write' | 'dashboard'>('write');

  const filteredPolicies = useMemo(
    () => filterCapabilities(roleFilter, searchQuery),
    [roleFilter, searchQuery],
  );

  const evaluation = useMemo(
    () =>
      evaluateObjectAccess(
        {
          role: simRole,
          organizationId: actorOrg,
          teamIds: [actorTeam],
        },
        {
          organizationId: resourceOrg,
          ownerTeamId: resourceTeam === 'none' ? null : resourceTeam,
        },
        action,
      ),
    [simRole, actorOrg, actorTeam, resourceOrg, resourceTeam, action],
  );

  return (
    <div className="space-y-8">
      <section aria-labelledby="rbac-heading" className="space-y-2">
        <h1 id="rbac-heading" className="text-2xl font-semibold tracking-tight text-slate-900">
          RBAC &amp; Object-Level Authorization
        </h1>
        <p className="text-sm text-slate-600 max-w-2xl">
          Every endpoint under <code className="font-mono text-slate-800">/api/v1</code> enforces
          role membership via <code className="font-mono text-slate-800">require_roles()</code> and
          object-level tenant/team boundaries via{' '}
          <code className="font-mono text-slate-800">enforce_object_access()</code>.
        </p>
      </section>

      <section aria-labelledby="matrix-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 p-6 space-y-4">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <h2 id="matrix-heading" className="text-base font-semibold text-slate-900">
                Canonical Role Matrix
              </h2>
              <p className="mt-1 text-xs text-slate-600 font-mono tabular-nums">
                Showing {filteredPolicies.length} of 5 roles
              </p>
            </div>

            <div className="w-full lg:w-72">
              <label htmlFor="rbac-search" className="sr-only">
                Search roles or permissions
              </label>
              <input
                id="rbac-search"
                type="search"
                value={searchQuery}
                onChange={(event) => setSearchQuery(event.target.value)}
                placeholder="Filter capabilities or guards…"
                className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
              />
            </div>
          </div>

          <div
            role="group"
            aria-label="Filter by role"
            className="flex flex-wrap items-center gap-1 rounded-md bg-slate-100 p-1 w-fit"
          >
            {(['all', ...ROLES] as const).map((roleKey) => {
              const active = roleFilter === roleKey;
              return (
                <button
                  key={roleKey}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setRoleFilter(roleKey)}
                  className={`min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {ROLE_LABELS[roleKey]}
                </button>
              );
            })}
          </div>
        </div>

        {filteredPolicies.length === 0 ? (
          <div className="p-8 text-center space-y-3">
            <p className="text-sm font-medium text-slate-900">
              No roles match your current filter.
            </p>
            <button
              type="button"
              onClick={() => {
                setRoleFilter('all');
                setSearchQuery('');
              }}
              className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th scope="col" className="px-6 py-3 whitespace-nowrap">
                    Role
                  </th>
                  <th scope="col" className="px-6 py-3 whitespace-nowrap">
                    Scope
                  </th>
                  <th scope="col" className="px-6 py-3 whitespace-nowrap">
                    Access Mode
                  </th>
                  <th scope="col" className="px-6 py-3 whitespace-nowrap">
                    Capabilities
                  </th>
                  <th scope="col" className="px-6 py-3 whitespace-nowrap">
                    Object-Level IDOR Guard
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredPolicies.map((policy) => (
                  <tr key={policy.id} className="hover:bg-slate-50 align-top">
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <div className="font-medium text-slate-900">{policy.roleLabel}</div>
                      <div className="text-xs font-mono text-slate-600">{policy.role}</div>
                    </td>
                    <td className="px-6 py-3.5 text-slate-700 whitespace-nowrap">{policy.scope}</td>
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <span
                        className={`text-xs font-medium ${
                          policy.writeAccess ? 'text-slate-900' : 'text-slate-600'
                        }`}
                      >
                        {policy.writeAccess ? 'Read / Write' : 'Read-Only'}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-slate-700 max-w-sm">{policy.capabilities}</td>
                    <td className="px-6 py-3.5 text-slate-600 max-w-sm">
                      {policy.objectLevelGuard}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section
        aria-labelledby="idor-sim-heading"
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-5"
      >
        <div>
          <h2 id="idor-sim-heading" className="text-base font-semibold text-slate-900">
            Object-Level Authorization (IDOR) Policy Evaluator
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Test how <code className="font-mono text-slate-800">app/core/security.py</code>{' '}
            evaluates tenant and team ownership boundaries for any role and action.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="space-y-1.5">
            <label htmlFor="sim-role" className="block text-xs font-medium text-slate-700">
              Caller Role
            </label>
            <select
              id="sim-role"
              value={simRole}
              onChange={(event) => setSimRole(event.target.value as Role)}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABELS[r]} ({r})
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sim-action" className="block text-xs font-medium text-slate-700">
              Requested Operation
            </label>
            <select
              id="sim-action"
              value={action}
              onChange={(event) => setAction(event.target.value as 'read' | 'write' | 'dashboard')}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900"
            >
              <option value="read">Read Resource (GET)</option>
              <option value="write">Mutate Resource (POST/PATCH/DELETE)</option>
              <option value="dashboard">Executive Dashboard Rollup</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sim-actor-org" className="block text-xs font-medium text-slate-700">
              Caller Organization
            </label>
            <select
              id="sim-actor-org"
              value={actorOrg}
              onChange={(event) => setActorOrg(event.target.value)}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900"
            >
              <option value="org-acme">org-acme</option>
              <option value="org-globex">org-globex</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sim-actor-team" className="block text-xs font-medium text-slate-700">
              Caller Team Membership
            </label>
            <select
              id="sim-actor-team"
              value={actorTeam}
              onChange={(event) => setActorTeam(event.target.value)}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900"
            >
              <option value="team-platform">team-platform</option>
              <option value="team-payments">team-payments</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sim-resource-org" className="block text-xs font-medium text-slate-700">
              Target Resource Organization
            </label>
            <select
              id="sim-resource-org"
              value={resourceOrg}
              onChange={(event) => setResourceOrg(event.target.value)}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900"
            >
              <option value="org-acme">org-acme</option>
              <option value="org-globex">org-globex</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="sim-resource-team" className="block text-xs font-medium text-slate-700">
              Target Resource Owner Team
            </label>
            <select
              id="sim-resource-team"
              value={resourceTeam}
              onChange={(event) => setResourceTeam(event.target.value)}
              className="block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900"
            >
              <option value="team-platform">team-platform</option>
              <option value="team-payments">team-payments</option>
              <option value="none">Unassigned (organization-level)</option>
            </select>
          </div>
        </div>

        <div
          aria-live="polite"
          className={`rounded-md border p-4 text-sm ${
            evaluation.allowed
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          <span className="font-semibold">
            {evaluation.allowed ? 'Authorization Passed' : 'Authorization Denied'}:
          </span>{' '}
          {evaluation.reason}
        </div>
      </section>
    </div>
  );
}
