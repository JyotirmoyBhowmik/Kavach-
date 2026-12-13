import { useAuth } from '../context/AuthContext';
import type { Role } from '../types/api';

const CANONICAL_ROLES: readonly Role[] = [
  'admin',
  'analyst',
  'remediator',
  'auditor',
  'executive',
];

export function ExecutiveDashboardSection() {
  const { users, teams, auditLogs } = useAuth();

  const totalUsers = users.length;
  const activeUsers = users.filter((u) => u.is_active).length;
  const mfaEnrolled = users.filter((u) => u.mfa_enabled).length;
  const mfaRate = totalUsers > 0 ? Math.round((mfaEnrolled / totalUsers) * 100) : 0;
  const permissionDenials = auditLogs.filter((e) => e.action === 'permission.denied').length;
  const successfulLogins = auditLogs.filter((e) => e.action === 'auth.login.succeeded').length;

  const roleCounts = CANONICAL_ROLES.map((r) => ({
    role: r,
    count: users.filter((u) => u.role === r).length,
    mfaCount: users.filter((u) => u.role === r && u.mfa_enabled).length,
  }));

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Executive Dashboard</h1>
        <p className="mt-1 text-sm text-slate-600">
          Aggregated identity governance and access posture across the organization. Executive
          accounts see summary dashboards only without operational user mutation controls.
        </p>
      </header>

      {/* Primary KPI Strip */}
      <section aria-label="Identity security metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">MFA adoption</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {mfaRate}%
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            {mfaEnrolled} of {totalUsers} accounts enrolled
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Active accounts</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {activeUsers}
          </p>
          <p className="mt-1 text-xs text-slate-600 tabular-nums">
            Across {teams.length} scoped teams
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Verified sign-ins</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {successfulLogins}
          </p>
          <p className="mt-1 text-xs text-slate-600">Recorded in append-only log</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Blocked access attempts</p>
          <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 tabular-nums">
            {permissionDenials}
          </p>
          <p className="mt-1 text-xs text-slate-600">RBAC and cross-team IDOR denials</p>
        </div>
      </section>

      {/* Role Distribution Breakdown */}
      <section
        aria-labelledby="role-posture-heading"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 id="role-posture-heading" className="text-base font-semibold text-slate-900">
            Role coverage &amp; MFA posture
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Role
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap">
                  Privilege Scope
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                  Accounts
                </th>
                <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                  MFA Enrolled
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {roleCounts.map((row) => (
                <tr key={row.role} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3.5 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
                    {row.role}
                  </td>
                  <td className="px-6 py-3.5 text-slate-700">
                    {row.role === 'admin' && 'Organization-wide administration & IAM'}
                    {row.role === 'analyst' && 'Team-scoped triage & vulnerability operations'}
                    {row.role === 'remediator' && 'Team-scoped remediation workflow'}
                    {row.role === 'auditor' && 'Organization-wide read-only compliance & audit logs'}
                    {row.role === 'executive' && 'Aggregated posture dashboards only'}
                  </td>
                  <td className="px-6 py-3.5 text-right font-mono tabular-nums text-slate-900">
                    {row.count}
                  </td>
                  <td className="px-6 py-3.5 text-right font-mono tabular-nums text-slate-700">
                    {row.mfaCount} / {row.count}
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
