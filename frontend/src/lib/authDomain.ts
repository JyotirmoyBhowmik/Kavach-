import type { AppRouteId, Role, TeamRecord, UserSummary } from '../types/api';

export interface RoutePolicy {
  id: AppRouteId;
  label: string;
  allowedRoles: readonly Role[];
}

export const ROUTE_POLICIES: readonly RoutePolicy[] = [
  {
    id: 'executive',
    label: 'Executive Dashboard',
    allowedRoles: ['admin', 'executive', 'auditor'],
  },
  {
    id: 'analyst-dashboard',
    label: 'Analyst Dashboard',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'overview',
    label: 'Platform Overview',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'assets',
    label: 'Assets',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor'],
  },
  {
    id: 'scans',
    label: 'Scans',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor'],
  },
  {
    id: 'findings',
    label: 'Findings & SLA',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor'],
  },
  {
    id: 'vulnerabilities',
    label: 'Vulnerabilities',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor'],
  },
  {
    id: 'assessments',
    label: 'Assessments & Reports',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  },
  {
    id: 'connectors',
    label: 'Connectors',
    allowedRoles: ['admin', 'auditor'],
  },
  {
    id: 'collectors',
    label: 'Collectors',
    allowedRoles: ['admin', 'auditor'],
  },
  {
    id: 'agentless',
    label: 'Agentless Scanning',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'agents',
    label: 'Endpoint Agents',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'integrations',
    label: 'Integrations',
    allowedRoles: ['admin', 'auditor'],
  },
  {
    id: 'users-teams',
    label: 'Users & Teams',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor'],
  },
  {
    id: 'audit-logs',
    label: 'Audit Logs',
    allowedRoles: ['admin', 'auditor'],
  },
  {
    id: 'access-control',
    label: 'Access Control',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'mfa-security',
    label: 'MFA & Session',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  },
  {
    id: 'architecture',
    label: 'Architecture',
    allowedRoles: ['admin', 'auditor'],
  },
];

export function normalizeRole(role: string | null | undefined): Role {
  const normalized = String(role ?? '')
    .trim()
    .toLowerCase();
  if (normalized === 'tenant_admin' || normalized === 'platform_admin' || normalized === 'admin') {
    return 'admin';
  }
  if (
    normalized === 'analyst' ||
    normalized === 'remediator' ||
    normalized === 'auditor' ||
    normalized === 'executive'
  ) {
    return normalized;
  }
  return 'auditor';
}

export function normalizeUserSummary(user: UserSummary): UserSummary {
  const extended = user as UserSummary & { group_ids?: string[] };
  return {
    ...user,
    role: normalizeRole(user.role),
    organization_id: user.organization_id || user.tenant_id || '',
    tenant_id: user.tenant_id || user.organization_id || '',
    team_ids: Array.isArray(user.team_ids)
      ? user.team_ids
      : Array.isArray(extended.group_ids)
        ? extended.group_ids
        : [],
  };
}

export function getNavRoutesForRole(role: string): RoutePolicy[] {
  const canonical = normalizeRole(role);
  return ROUTE_POLICIES.filter((route) => route.allowedRoles.includes(canonical));
}

export function getDefaultRouteForRole(role: string): AppRouteId {
  const canonical = normalizeRole(role);
  if (canonical === 'executive') return 'executive';
  if (canonical === 'remediator') return 'users-teams';
  return 'overview';
}

export function isRoleAllowedOnRoute(role: string, routeId: AppRouteId): boolean {
  const policy = ROUTE_POLICIES.find((item) => item.id === routeId);
  if (!policy) return false;
  return policy.allowedRoles.includes(normalizeRole(role));
}

export function filterVisibleTeams(
  user: UserSummary,
  allTeams: readonly TeamRecord[],
): TeamRecord[] {
  const sameOrg = allTeams.filter((team) => team.organization_id === user.organization_id);
  const canonical = normalizeRole(user.role);
  if (canonical === 'admin' || canonical === 'auditor') {
    return sameOrg;
  }
  return sameOrg.filter((team) => user.team_ids.includes(team.id));
}

export function filterVisibleUsers(
  caller: UserSummary,
  allUsers: readonly UserSummary[],
): UserSummary[] {
  const sameOrg = allUsers.filter((u) => u.organization_id === caller.organization_id);
  const canonical = normalizeRole(caller.role);
  if (canonical === 'admin' || canonical === 'auditor') {
    return sameOrg;
  }
  if (canonical === 'executive') {
    return [];
  }
  const callerTeams = new Set(caller.team_ids);
  return sameOrg.filter(
    (u) => u.id === caller.id || u.team_ids.some((tid) => callerTeams.has(tid)),
  );
}

export function validatePasswordStrength(password: string): string | null {
  if (password.length < 12) {
    return 'Password must be at least 12 characters long.';
  }
  if (
    !/[A-Z]/.test(password) ||
    !/[a-z]/.test(password) ||
    !/\d/.test(password) ||
    !/[^A-Za-z0-9]/.test(password)
  ) {
    return 'Password must include uppercase, lowercase, a number, and a special character.';
  }
  return null;
}

export function validateMfaCodeInput(code: string, mode: 'totp' | 'recovery'): string | null {
  const trimmed = code.trim();
  if (!trimmed) {
    return mode === 'totp'
      ? 'Enter the 6-digit code from your authenticator app.'
      : 'Enter an 8-character single-use recovery code (e.g., K7M2-P9Q4).';
  }
  if (mode === 'totp' && !/^\d{6}$/.test(trimmed)) {
    return 'Authenticator code must be exactly 6 numeric digits.';
  }
  if (mode === 'recovery' && !/^[A-Za-z0-9]{4}-?[A-Za-z0-9]{4}$/.test(trimmed)) {
    return 'Recovery code must follow the XXXX-XXXX format.';
  }
  return null;
}
