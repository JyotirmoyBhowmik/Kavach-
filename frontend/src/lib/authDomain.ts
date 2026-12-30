import type { AppRouteId, Role, TeamRecord, UserSummary } from '../types/api';

export interface RoutePolicy {
  id: AppRouteId;
  label: string;
  allowedRoles: readonly Role[];
  platformAdminOnly?: boolean;
}

export const ROUTE_POLICIES: readonly RoutePolicy[] = [
  {
    id: 'platform-console',
    label: 'Platform Console',
    allowedRoles: ['admin'],
    platformAdminOnly: true,
  },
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
    id: 'onboarding',
    label: 'Onboarding Wizard',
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
    id: 'fix-first',
    label: 'Fix First',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  },
  {
    id: 'accuracy',
    label: 'Accuracy Lab',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  },
  {
    id: 'compliance',
    label: 'Compliance',
    allowedRoles: ['admin', 'analyst', 'remediator', 'auditor', 'executive'],
  },
  {
    id: 'exposure',
    label: 'Exposure Discovery',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'exposure-graph',
    label: 'Exposure Graph',
    allowedRoles: ['admin', 'analyst', 'auditor', 'executive'],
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
    id: 'developer-portal',
    label: 'Developer Portal',
    allowedRoles: ['admin', 'analyst', 'auditor'],
  },
  {
    id: 'assistant',
    label: 'AI Assistant',
    allowedRoles: ['admin', 'analyst', 'auditor', 'executive'],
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
  const rawRole = String(user.role).trim().toLowerCase();
  const isPlatformAdmin = Boolean(user.is_platform_admin) || rawRole === 'platform_admin';
  return {
    ...user,
    role: normalizeRole(user.role),
    is_platform_admin: isPlatformAdmin,
    organization_id: user.organization_id || user.tenant_id || '',
    tenant_id: user.tenant_id || user.organization_id || '',
    team_ids: Array.isArray(user.team_ids)
      ? user.team_ids
      : Array.isArray(extended.group_ids)
        ? extended.group_ids
        : [],
  };
}

export function getNavRoutesForRole(role: string, isPlatformAdmin = false): RoutePolicy[] {
  const canonical = normalizeRole(role);
  return ROUTE_POLICIES.filter((route) => {
    if (route.platformAdminOnly && !isPlatformAdmin) {
      return false;
    }
    return route.allowedRoles.includes(canonical);
  });
}

export function getDefaultRouteForRole(role: string, isPlatformAdmin = false): AppRouteId {
  if (isPlatformAdmin) return 'platform-console';
  const canonical = normalizeRole(role);
  if (canonical === 'executive') return 'executive';
  if (canonical === 'remediator') return 'users-teams';
  return 'overview';
}

export function isRoleAllowedOnRoute(
  role: string,
  routeId: AppRouteId,
  isPlatformAdmin = false,
): boolean {
  const policy = ROUTE_POLICIES.find((item) => item.id === routeId);
  if (!policy) return false;
  if (policy.platformAdminOnly && !isPlatformAdmin) {
    return false;
  }
  return policy.allowedRoles.includes(normalizeRole(role));
}

export function filterVisibleTeams(
  user: UserSummary,
  allTeams: readonly TeamRecord[],
  targetTenantId?: string | null,
): TeamRecord[] {
  const scopeOrgId = targetTenantId || user.organization_id || user.tenant_id || '';
  const sameOrg = allTeams.filter(
    (team) =>
      (team.organization_id || (team as TeamRecord & { tenant_id?: string }).tenant_id || '') ===
      scopeOrgId,
  );
  const canonical = normalizeRole(user.role);
  if (canonical === 'admin' || canonical === 'auditor') {
    return sameOrg;
  }
  return sameOrg.filter((team) => user.team_ids.includes(team.id));
}

export function filterVisibleUsers(
  caller: UserSummary,
  allUsers: readonly UserSummary[],
  targetTenantId?: string | null,
): UserSummary[] {
  const scopeOrgId = targetTenantId || caller.organization_id || caller.tenant_id || '';
  const sameOrg = allUsers.filter((u) => (u.organization_id || u.tenant_id || '') === scopeOrgId);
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
