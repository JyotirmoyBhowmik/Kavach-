import type { PrincipalContext, Role, ScopedResourceContext } from '../types/api';

export interface RoleCapability {
  id: string;
  role: Role;
  roleLabel: string;
  scope: string;
  capabilities: string;
  objectLevelGuard: string;
  writeAccess: boolean;
}

export interface AccessEvaluation {
  allowed: boolean;
  reason: string;
}

export const ROLES: readonly Role[] = [
  'admin',
  'analyst',
  'remediator',
  'auditor',
  'executive',
] as const;

export const RBAC_CAPABILITIES: readonly RoleCapability[] = [
  {
    id: 'cap-admin',
    role: 'admin',
    roleLabel: 'Administrator',
    scope: 'Organization-wide',
    capabilities:
      'Manage organization settings, users, roles, scanner connectors, SLAs, and audit retention.',
    objectLevelGuard: 'Strict tenant isolation on organization_id across every repository query.',
    writeAccess: true,
  },
  {
    id: 'cap-analyst',
    role: 'analyst',
    roleLabel: 'Security Analyst',
    scope: 'Organization-wide findings & assets',
    capabilities:
      'Triage vulnerabilities, validate exploitability, assign remediation owners, and request exceptions.',
    objectLevelGuard:
      'Tenant-scoped to organization_id; cannot mutate IAM or tenant configuration.',
    writeAccess: true,
  },
  {
    id: 'cap-remediator',
    role: 'remediator',
    roleLabel: 'Remediator',
    scope: 'Assigned teams only',
    capabilities:
      'View assigned vulnerabilities, submit patch evidence, and request re-verification scans.',
    objectLevelGuard:
      'Enforces organization_id AND owner_team_id membership to block cross-team IDOR.',
    writeAccess: true,
  },
  {
    id: 'cap-auditor',
    role: 'auditor',
    roleLabel: 'Auditor',
    scope: 'Read-only organization-wide',
    capabilities:
      'Inspect findings, remediation trails, system readiness status, and immutable audit logs.',
    objectLevelGuard:
      'Strictly read-only HTTP GET enforcement scoped to organization_id; all mutations denied.',
    writeAccess: false,
  },
  {
    id: 'cap-executive',
    role: 'executive',
    roleLabel: 'Executive',
    scope: 'Aggregated dashboards only',
    capabilities:
      'View risk posture trends, SLA compliance rollups, and business-unit exposure summaries.',
    objectLevelGuard:
      'Restricted to executive dashboard endpoints scoped to organization_id; raw host data denied.',
    writeAccess: false,
  },
];

export function filterCapabilities(
  roleFilter: Role | 'all',
  searchQuery: string,
): RoleCapability[] {
  const normalizedQuery = searchQuery.trim().toLowerCase();
  return RBAC_CAPABILITIES.filter((item) => {
    const matchesRole = roleFilter === 'all' || item.role === roleFilter;
    if (!matchesRole) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const haystack = [
      item.role,
      item.roleLabel,
      item.scope,
      item.capabilities,
      item.objectLevelGuard,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(normalizedQuery);
  });
}

export function evaluateObjectAccess(
  principal: PrincipalContext,
  resource: ScopedResourceContext,
  action: 'read' | 'write' | 'dashboard',
): AccessEvaluation {
  if (principal.organizationId !== resource.organizationId) {
    return {
      allowed: false,
      reason:
        'Denied (403): Resource belongs to a different organization (cross-tenant IDOR blocked).',
    };
  }

  if (principal.role === 'executive' && action !== 'dashboard') {
    return {
      allowed: false,
      reason: 'Denied (403): Executive role is restricted to aggregated dashboard endpoints only.',
    };
  }

  if (principal.role === 'auditor' && action === 'write') {
    return {
      allowed: false,
      reason: 'Denied (403): Auditor role is strictly read-only.',
    };
  }

  if (
    principal.role === 'remediator' &&
    resource.ownerTeamId !== null &&
    !principal.teamIds.includes(resource.ownerTeamId)
  ) {
    return {
      allowed: false,
      reason:
        'Denied (403): Remediator is not a member of the resource owner team (team IDOR blocked).',
    };
  }

  return {
    allowed: true,
    reason: `Allowed (200): ${principal.role} authorized for ${action} within organization ${principal.organizationId}.`,
  };
}
