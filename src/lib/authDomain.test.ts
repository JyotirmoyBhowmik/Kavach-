import assert from 'node:assert/strict';
import test from 'node:test';

import type { TeamRecord, UserSummary } from '../types/api';
import {
  filterVisibleTeams,
  filterVisibleUsers,
  getDefaultRouteForRole,
  getNavRoutesForRole,
  isRoleAllowedOnRoute,
  validateMfaCodeInput,
  validatePasswordStrength,
} from './authDomain';

const ORG_A = 'org-acme';
const ORG_B = 'org-globex';

const TEAMS: TeamRecord[] = [
  {
    id: 'team-platform',
    organization_id: ORG_A,
    name: 'Platform Security',
    slug: 'platform-security',
    description: null,
    member_ids: ['u-admin', 'u-rem-1'],
    created_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'team-payments',
    organization_id: ORG_A,
    name: 'Payments Engineering',
    slug: 'payments-engineering',
    description: null,
    member_ids: ['u-rem-2'],
    created_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'team-foreign',
    organization_id: ORG_B,
    name: 'Foreign Org Team',
    slug: 'foreign',
    description: null,
    member_ids: [],
    created_at: '2026-12-01T00:00:00Z',
  },
];

const USERS: UserSummary[] = [
  {
    id: 'u-admin',
    organization_id: ORG_A,
    email: 'admin@acme.sec',
    full_name: 'Ananya Rao',
    role: 'admin',
    team_ids: ['team-platform'],
    mfa_enabled: true,
    is_active: true,
    auth_provider: 'local',
    last_login_at: null,
  },
  {
    id: 'u-rem-1',
    organization_id: ORG_A,
    email: 'rem1@acme.sec',
    full_name: 'Dev Patel',
    role: 'remediator',
    team_ids: ['team-platform'],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: null,
  },
  {
    id: 'u-rem-2',
    organization_id: ORG_A,
    email: 'rem2@acme.sec',
    full_name: 'Maya Chen',
    role: 'remediator',
    team_ids: ['team-payments'],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: null,
  },
  {
    id: 'u-exec',
    organization_id: ORG_A,
    email: 'exec@acme.sec',
    full_name: 'Rohan Mehta',
    role: 'executive',
    team_ids: [],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: null,
  },
  {
    id: 'u-auditor',
    organization_id: ORG_A,
    email: 'auditor@acme.sec',
    full_name: 'Neha Singh',
    role: 'auditor',
    team_ids: [],
    mfa_enabled: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: null,
  },
];

test('role-based navigation restricts executive to dashboards + MFA and auditor to read-only views', () => {
  const execRoutes = getNavRoutesForRole('executive').map((r) => r.id);
  assert.deepEqual(execRoutes, ['executive', 'mfa-security']);
  assert.equal(getDefaultRouteForRole('executive'), 'executive');
  assert.equal(isRoleAllowedOnRoute('executive', 'audit-logs'), false);
  assert.equal(isRoleAllowedOnRoute('executive', 'users-teams'), false);

  assert.equal(isRoleAllowedOnRoute('auditor', 'audit-logs'), true);
  assert.equal(isRoleAllowedOnRoute('remediator', 'audit-logs'), false);
  assert.equal(getDefaultRouteForRole('remediator'), 'users-teams');
});

test('filterVisibleTeams isolates non-admin/non-auditor users to their own teams', () => {
  const adminTeams = filterVisibleTeams(USERS[0]!, TEAMS);
  assert.equal(adminTeams.length, 2);

  const auditorTeams = filterVisibleTeams(USERS[4]!, TEAMS);
  assert.equal(auditorTeams.length, 2);

  const rem1Teams = filterVisibleTeams(USERS[1]!, TEAMS);
  assert.deepEqual(
    rem1Teams.map((t) => t.id),
    ['team-platform'],
  );
});

test('filterVisibleUsers enforces team scoping and hides directory from executive', () => {
  assert.equal(filterVisibleUsers(USERS[3]!, USERS).length, 0);
  const rem2Visible = filterVisibleUsers(USERS[2]!, USERS);
  assert.deepEqual(
    rem2Visible.map((u) => u.id),
    ['u-rem-2'],
  );
  assert.equal(filterVisibleUsers(USERS[0]!, USERS).length, 5);
});

test('validatePasswordStrength enforces 12+ chars with character classes', () => {
  assert.notEqual(validatePasswordStrength('short1!A'), null);
  assert.notEqual(validatePasswordStrength('alllowercase123!'), null);
  assert.equal(validatePasswordStrength('KavachStrong!2026'), null);
});

test('validateMfaCodeInput checks 6-digit TOTP and XXXX-XXXX recovery formats', () => {
  assert.equal(validateMfaCodeInput('482910', 'totp'), null);
  assert.notEqual(validateMfaCodeInput('12345', 'totp'), null);
  assert.equal(validateMfaCodeInput('K7M2-P9Q4', 'recovery'), null);
  assert.notEqual(validateMfaCodeInput('INVALID', 'recovery'), null);
});
