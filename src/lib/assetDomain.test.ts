import assert from 'node:assert/strict';
import test from 'node:test';

import type { AssetRecord, TeamRecord, UserSummary } from '../types/api';
import {
  canMutateAssetForTeam,
  filterVisibleAssets,
  parseAndValidateAssetCsv,
  parseTagsText,
  queryAssets,
  SAMPLE_MIXED_CSV,
  validateAssetForm,
} from './assetDomain';

const ORG_A = 'org-acme';
const TEAM_PLAT = 'team-plat';
const TEAM_PAY = 'team-pay';

const TEAMS: TeamRecord[] = [
  {
    id: TEAM_PLAT,
    organization_id: ORG_A,
    name: 'Platform Security',
    slug: 'platform-security',
    description: null,
    member_ids: ['u-admin', 'u-analyst', 'u-rem'],
    created_at: '2026-12-01T00:00:00Z',
  },
  {
    id: TEAM_PAY,
    organization_id: ORG_A,
    name: 'Payments Engineering',
    slug: 'payments-engineering',
    description: null,
    member_ids: [],
    created_at: '2026-12-01T00:00:00Z',
  },
];

const ADMIN: UserSummary = {
  id: 'u-admin',
  organization_id: ORG_A,
  email: 'admin@acme.sec',
  full_name: 'Admin',
  role: 'admin',
  team_ids: [TEAM_PLAT],
  mfa_enabled: true,
  is_active: true,
  auth_provider: 'local',
  last_login_at: null,
};

const ANALYST: UserSummary = {
  ...ADMIN,
  id: 'u-analyst',
  email: 'analyst@acme.sec',
  role: 'analyst',
  team_ids: [TEAM_PLAT],
};

const REMEDIATOR: UserSummary = {
  ...ADMIN,
  id: 'u-rem',
  email: 'rem@acme.sec',
  role: 'remediator',
  team_ids: [TEAM_PLAT],
};

const EXECUTIVE: UserSummary = {
  ...ADMIN,
  id: 'u-exec',
  email: 'exec@acme.sec',
  role: 'executive',
  team_ids: [],
};

const ASSETS: AssetRecord[] = [
  {
    id: 'a-1',
    organization_id: ORG_A,
    owner_team_id: TEAM_PLAT,
    name: 'api-gateway-prod',
    type: 'application',
    hostname: 'api.acme.sec',
    ip: '203.0.113.10',
    environment: 'prod',
    criticality: 5,
    internet_exposed: true,
    tags: { tier: 'edge', compliance: 'soc2' },
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-10T10:00:00Z',
  },
  {
    id: 'a-2',
    organization_id: ORG_A,
    owner_team_id: TEAM_PAY,
    name: 'card-vault-db',
    type: 'cloud_resource',
    hostname: 'vault-db.internal',
    ip: '10.20.4.5',
    environment: 'prod',
    criticality: 5,
    internet_exposed: false,
    tags: { compliance: 'pci' },
    created_at: '2026-12-02T10:00:00Z',
    updated_at: '2026-12-11T10:00:00Z',
  },
  {
    id: 'a-3',
    organization_id: ORG_A,
    owner_team_id: TEAM_PLAT,
    name: 'dev-runner-01',
    type: 'host',
    hostname: 'runner-01.dev.internal',
    ip: '10.20.9.9',
    environment: 'dev',
    criticality: 2,
    internet_exposed: false,
    tags: { ci: 'github' },
    created_at: '2026-12-03T10:00:00Z',
    updated_at: '2026-12-09T10:00:00Z',
  },
  {
    id: 'a-deleted',
    organization_id: ORG_A,
    owner_team_id: TEAM_PLAT,
    name: 'decommissioned-box',
    type: 'host',
    hostname: null,
    ip: null,
    environment: 'dev',
    criticality: 1,
    internet_exposed: false,
    tags: {},
    created_at: '2026-12-01T10:00:00Z',
    updated_at: '2026-12-05T10:00:00Z',
    deleted_at: '2026-12-06T00:00:00Z',
  },
];

test('filterVisibleAssets excludes soft-deleted rows and enforces team & executive boundaries', () => {
  assert.equal(filterVisibleAssets(ADMIN, ASSETS).length, 3);
  assert.equal(filterVisibleAssets(EXECUTIVE, ASSETS).length, 0);

  const remAssets = filterVisibleAssets(REMEDIATOR, ASSETS);
  assert.deepEqual(
    remAssets.map((a) => a.id),
    ['a-1', 'a-3'],
  );

  assert.equal(canMutateAssetForTeam(ANALYST, TEAM_PLAT), true);
  assert.equal(canMutateAssetForTeam(ANALYST, TEAM_PAY), false);
  assert.equal(canMutateAssetForTeam(REMEDIATOR, TEAM_PLAT), false);
});

test('queryAssets filters, searches, sorts, and paginates accurately', () => {
  const visible = filterVisibleAssets(ADMIN, ASSETS);
  const res = queryAssets(visible, {
    search: 'pci',
    type: 'all',
    environment: 'prod',
    criticality: 5,
    internetExposed: 'internal',
    ownerTeamId: 'all',
    sortBy: 'name',
    sortDir: 'asc',
    page: 1,
    pageSize: 10,
  });
  assert.equal(res.total, 1);
  assert.equal(res.items[0]?.id, 'a-2');

  const paged = queryAssets(visible, {
    search: '',
    type: 'all',
    environment: 'all',
    criticality: 'all',
    internetExposed: 'all',
    ownerTeamId: 'all',
    sortBy: 'name',
    sortDir: 'asc',
    page: 2,
    pageSize: 2,
  });
  assert.equal(paged.total, 3);
  assert.equal(paged.totalPages, 2);
  assert.equal(paged.items.length, 1);
  assert.equal(paged.items[0]?.name, 'dev-runner-01');
});

test('validateAssetForm rejects invalid IP, invalid hostname, out-of-range criticality, and duplicate name', () => {
  const errors = validateAssetForm(
    {
      name: 'api-gateway-prod',
      type: 'host',
      hostname: 'not a host!!',
      ip: '999.1.2.3',
      environment: 'prod',
      criticality: 6,
      internet_exposed: true,
      owner_team_id: '',
      tags: {},
    },
    ASSETS,
  );
  assert.ok(errors.name);
  assert.ok(errors.hostname);
  assert.ok(errors.ip);
  assert.ok(errors.criticality);
  assert.ok(errors.owner_team_id);

  const validErrors = validateAssetForm(
    {
      name: 'edge-lb-02',
      type: 'host',
      hostname: 'edge-lb-02.acme.sec',
      ip: '2001:db8::1',
      environment: 'prod',
      criticality: 4,
      internet_exposed: true,
      owner_team_id: TEAM_PLAT,
      tags: { tier: 'edge' },
    },
    ASSETS,
  );
  assert.deepEqual(validErrors, {});
});

test('parseTagsText parses both semicolon key=value and JSON object formats', () => {
  assert.deepEqual(parseTagsText('tier=edge; pci=true').tags, { tier: 'edge', pci: 'true' });
  assert.deepEqual(parseTagsText('{"cluster":"prod","team":"core"}').tags, {
    cluster: 'prod',
    team: 'core',
  });
  assert.notEqual(parseTagsText('missing_equals').error, null);
});

test('parseAndValidateAssetCsv reports row-level validation and team authorization errors', () => {
  const teamsWithCloud: TeamRecord[] = [
    ...TEAMS,
    {
      id: 'team-cloud',
      organization_id: ORG_A,
      name: 'Cloud Infrastructure',
      slug: 'cloud-infrastructure',
      description: null,
      member_ids: [],
      created_at: '2026-12-01T00:00:00Z',
    },
  ];

  // Admin: 2 valid rows (including quoted JSON tags), 2 invalid rows (bad IP, bad criticality)
  const adminReport = parseAndValidateAssetCsv(SAMPLE_MIXED_CSV, ADMIN, teamsWithCloud, ASSETS);
  assert.equal(adminReport.headerError, null);
  assert.equal(adminReport.totalRows, 4);
  assert.equal(adminReport.validRows.length, 2);
  assert.equal(adminReport.errors.length, 2);
  assert.equal(adminReport.errors[0]?.field, 'ip');
  assert.equal(adminReport.errors[1]?.field, 'criticality');
  assert.deepEqual(adminReport.validRows[1]?.values.tags, {
    cluster: 'prod-eks',
    compliance: 'soc2',
  });

  // Analyst (only in platform-security): cloud-infrastructure row is blocked as cross-team
  const analystReport = parseAndValidateAssetCsv(SAMPLE_MIXED_CSV, ANALYST, teamsWithCloud, ASSETS);
  assert.equal(analystReport.validRows.length, 1);
  assert.equal(analystReport.errors.length, 3);
  assert.equal(analystReport.errors[0]?.field, 'owner_team_id');
});
