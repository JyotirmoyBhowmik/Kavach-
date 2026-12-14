import assert from 'node:assert/strict';
import test from 'node:test';

import { getNavRoutesForRole, isRoleAllowedOnRoute } from '../src/lib/authDomain';
import {
  buildAwsInspectorEventBridgePatternJson,
  buildAwsInspectorIamPolicyJson,
  buildAwsInspectorTrustPolicyJson,
  buildAwsInspectorWebhookUrl,
  buildConnectorMutationPayload,
  buildMicrosoftDefenderPermissionsGuide,
  canManageConnectors,
  defaultConfigJsonForType,
  formatScheduleLabel,
  formatSyncStatusLabel,
  generateSecureExternalId,
  parseConnectorConfigJson,
  validateConnectorForm,
} from '../src/lib/connectorDomain';
import type { ConnectorFormValues, ConnectorRecord } from '../src/types/api';

const BASE_FORM: ConnectorFormValues = {
  type: 'fake',
  name: 'Test Feed',
  owner_group_id: 'group-1',
  schedule: 'manual',
  api_token: '',
  access_key: '',
  secret_key: '',
  external_id: '',
  webhook_secret: '',
  entra_tenant_id: '',
  entra_client_id: '',
  entra_client_secret: '',
  configJson: '{}',
};

const EXISTING: ConnectorRecord[] = [
  {
    id: 'conn-1',
    tenant_id: 'tenant-a',
    owner_group_id: 'group-1',
    type: 'fake',
    name: 'Existing Feed',
    config: { total_pages: 2 },
    has_credentials: true,
    credentials_key_id: 'k1',
    status: 'active',
    schedule: 'daily',
    last_success_at: null,
    last_error: null,
    created_by_user_id: 'u-1',
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  },
  {
    id: 'conn-tenable-1',
    tenant_id: 'tenant-a',
    owner_group_id: 'group-1',
    type: 'tenable',
    name: 'Production Tenable',
    config: { asset_chunk_size: 1000, vuln_num_assets: 200 },
    has_credentials: true,
    credentials_key_id: 'k1',
    status: 'active',
    schedule: 'every_6h',
    last_success_at: null,
    last_error: null,
    created_by_user_id: 'u-1',
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  },
  {
    id: 'conn-aws-1',
    tenant_id: 'tenant-a',
    owner_group_id: 'group-1',
    type: 'aws_inspector',
    name: 'Prod AWS Inspector2',
    config: {
      accounts: [
        {
          account_id: '111122223333',
          role_arn: 'arn:aws:iam::111122223333:role/KavachInspector2ReadOnly',
        },
      ],
      regions: ['ap-southeast-1'],
    },
    has_credentials: true,
    credentials_key_id: 'k1',
    status: 'active',
    schedule: 'hourly',
    last_success_at: null,
    last_error: null,
    created_by_user_id: 'u-1',
    created_at: '2026-12-10T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  },
];

test('connectors route is visible to admin and auditor only, and mutations are admin-only', () => {
  assert.equal(isRoleAllowedOnRoute('admin', 'connectors'), true);
  assert.equal(isRoleAllowedOnRoute('auditor', 'connectors'), true);
  assert.equal(isRoleAllowedOnRoute('analyst', 'connectors'), false);
  assert.equal(isRoleAllowedOnRoute('remediator', 'connectors'), false);
  assert.equal(isRoleAllowedOnRoute('executive', 'connectors'), false);

  assert.equal(
    getNavRoutesForRole('admin').some((item) => item.id === 'connectors'),
    true,
  );
  assert.equal(canManageConnectors('admin'), true);
  assert.equal(canManageConnectors('auditor'), false);
});

test('validateConnectorForm enforces write-only credentials on create, optional on edit, and rejects write_ tokens', () => {
  const createErrors = validateConnectorForm(
    { ...BASE_FORM, name: 'New Feed' },
    EXISTING,
    null,
  );
  assert.ok(createErrors.api_token);

  const writeTokenErrors = validateConnectorForm(
    { ...BASE_FORM, name: 'New Feed', api_token: 'write_admin_token' },
    EXISTING,
    null,
  );
  assert.ok(writeTokenErrors.api_token?.includes('read-only'));

  const editErrors = validateConnectorForm(
    {
      ...BASE_FORM,
      name: 'Existing Feed',
      schedule: 'hourly',
      configJson: '{"total_pages": 3}',
    },
    EXISTING,
    'conn-1',
  );
  assert.deepEqual(editErrors, {});

  const dupErrors = validateConnectorForm(
    { ...BASE_FORM, name: 'existing feed', api_token: 'ro_token_1' },
    EXISTING,
    null,
  );
  assert.ok(dupErrors.name?.includes('already exists'));
});

test('validateConnectorForm enforces Tenable access_key + secret_key pairing and allowlisted base_url', () => {
  const missingBoth = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'tenable',
      name: 'New Tenable',
      schedule: 'daily',
      configJson: defaultConfigJsonForType('tenable'),
    },
    EXISTING,
    null,
  );
  assert.ok(missingBoth.access_key);
  assert.ok(missingBoth.secret_key);

  const editBlankKeys = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'tenable',
      name: 'Production Tenable',
      schedule: 'daily',
      configJson: '{"base_url":"https://fedcloud.tenable.com"}',
    },
    EXISTING,
    'conn-tenable-1',
  );
  assert.deepEqual(editBlankKeys, {});

  const partialRotation = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'tenable',
      name: 'Production Tenable',
      schedule: 'daily',
      access_key: 'ak_new',
    },
    EXISTING,
    'conn-tenable-1',
  );
  assert.ok(partialRotation.secret_key?.includes('together'));

  const badHost = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'tenable',
      name: 'Evil Tenable',
      access_key: 'ak_1',
      secret_key: 'sk_1',
      configJson: '{"base_url":"https://169.254.169.254"}',
    },
    EXISTING,
    null,
  );
  assert.ok(badHost.configJson?.includes('allowlisted host'));
});

test('validateConnectorForm enforces AWS Inspector2 ExternalId, multi-account roles, and rejects IAM user keys', () => {
  const missingExt = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Multi-Account',
      configJson: defaultConfigJsonForType('aws_inspector'),
    },
    EXISTING,
    null,
  );
  assert.ok(missingExt.external_id?.includes('ExternalId'));

  const validCreate = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Multi-Account',
      external_id: generateSecureExternalId(),
      webhook_secret: 'whsec_0123456789abcdef0123456789',
      configJson: defaultConfigJsonForType('aws_inspector'),
    },
    EXISTING,
    null,
  );
  assert.deepEqual(validCreate, {});

  // Forbidden IAM user keys inside config JSON are blocked
  const forbiddenKeys = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Bad Keys',
      external_id: 'kavach-ext-0123456789abcdef',
      configJson: JSON.stringify({
        aws_access_key_id: 'AKIAFORBIDDEN00001',
        accounts: [
          {
            account_id: '111122223333',
            role_arn: 'arn:aws:iam::111122223333:role/ReadOnly',
          },
        ],
        regions: ['ap-southeast-1'],
      }),
    },
    EXISTING,
    null,
  );
  assert.ok(forbiddenKeys.configJson?.includes('forbidden'));

  // Mismatched role ARN account ID is rejected
  const mismatchedArn = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Mismatch',
      external_id: 'kavach-ext-0123456789abcdef',
      configJson: JSON.stringify({
        accounts: [
          {
            account_id: '111122223333',
            role_arn: 'arn:aws:iam::999988887777:role/ReadOnly',
          },
        ],
        regions: ['ap-southeast-1'],
      }),
    },
    EXISTING,
    null,
  );
  assert.ok(mismatchedArn.configJson?.includes('does not match'));

  // Short webhook secret is rejected
  const shortWebhook = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Short Secret',
      external_id: 'kavach-ext-0123456789abcdef',
      webhook_secret: 'too-short',
      configJson: defaultConfigJsonForType('aws_inspector'),
    },
    EXISTING,
    null,
  );
  assert.ok(shortWebhook.webhook_secret?.includes('24'));
});

test('AWS Inspector2 policy, trust policy, EventBridge pattern, and webhook URL generators produce valid contracts', () => {
  const iamPolicy = JSON.parse(buildAwsInspectorIamPolicyJson());
  assert.deepEqual(iamPolicy.Statement[0].Action, [
    'inspector2:ListFindings',
    'inspector2:BatchGetAccountStatus',
  ]);

  const trustPolicy = JSON.parse(
    buildAwsInspectorTrustPolicyJson(
      'kavach-ext-custom-9999999999',
      'arn:aws:iam::999988887777:role/kavach-reader',
    ),
  );
  assert.equal(trustPolicy.Statement[0].Action, 'sts:AssumeRole');
  assert.equal(
    trustPolicy.Statement[0].Condition.StringEquals['sts:ExternalId'],
    'kavach-ext-custom-9999999999',
  );

  const ebPattern = JSON.parse(buildAwsInspectorEventBridgePatternJson());
  assert.deepEqual(ebPattern.source, ['aws.inspector2']);
  assert.deepEqual(ebPattern['detail-type'], ['Inspector2 Finding']);

  assert.equal(
    buildAwsInspectorWebhookUrl('https://api.kavach.jyotirmoyb.com', 'tenant-123', 'conn-456'),
    'https://api.kavach.jyotirmoyb.com/api/v1/webhooks/aws-inspector/tenant-123/conn-456',
  );
});

test('buildConnectorMutationPayload handles fake, Tenable, and AWS Inspector2 credentials', () => {
  const editPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      name: 'Updated Name',
      schedule: 'every_6h',
      api_token: '   ',
      configJson: '{"page_size": 5}',
    },
    true,
  );
  assert.equal('credentials' in editPayload, false);
  assert.equal('type' in editPayload, false);
  assert.deepEqual(editPayload.config, { page_size: 5 });

  const tenablePayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'tenable',
      name: 'Tenable FedRAMP',
      schedule: 'every_6h',
      access_key: 'ak_test',
      secret_key: 'sk_test',
      configJson: defaultConfigJsonForType('tenable'),
    },
    false,
  );
  assert.equal(tenablePayload.type, 'tenable');
  assert.deepEqual(tenablePayload.credentials, { access_key: 'ak_test', secret_key: 'sk_test' });

  const awsPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'aws_inspector',
      name: 'AWS Multi-Account',
      schedule: 'hourly',
      external_id: 'kavach-ext-0123456789abcdef',
      webhook_secret: 'whsec_0123456789abcdef0123456789',
      configJson: defaultConfigJsonForType('aws_inspector'),
    },
    false,
  );
  assert.equal(awsPayload.type, 'aws_inspector');
  assert.deepEqual(awsPayload.credentials, {
    external_id: 'kavach-ext-0123456789abcdef',
    webhook_secret: 'whsec_0123456789abcdef0123456789',
  });
});

test('parseConnectorConfigJson rejects arrays and invalid JSON, and formatters return readable labels', () => {
  assert.ok(parseConnectorConfigJson('[1, 2]').error);
  assert.ok(parseConnectorConfigJson('{bad json').error);
  assert.deepEqual(parseConnectorConfigJson('{"a":1}'), { config: { a: 1 }, error: null });

  assert.equal(formatScheduleLabel('every_6h'), 'Every 6 hours');
  assert.equal(formatSyncStatusLabel('partial'), 'Partial (Resumable)');
});

test('validateConnectorForm enforces Microsoft Defender Entra UUIDs, atomic rotation, and allowlisted hosts', () => {
  const missingEntra = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Prod',
      configJson: defaultConfigJsonForType('microsoft_defender'),
    },
    EXISTING,
    null,
  );
  assert.ok(missingEntra.entra_tenant_id);
  assert.ok(missingEntra.entra_client_id);
  assert.ok(missingEntra.entra_client_secret);

  const validCreate = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Prod',
      entra_tenant_id: '11111111-2222-4333-8444-555555555555',
      entra_client_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      entra_client_secret: 'entra-secret-value',
      configJson: defaultConfigJsonForType('microsoft_defender'),
    },
    EXISTING,
    null,
  );
  assert.deepEqual(validCreate, {});

  // Blank credentials on edit preserve existing encrypted credentials
  const blankEdit = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Prod',
      configJson: JSON.stringify({ sources: ['defender_cloud'] }),
    },
    EXISTING,
    'conn-defender-1',
  );
  assert.deepEqual(blankEdit, {});

  // Partial rotation on edit is rejected
  const partialEdit = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Prod',
      entra_client_secret: 'rotated-secret-only',
      configJson: defaultConfigJsonForType('microsoft_defender'),
    },
    EXISTING,
    'conn-defender-1',
  );
  assert.ok(partialEdit.entra_tenant_id?.includes('together'));
  assert.ok(partialEdit.entra_client_id?.includes('together'));

  // SSRF / off-host security_api_base_url is rejected
  const badHost = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Evil',
      entra_tenant_id: '11111111-2222-4333-8444-555555555555',
      entra_client_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      entra_client_secret: 'entra-secret-value',
      configJson: JSON.stringify({
        sources: ['defender_endpoint'],
        security_api_base_url: 'https://169.254.169.254',
      }),
    },
    EXISTING,
    null,
  );
  assert.ok(badHost.configJson?.includes('allowlisted Microsoft Defender host'));
});

test('Microsoft Defender permissions guide and mutation payload map minimum read-only permissions and Entra credentials', () => {
  const guide = buildMicrosoftDefenderPermissionsGuide('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee');
  assert.equal(guide.cloudScope, 'https://management.azure.com/.default');
  assert.equal(guide.endpointScope, 'https://api.security.microsoft.com/.default');
  assert.ok(guide.azureRbacRoles.some((r) => r.role === 'Security Reader'));
  assert.ok(guide.entraApplicationPermissions.some((p) => p.permission === 'Vulnerability.Read.All'));
  assert.ok(guide.entraApplicationPermissions.some((p) => p.permission === 'Machine.Read.All'));
  assert.ok(guide.azureCliSnippet.includes('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'));

  const createPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Unified',
      schedule: 'every_6h',
      entra_tenant_id: '11111111-2222-4333-8444-555555555555',
      entra_client_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      entra_client_secret: 'entra-secret-value',
      configJson: defaultConfigJsonForType('microsoft_defender'),
    },
    false,
  );
  assert.equal(createPayload.type, 'microsoft_defender');
  assert.deepEqual(createPayload.credentials, {
    tenant_id: '11111111-2222-4333-8444-555555555555',
    client_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    client_secret: 'entra-secret-value',
  });

  const editPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'microsoft_defender',
      name: 'Defender Unified',
      schedule: 'daily',
      configJson: '{"sources":["defender_endpoint"]}',
    },
    true,
  );
  assert.equal('credentials' in editPayload, false);
  assert.deepEqual(editPayload.config, { sources: ['defender_endpoint'] });
});

