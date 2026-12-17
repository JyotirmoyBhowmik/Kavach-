import assert from 'node:assert/strict';
import { test } from 'vitest';

import { getNavRoutesForRole, isRoleAllowedOnRoute } from '../src/lib/authDomain';
import {
  buildAwsInspectorEventBridgePatternJson,
  buildAwsInspectorIamPolicyJson,
  buildAwsInspectorTrustPolicyJson,
  buildAwsInspectorWebhookUrl,
  buildConnectorMutationPayload,
  buildCrowdStrikeFalconSetupGuide,
  buildGenericWebhookUrl,
  buildMicrosoftDefenderPermissionsGuide,
  canManageConnectors,
  CROWDSTRIKE_FALCON_CLOUDS,
  defaultConfigJsonForType,
  formatScheduleLabel,
  formatSyncStatusLabel,
  generateSecureExternalId,
  GENERIC_SAMPLE_CSV_PAYLOAD,
  GENERIC_SAMPLE_JSON_PAYLOAD,
  parseConnectorConfigJson,
  validateConnectorForm,
  validateGenericAllowedHostClient,
  validateSafeJsonPathClient,
} from '../src/lib/connectorDomain';
import { runLocalDemoGenericPreview } from '../src/lib/demoFixtures';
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
  falcon_cloud: 'us-1',
  falcon_client_id: '',
  falcon_client_secret: '',
  generic_api_key: '',
  generic_bearer_token: '',
  generic_basic_username: '',
  generic_basic_password: '',
  generic_oauth_client_id: '',
  generic_oauth_client_secret: '',
  generic_webhook_secret: '',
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

test('validateConnectorForm enforces CrowdStrike Falcon OAuth2 credentials, atomic rotation, and strict 4-cloud allowlist', () => {
  const missingCreds = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon US-1',
      configJson: defaultConfigJsonForType('crowdstrike_falcon'),
    },
    EXISTING,
    null,
  );
  assert.ok(missingCreds.falcon_client_id);
  assert.ok(missingCreds.falcon_client_secret);

  const validCreate = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon EU-1',
      falcon_cloud: 'eu-1',
      falcon_client_id: 'cs-ro-client-id',
      falcon_client_secret: 'cs-ro-client-secret',
      configJson: JSON.stringify({
        cloud: 'eu-1',
        base_url: 'https://api.eu-1.crowdstrike.com',
        page_size: 400,
      }),
    },
    EXISTING,
    null,
  );
  assert.deepEqual(validCreate, {});

  // Blank credentials on edit preserve stored encrypted OAuth2 client
  const blankEdit = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon US-Gov',
      falcon_cloud: 'us-gov-1',
      configJson: JSON.stringify({
        cloud: 'us-gov-1',
        base_url: 'https://api.laggar.gcw.crowdstrike.com',
      }),
    },
    EXISTING,
    'conn-falcon-1',
  );
  assert.deepEqual(blankEdit, {});

  // Partial rotation on edit is rejected
  const partialRotation = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon US-1',
      falcon_client_id: 'rotated-id-only',
      configJson: defaultConfigJsonForType('crowdstrike_falcon'),
    },
    EXISTING,
    'conn-falcon-1',
  );
  assert.ok(partialRotation.falcon_client_secret?.includes('together'));

  // Non-allowlisted base_url is rejected
  const ssrfHost = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon Evil Host',
      falcon_client_id: 'cs-ro-client-id',
      falcon_client_secret: 'cs-ro-client-secret',
      configJson: JSON.stringify({
        base_url: 'https://evil.crowdstrike.com',
      }),
    },
    EXISTING,
    null,
  );
  assert.ok(ssrfHost.configJson?.includes('allowlisted Falcon cloud'));

  // Invalid page_size is rejected
  const badPageSize = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon Bad Page Size',
      falcon_client_id: 'cs-ro-client-id',
      falcon_client_secret: 'cs-ro-client-secret',
      configJson: JSON.stringify({
        cloud: 'us-2',
        page_size: 9000,
      }),
    },
    EXISTING,
    null,
  );
  assert.ok(badPageSize.configJson?.includes('5000'));
});

test('CrowdStrike Falcon setup guide and mutation payload map read-only scopes, sensor note, and cloud base_url', () => {
  const guide = buildCrowdStrikeFalconSetupGuide();
  assert.equal(CROWDSTRIKE_FALCON_CLOUDS.length, 4);
  assert.deepEqual(
    guide.clouds.map((c) => c.baseUrl),
    [
      'https://api.crowdstrike.com',
      'https://api.us-2.crowdstrike.com',
      'https://api.eu-1.crowdstrike.com',
      'https://api.laggar.gcw.crowdstrike.com',
    ],
  );
  assert.ok(guide.scopes.every((s) => s.writeAllowed === false));
  assert.ok(guide.scopes.some((s) => s.scope.includes('Spotlight') && s.required));
  assert.ok(guide.architectureNote.toLowerCase().includes('sensor'));
  assert.ok(guide.architectureNote.toLowerCase().includes('only reads'));
  assert.ok(guide.statusSemanticsNote.toLowerCase().includes('stale'));
  assert.ok(guide.statusSemanticsNote.toLowerCase().includes('never treated as fixed'));

  const createPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon US-2 Prod',
      schedule: 'hourly',
      falcon_cloud: 'us-2',
      falcon_client_id: 'cs-us2-id',
      falcon_client_secret: 'cs-us2-secret',
      configJson: '{"page_size":500}',
    },
    false,
  );
  assert.equal(createPayload.type, 'crowdstrike_falcon');
  assert.deepEqual(createPayload.credentials, {
    client_id: 'cs-us2-id',
    client_secret: 'cs-us2-secret',
  });
  assert.deepEqual(createPayload.config, {
    page_size: 500,
    cloud: 'us-2',
    base_url: 'https://api.us-2.crowdstrike.com',
  });

  const editPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'crowdstrike_falcon',
      name: 'Falcon US-2 Prod',
      schedule: 'every_6h',
      falcon_cloud: 'us-gov-1',
      configJson: '{"page_size":400}',
    },
    true,
  );
  assert.equal('credentials' in editPayload, false);
  assert.deepEqual(editPayload.config, {
    page_size: 400,
    cloud: 'us-gov-1',
    base_url: 'https://api.laggar.gcw.crowdstrike.com',
  });
});

test('generic connector blocks hostile JSONPath expressions and internal/wildcard SSRF hosts', () => {
  assert.equal(validateSafeJsonPathClient('$.items[*].asset.hostname'), null);
  assert.equal(validateSafeJsonPathClient("$['data'][0]['cve-id']"), null);

  for (const hostile of [
    "$.items[?(@.severity=='high')]",
    '$.__class__.__mro__',
    '$.constructor.prototype',
    '$.items..secret',
    '$.a;eval(1)',
    '{{7*7}}',
  ]) {
    assert.ok(validateSafeJsonPathClient(hostile), `Expected hostile path to be blocked: ${hostile}`);
  }

  assert.equal(validateGenericAllowedHostClient('api.scanner.example.com'), null);
  for (const badHost of [
    '127.0.0.1',
    'localhost',
    '169.254.169.254',
    '*.example.com',
    'metadata.google.internal',
  ]) {
    assert.ok(validateGenericAllowedHostClient(badHost), `Expected hostile host to be blocked: ${badHost}`);
  }
});

test('generic connector validates all modes, auth types, webhook URL, demo preview, and mutation payload', () => {
  // Missing API key on REST pull create
  const missingKey = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'generic',
      name: 'Custom REST Feed',
      configJson: defaultConfigJsonForType('generic'),
    },
    EXISTING,
    null,
  );
  assert.ok(missingKey.generic_api_key);

  // Valid REST pull create with API key
  const validRest = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'generic',
      name: 'Custom REST Feed',
      generic_api_key: 'ro_key_abc',
      configJson: defaultConfigJsonForType('generic'),
    },
    EXISTING,
    null,
  );
  assert.deepEqual(validRest, {});

  // Signed webhook mode requires >= 24 char secret
  const webhookCfg = JSON.stringify({
    mode: 'webhook',
    auth: { type: 'none' },
    mapping: {
      records_path: '$.items[*]',
      field_mapping: {
        source_finding_id: '$.id',
        title: '$.title',
        asset_name: '$.asset.name',
      },
    },
  });
  const shortWh = validateConnectorForm(
    {
      ...BASE_FORM,
      type: 'generic',
      name: 'Custom Webhook',
      generic_webhook_secret: 'too-short',
      configJson: webhookCfg,
    },
    EXISTING,
    null,
  );
  assert.ok(shortWh.generic_webhook_secret);

  const whPayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'generic',
      name: 'Custom Webhook',
      generic_webhook_secret: 'whsec_0123456789abcdef0123456789',
      configJson: webhookCfg,
    },
    false,
  );
  assert.deepEqual(whPayload.credentials, { webhook_secret: 'whsec_0123456789abcdef0123456789' });

  // File fetch with auth=none emits non-empty placeholder credential on create
  const publicFilePayload = buildConnectorMutationPayload(
    {
      ...BASE_FORM,
      type: 'generic',
      name: 'Public CSV Feed',
      configJson: JSON.stringify({
        mode: 'file_fetch',
        allowed_hosts: ['exports.scanner.example.com'],
        file_url: 'https://exports.scanner.example.com/latest.csv',
        file_format: 'csv',
        auth: { type: 'none' },
        mapping: {
          records_path: '$',
          field_mapping: {
            source_finding_id: '$.finding_id',
            title: '$.title',
            asset_name: '$.host',
          },
        },
      }),
    },
    false,
  );
  assert.deepEqual(publicFilePayload.credentials, { auth_mode: 'none' });

  assert.equal(
    buildGenericWebhookUrl('https://api.kavach.jyotirmoyb.com', 'tenant-1', 'conn-2'),
    'https://api.kavach.jyotirmoyb.com/api/v1/webhooks/generic/tenant-1/conn-2',
  );

  // Demo preview works for both JSON and CSV sample payloads
  const jsonPreview = runLocalDemoGenericPreview({
    mapping: JSON.parse(defaultConfigJsonForType('generic')).mapping,
    sample_payload: JSON.parse(GENERIC_SAMPLE_JSON_PAYLOAD),
    payload_format: 'json',
  });
  assert.equal(jsonPreview.total_extracted, 2);
  assert.equal(jsonPreview.preview_count, 2);
  assert.equal(jsonPreview.findings[0]?.source_finding_id, 'GEN-1001');

  const csvPreview = runLocalDemoGenericPreview({
    mapping: {
      records_path: '$',
      field_mapping: {
        source_finding_id: '$.finding_id',
        title: '$.title',
        severity: '$.severity',
        status: '$.status',
        cve_id: '$.cve',
        cvss_score: '$.cvss',
        asset_name: '$.host',
        ip_address: '$.ip',
        remediation: '$.fix',
      },
    },
    sample_payload: GENERIC_SAMPLE_CSV_PAYLOAD,
    payload_format: 'csv',
    csv_delimiter: ',',
  });
  assert.equal(csvPreview.total_extracted, 2);
  assert.equal(csvPreview.findings[1]?.state, 'fixed');
});



