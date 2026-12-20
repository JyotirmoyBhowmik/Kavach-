import test from 'node:test';
import assert from 'node:assert/strict';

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
  computeSchedulerBackoffMinutes,
  defaultConfigJsonForType,
  resolveCrowdStrikeCloudOption,
  validateConnectorForm,
  validateGenericAllowedHostClient,
  validateGenericConnectorConfigClient,
  validateSafeJsonPathClient,
} from './connectorDomain';
import type { ConnectorFormValues, ConnectorRecord } from '../types/api';

function baseForm(overrides: Partial<ConnectorFormValues> = {}): ConnectorFormValues {
  return {
    type: 'tenable',
    name: 'Prod Scanner',
    owner_group_id: 'group-platform',
    schedule: 'every_6h',
    api_token: '',
    access_key: 'tenable-access',
    secret_key: 'tenable-secret',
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
    configJson: defaultConfigJsonForType('tenable'),
    ...overrides,
  };
}

const EXISTING_CONNECTOR: ConnectorRecord = {
  id: 'conn-1',
  tenant_id: 'tenant-1',
  owner_group_id: 'group-platform',
  type: 'tenable',
  name: 'Existing Tenable',
  config: { environment: 'prod' },
  has_credentials: true,
  credentials_key_id: 'k-1',
  status: 'active',
  schedule: 'every_6h',
  last_success_at: null,
  last_error: null,
  created_by_user_id: 'u-1',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
};

test('connector form validation checks Tenable, write-only edits, and duplicate names', () => {
  assert.deepEqual(validateConnectorForm(baseForm(), [EXISTING_CONNECTOR], null), {});

  const dupErrs = validateConnectorForm(baseForm({ name: 'existing tenable' }), [EXISTING_CONNECTOR], null);
  assert.ok(dupErrs.name?.includes('already exists'));

  // Write-only editing leaves empty secret keys valid unless only one half is filled
  assert.deepEqual(
    validateConnectorForm(
      baseForm({ name: 'Existing Tenable', access_key: '', secret_key: '' }),
      [EXISTING_CONNECTOR],
      'conn-1',
    ),
    {},
  );
  const partialKeyErrs = validateConnectorForm(
    baseForm({ name: 'Existing Tenable', access_key: 'only-access', secret_key: '' }),
    [EXISTING_CONNECTOR],
    'conn-1',
  );
  assert.ok(partialKeyErrs.secret_key);
});

test('AWS Inspector, Microsoft Defender, and CrowdStrike Falcon validation & setup guides', () => {
  const awsValid = baseForm({
    type: 'aws_inspector',
    name: 'AWS Prod',
    external_id: 'kavach-ext-0123456789abcdef',
    webhook_secret: 'whsec_1234567890abcdef12345678',
    configJson: defaultConfigJsonForType('aws_inspector'),
  });
  assert.deepEqual(validateConnectorForm(awsValid, [], null), {});

  const iamPolicy = JSON.parse(buildAwsInspectorIamPolicyJson()) as {
    Statement: Array<{ Action: string[] }>;
  };
  assert.deepEqual(iamPolicy.Statement[0]?.Action, [
    'inspector2:ListFindings',
    'inspector2:BatchGetAccountStatus',
  ]);
  assert.ok(buildAwsInspectorTrustPolicyJson('ext-1234567890123456').includes('sts:ExternalId'));
  assert.ok(buildAwsInspectorEventBridgePatternJson().includes('aws.inspector2'));
  assert.equal(
    buildAwsInspectorWebhookUrl('https://api.example.com/', 't-1', 'c-1'),
    'https://api.example.com/api/v1/webhooks/aws-inspector/t-1/c-1',
  );

  const defenderValid = baseForm({
    type: 'microsoft_defender',
    name: 'Azure Defender',
    entra_tenant_id: '11111111-1111-4111-8111-111111111111',
    entra_client_id: '22222222-2222-4222-8222-222222222222',
    entra_client_secret: 'secret-value-12345',
    configJson: defaultConfigJsonForType('microsoft_defender'),
  });
  assert.deepEqual(validateConnectorForm(defenderValid, [], null), {});
  const defGuide = buildMicrosoftDefenderPermissionsGuide('22222222-2222-4222-8222-222222222222');
  assert.equal(defGuide.azureRbacRoles[0]?.role, 'Security Reader');
  assert.equal(defGuide.entraApplicationPermissions[0]?.permission, 'Vulnerability.Read.All');

  const falconValid = baseForm({
    type: 'crowdstrike_falcon',
    name: 'Falcon EU',
    falcon_cloud: 'eu-1',
    falcon_client_id: 'cs-client-1',
    falcon_client_secret: 'cs-secret-1',
    configJson: JSON.stringify({ cloud: 'eu-1', page_size: 200 }),
  });
  assert.deepEqual(validateConnectorForm(falconValid, [], null), {});
  assert.equal(resolveCrowdStrikeCloudOption('eu-1').baseUrl, 'https://api.eu-1.crowdstrike.com');
  assert.ok(buildCrowdStrikeFalconSetupGuide().statusSemanticsNote.includes('stale/unknown'));
});

test('generic connector SSRF host validation, safe JSONPath checks, and mutation payload builder', () => {
  assert.equal(validateGenericAllowedHostClient('api.scanner.example.com'), null);
  assert.ok(validateGenericAllowedHostClient('localhost')?.includes('blocked'));
  assert.ok(validateGenericAllowedHostClient('metadata.internal')?.includes('blocked'));
  assert.ok(validateGenericAllowedHostClient('169.254.169.254')?.includes('blocked'));
  assert.ok(validateGenericAllowedHostClient('*.example.com')?.includes('wildcards'));

  assert.equal(validateSafeJsonPathClient('$.items[*].asset.hostname'), null);
  assert.ok(validateSafeJsonPathClient('$..password')?.includes('Unsafe'));
  assert.ok(validateSafeJsonPathClient('$.items[?(@.id==1)]')?.includes('Unsafe'));
  assert.ok(validateSafeJsonPathClient('$.__proto__.polluted')?.includes('Unsafe'));

  const genericValidConfig = {
    mode: 'rest_pull',
    allowed_hosts: ['api.scanner.example.com'],
    base_url: 'https://api.scanner.example.com',
    endpoint_path: '/v2/findings',
    auth: { type: 'api_key_header', header_name: 'X-API-Key' },
    pagination: { style: 'cursor', cursor_param: 'cursor', cursor_path: '$.meta.next_cursor' },
    mapping: {
      records_path: '$.items[*]',
      field_mapping: {
        source_finding_id: '$.id',
        title: '$.title',
        asset_name: '$.asset.name',
      },
    },
  };
  assert.equal(validateGenericConnectorConfigClient(genericValidConfig), null);
  assert.ok(
    validateGenericConnectorConfigClient({
      ...genericValidConfig,
      base_url: 'https://evil.other.com',
    })?.includes('allowed_hosts'),
  );

  const built = buildConnectorMutationPayload(
    baseForm({
      type: 'generic',
      name: 'Custom Scanner',
      generic_api_key: 'top-secret-key',
      configJson: JSON.stringify(genericValidConfig),
    }),
    false,
  );
  assert.equal(built.credentials?.api_key, 'top-secret-key');
  assert.equal(
    buildGenericWebhookUrl('https://api.example.com', 't-1', 'c-1'),
    'https://api.example.com/api/v1/webhooks/generic/t-1/c-1',
  );
  assert.equal(canManageConnectors('admin'), true);
  assert.equal(canManageConnectors('analyst'), false);
  assert.equal(computeSchedulerBackoffMinutes(1, 15, 24), 15);
  assert.equal(computeSchedulerBackoffMinutes(3, 15, 24), 60);
  assert.equal(computeSchedulerBackoffMinutes(12, 15, 24), 1440);
});
