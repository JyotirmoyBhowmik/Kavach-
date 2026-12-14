import type {
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorSchedule,
  ConnectorStatus,
  Role,
  SyncRunStatus,
} from '../types/api';

export const CONNECTOR_SCHEDULES: readonly { value: ConnectorSchedule; label: string }[] = [
  { value: 'manual', label: 'Manual only' },
  { value: 'hourly', label: 'Every hour' },
  { value: 'every_6h', label: 'Every 6 hours' },
  { value: 'every_12h', label: 'Every 12 hours' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
];

export const TENABLE_ALLOWED_HOSTS: readonly string[] = [
  'cloud.tenable.com',
  'fedcloud.tenable.com',
];

export const AWS_INSPECTOR_ALLOWED_HOSTS: readonly string[] = [
  'sts.amazonaws.com',
  '*.amazonaws.com',
];

export const AWS_INSPECTOR_RESOURCE_TYPES: readonly string[] = [
  'AWS_EC2_INSTANCE',
  'AWS_ECR_CONTAINER_IMAGE',
  'AWS_LAMBDA_FUNCTION',
];

export const AWS_INSPECTOR_STATUSES: readonly string[] = ['ACTIVE', 'CLOSED', 'SUPPRESSED'];

export const MICROSOFT_DEFENDER_SECURITY_HOSTS: readonly string[] = [
  'api.security.microsoft.com',
  'api-us.security.microsoft.com',
  'api-eu.security.microsoft.com',
  'api-uk.security.microsoft.com',
  'api.securitycenter.microsoft.com',
];

export const MICROSOFT_DEFENDER_ALLOWED_HOSTS: readonly string[] = [
  'login.microsoftonline.com',
  'management.azure.com',
  ...MICROSOFT_DEFENDER_SECURITY_HOSTS,
];

export const MICROSOFT_DEFENDER_SOURCES: readonly string[] = [
  'defender_cloud',
  'defender_endpoint',
];

export const MICROSOFT_DEFENDER_ENDPOINT_MODES: readonly string[] = [
  'software_vulnerabilities_by_machine',
  'machines_vulnerabilities',
];

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AWS_ACCOUNT_ID_REGEX = /^\d{12}$/;
const AWS_REGION_REGEX = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const AWS_ROLE_ARN_REGEX = /^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role\/[\w+=,.@/-]{1,512}$/;
const AWS_EXTERNAL_ID_REGEX = /^[\w+=,.@:/-]{16,1224}$/;
const FORBIDDEN_AWS_KEYS = new Set([
  'aws_access_key_id',
  'aws_secret_access_key',
  'access_key_id',
  'secret_access_key',
  'aws_session_token',
  'session_token',
  'iam_access_key',
  'iam_secret_key',
]);

export const DEFAULT_KAVACH_AWS_PRINCIPAL_ARN =
  'arn:aws:iam::<KAVACH_AWS_ACCOUNT_ID>:role/kavach-inspector-reader';

export const DEFAULT_CONNECTOR_DESCRIPTORS: readonly ConnectorDescriptor[] = [
  {
    type: 'microsoft_defender',
    display_name: 'Microsoft Defender (Cloud & Endpoint)',
    description:
      'Pulls Defender for Cloud vulnerability sub-assessments via Azure Resource Graph and Defender Vulnerability Management / Defender for Endpoint device and software CVEs via Entra ID client credentials.',
    allowed_hosts: [...MICROSOFT_DEFENDER_ALLOWED_HOSTS],
    required_credential_fields: ['tenant_id', 'client_id', 'client_secret'],
    optional_config_fields: [
      'sources',
      'subscription_ids',
      'security_api_base_url',
      'endpoint_api_mode',
      'arg_page_size',
      'default_environment',
    ],
    read_only_guidance:
      'Use an Entra ID App Registration with Azure RBAC Security Reader (+ Reader for tags) on subscriptions and WindowsDefenderATP Application permissions Vulnerability.Read.All and Machine.Read.All (admin consent required).',
    implemented: true,
  },
  {
    type: 'aws_inspector',
    display_name: 'AWS Inspector (Inspector2)',
    description:
      'Pulls EC2, ECR container image, and Lambda package vulnerability findings across multiple AWS accounts and regions via cross-account IAM Role (ExternalId) and optional EventBridge push.',
    allowed_hosts: [...AWS_INSPECTOR_ALLOWED_HOSTS],
    required_credential_fields: ['external_id'],
    optional_config_fields: [
      'accounts',
      'regions',
      'resource_types',
      'statuses',
      'page_size',
      'updated_since',
      'default_environment',
    ],
    read_only_guidance:
      'Create a read-only cross-account IAM role with inspector2:ListFindings and inspector2:BatchGetAccountStatus restricted by sts:ExternalId. Never provide IAM user keys.',
    implemented: true,
  },
  {
    type: 'tenable',
    display_name: 'Tenable.io (Vulnerability Management)',
    description:
      'Async export integration for Tenable Vulnerability Management assets, ACR criticality, tags, and incremental plugin findings.',
    allowed_hosts: [...TENABLE_ALLOWED_HOSTS],
    required_credential_fields: ['access_key', 'secret_key'],
    optional_config_fields: [
      'base_url',
      'environment',
      'asset_chunk_size',
      'vuln_num_assets',
      'since_timestamp',
      'incremental_assets',
    ],
    read_only_guidance:
      'Use a dedicated Tenable service account with least-privilege export permissions (Basic [16] or custom VM.VM_EXPLORE.VM_EXPLORE.EXPORT + Can View; Read-Only [0] cannot export).',
    implemented: true,
  },
  {
    type: 'fake',
    display_name: 'Kavach Test Connector (Fake)',
    description:
      'Deterministic connector for verifying write-only credential encryption, cursor resumption, and canonical deduplication.',
    allowed_hosts: ['fake.connector.invalid'],
    required_credential_fields: ['api_token'],
    optional_config_fields: ['total_pages', 'page_size', 'environment', 'interrupt_after_pages'],
    read_only_guidance:
      'Supply a read-only token (tokens prefixed with "invalid" or "write_" are rejected during credential checks).',
    implemented: true,
  },
];

export function defaultConfigJsonForType(connectorType: string): string {
  const normalized = connectorType.trim().toLowerCase();
  if (normalized === 'microsoft_defender') {
    return JSON.stringify(
      {
        sources: [...MICROSOFT_DEFENDER_SOURCES],
        endpoint_api_mode: 'software_vulnerabilities_by_machine',
        security_api_base_url: 'https://api.security.microsoft.com',
        arg_page_size: 500,
        default_environment: 'prod',
      },
      null,
      2,
    );
  }
  if (normalized === 'aws_inspector') {
    return JSON.stringify(
      {
        accounts: [
          {
            account_id: '111122223333',
            role_arn: 'arn:aws:iam::111122223333:role/KavachInspector2ReadOnly',
          },
        ],
        regions: ['ap-southeast-1', 'us-east-1'],
        resource_types: [...AWS_INSPECTOR_RESOURCE_TYPES],
        statuses: [...AWS_INSPECTOR_STATUSES],
        page_size: 100,
        default_environment: 'prod',
      },
      null,
      2,
    );
  }
  if (normalized === 'tenable') {
    return '{\n  "environment": "prod",\n  "asset_chunk_size": 1000,\n  "vuln_num_assets": 200\n}';
  }
  return '{\n  "total_pages": 2,\n  "page_size": 2,\n  "environment": "prod"\n}';
}

export interface MicrosoftDefenderPermissionsGuide {
  cloudScope: string;
  endpointScope: string;
  azureRbacRoles: readonly {
    role: string;
    scope: string;
    purpose: string;
  }[];
  entraApplicationPermissions: readonly {
    api: string;
    permission: string;
    type: string;
    adminConsentRequired: boolean;
    purpose: string;
  }[];
  azureCliSnippet: string;
}

export function buildMicrosoftDefenderPermissionsGuide(
  clientId?: string,
): MicrosoftDefenderPermissionsGuide {
  const appId = clientId?.trim() || '<ENTRA_APP_CLIENT_ID>';
  return {
    cloudScope: 'https://management.azure.com/.default',
    endpointScope: 'https://api.security.microsoft.com/.default',
    azureRbacRoles: [
      {
        role: 'Security Reader',
        scope: 'Management Group or target Azure Subscriptions',
        purpose:
          'Read Defender for Cloud vulnerability sub-assessments via Azure Resource Graph (microsoft.security/assessments/subassessments).',
      },
      {
        role: 'Reader',
        scope: 'Management Group or target Azure Subscriptions (optional for tags)',
        purpose:
          'List accessible subscriptions and join Azure resource tags and resource group metadata.',
      },
    ],
    entraApplicationPermissions: [
      {
        api: 'WindowsDefenderATP (Microsoft Defender for Endpoint)',
        permission: 'Vulnerability.Read.All',
        type: 'Application',
        adminConsentRequired: true,
        purpose:
          'Read device and software vulnerabilities (SoftwareVulnerabilitiesByMachine / machinesVulnerabilities).',
      },
      {
        api: 'WindowsDefenderATP (Microsoft Defender for Endpoint)',
        permission: 'Machine.Read.All',
        type: 'Application',
        adminConsentRequired: true,
        purpose: 'Read device identifiers, OS platform, and RBAC device group metadata.',
      },
    ],
    azureCliSnippet: [
      '# 1. Assign least-privilege read-only RBAC roles for Defender for Cloud (Azure Resource Graph)',
      `SP_OBJECT_ID=$(az ad sp show --id "${appId}" --query id -o tsv)`,
      'SUBSCRIPTION_ID="<AZURE_SUBSCRIPTION_ID>"',
      'az role assignment create --assignee-object-id "$SP_OBJECT_ID" --assignee-principal-type ServicePrincipal \\',
      '  --role "Security Reader" --scope "/subscriptions/$SUBSCRIPTION_ID"',
      'az role assignment create --assignee-object-id "$SP_OBJECT_ID" --assignee-principal-type ServicePrincipal \\',
      '  --role "Reader" --scope "/subscriptions/$SUBSCRIPTION_ID"',
      '',
      '# 2. In Microsoft Entra ID -> App registrations -> API permissions -> Add a permission:',
      '#    APIs my organization uses -> WindowsDefenderATP -> Application permissions:',
      '#    - Vulnerability.Read.All',
      '#    - Machine.Read.All',
      '#    Then click "Grant admin consent".',
    ].join('\n'),
  };
}

export function buildAwsInspectorIamPolicyJson(): string {
  return JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'KavachInspector2ReadOnly',
          Effect: 'Allow',
          Action: ['inspector2:ListFindings', 'inspector2:BatchGetAccountStatus'],
          Resource: '*',
        },
      ],
    },
    null,
    2,
  );
}

export function buildAwsInspectorTrustPolicyJson(
  externalId: string,
  kavachPrincipalArn?: string,
): string {
  const cleanedExternalId = externalId.trim() || '<YOUR_UNIQUE_EXTERNAL_ID>';
  const cleanedPrincipal = kavachPrincipalArn?.trim() || DEFAULT_KAVACH_AWS_PRINCIPAL_ARN;
  return JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowKavachReadOnlyAssumeRole',
          Effect: 'Allow',
          Principal: {
            AWS: cleanedPrincipal,
          },
          Action: 'sts:AssumeRole',
          Condition: {
            StringEquals: {
              'sts:ExternalId': cleanedExternalId,
            },
          },
        },
      ],
    },
    null,
    2,
  );
}

export function buildAwsInspectorEventBridgePatternJson(): string {
  return JSON.stringify(
    {
      source: ['aws.inspector2'],
      'detail-type': ['Inspector2 Finding'],
      detail: {
        status: [...AWS_INSPECTOR_STATUSES],
        resources: {
          type: [...AWS_INSPECTOR_RESOURCE_TYPES],
        },
      },
    },
    null,
    2,
  );
}

export function buildAwsInspectorWebhookUrl(
  apiBaseUrl: string,
  tenantId: string,
  connectorId?: string | null,
): string {
  const normalizedBase = apiBaseUrl.trim().replace(/\/+$/, '') || 'https://api.kavach.jyotirmoyb.com';
  const apiRoot = normalizedBase.endsWith('/api/v1') ? normalizedBase : `${normalizedBase}/api/v1`;
  const tid = tenantId.trim() || '<TENANT_ID>';
  const cid = connectorId?.trim() || '<CONNECTOR_ID>';
  return `${apiRoot}/webhooks/aws-inspector/${tid}/${cid}`;
}

export function generateSecureExternalId(): string {
  const bytes = new Uint8Array(18);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `kavach-ext-${hex}`;
}

export function canManageConnectors(role: Role): boolean {
  return role === 'admin';
}

export function formatScheduleLabel(schedule: ConnectorSchedule | string): string {
  const match = CONNECTOR_SCHEDULES.find((item) => item.value === schedule);
  return match ? match.label : schedule;
}

export function formatConnectorStatusLabel(status: ConnectorStatus): string {
  switch (status) {
    case 'active':
      return 'Active';
    case 'disabled':
      return 'Disabled';
    case 'error':
      return 'Error';
  }
}

export function formatSyncStatusLabel(status: SyncRunStatus): string {
  switch (status) {
    case 'completed':
      return 'Completed';
    case 'partial':
      return 'Partial (Resumable)';
    case 'running':
      return 'Running';
    case 'queued':
      return 'Queued';
    case 'failed':
      return 'Failed';
  }
}

export function parseConnectorConfigJson(
  rawJson: string,
): { config: Record<string, unknown> | null; error: string | null } {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    return { config: {}, error: null };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        config: null,
        error: 'Configuration must be a valid JSON object (e.g. {"asset_chunk_size": 1000}).',
      };
    }
    return { config: parsed as Record<string, unknown>, error: null };
  } catch {
    return { config: null, error: 'Configuration contains invalid JSON syntax.' };
  }
}

export interface ConnectorFormErrors {
  name?: string;
  owner_group_id?: string;
  api_token?: string;
  access_key?: string;
  secret_key?: string;
  external_id?: string;
  webhook_secret?: string;
  entra_tenant_id?: string;
  entra_client_id?: string;
  entra_client_secret?: string;
  configJson?: string;
}

function validateMicrosoftDefenderConfig(config: Record<string, unknown>): string | null {
  if (config.sources !== undefined) {
    if (!Array.isArray(config.sources) || config.sources.length === 0) {
      return 'Microsoft Defender "sources" must be a non-empty array containing defender_cloud and/or defender_endpoint.';
    }
    for (const src of config.sources) {
      const cleaned = String(src ?? '').trim().toLowerCase();
      if (!MICROSOFT_DEFENDER_SOURCES.includes(cleaned)) {
        return `Unsupported Microsoft Defender source "${cleaned}". Allowed: ${MICROSOFT_DEFENDER_SOURCES.join(', ')}.`;
      }
    }
  }

  if (config.subscription_ids !== undefined) {
    if (!Array.isArray(config.subscription_ids)) {
      return 'subscription_ids must be an array of Azure subscription UUIDs.';
    }
    for (const sub of config.subscription_ids) {
      const cleaned = String(sub ?? '').trim();
      if (cleaned && !UUID_REGEX.test(cleaned)) {
        return `Invalid Azure subscription UUID "${cleaned}" in subscription_ids.`;
      }
    }
  }

  if (config.security_api_base_url !== undefined) {
    const rawUrl = String(config.security_api_base_url).trim();
    if (rawUrl) {
      try {
        const parsed = new URL(rawUrl);
        if (
          parsed.protocol !== 'https:' ||
          !MICROSOFT_DEFENDER_SECURITY_HOSTS.includes(parsed.hostname.toLowerCase())
        ) {
          return `security_api_base_url must use https:// with an allowlisted Microsoft Defender host (${MICROSOFT_DEFENDER_SECURITY_HOSTS.join(', ')}).`;
        }
      } catch {
        return 'security_api_base_url must be a valid https:// URL.';
      }
    }
  }

  if (config.endpoint_api_mode !== undefined) {
    const mode = String(config.endpoint_api_mode).trim().toLowerCase();
    if (!MICROSOFT_DEFENDER_ENDPOINT_MODES.includes(mode)) {
      return `Unsupported endpoint_api_mode "${mode}". Allowed: ${MICROSOFT_DEFENDER_ENDPOINT_MODES.join(', ')}.`;
    }
  }

  if (config.arg_page_size !== undefined) {
    const num = Number(config.arg_page_size);
    if (!Number.isInteger(num) || num < 1 || num > 1000) {
      return 'arg_page_size must be an integer between 1 and 1000.';
    }
  }

  return null;
}

function validateAwsInspectorConfig(config: Record<string, unknown>): string | null {
  for (const key of Object.keys(config)) {
    if (FORBIDDEN_AWS_KEYS.has(key.trim().toLowerCase())) {
      return `Long-lived AWS IAM user keys (${key}) are forbidden. Configure cross-account role_arn values instead.`;
    }
  }

  const rawAccounts = config.accounts;
  if (!Array.isArray(rawAccounts) || rawAccounts.length === 0) {
    return 'AWS Inspector2 config requires a non-empty "accounts" array with account_id and role_arn.';
  }

  const topRegions: string[] = [];
  if (Array.isArray(config.regions)) {
    for (const reg of config.regions) {
      const cleaned = String(reg ?? '').trim().toLowerCase();
      if (!cleaned) continue;
      if (!AWS_REGION_REGEX.test(cleaned)) {
        return `Invalid AWS region "${cleaned}" in regions list.`;
      }
      topRegions.push(cleaned);
    }
  }

  for (let i = 0; i < rawAccounts.length; i += 1) {
    const entry = rawAccounts[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return `accounts[${i}] must be an object with account_id and role_arn.`;
    }
    const rec = entry as Record<string, unknown>;
    const accountId = String(rec.account_id ?? '').trim();
    const roleArn = String(rec.role_arn ?? '').trim();
    if (!AWS_ACCOUNT_ID_REGEX.test(accountId)) {
      return `accounts[${i}].account_id must be a 12-digit AWS account ID.`;
    }
    const arnMatch = AWS_ROLE_ARN_REGEX.exec(roleArn);
    if (!arnMatch) {
      return `accounts[${i}].role_arn must be a valid IAM role ARN (arn:aws:iam::<account>:role/<name>).`;
    }
    if (arnMatch[1] !== accountId) {
      return `accounts[${i}].role_arn account (${arnMatch[1]}) does not match account_id (${accountId}).`;
    }
    const entryRegions: string[] = [];
    if (Array.isArray(rec.regions) && rec.regions.length > 0) {
      for (const reg of rec.regions) {
        const cleaned = String(reg ?? '').trim().toLowerCase();
        if (!cleaned) continue;
        if (!AWS_REGION_REGEX.test(cleaned)) {
          return `Invalid AWS region "${cleaned}" in accounts[${i}].regions.`;
        }
        entryRegions.push(cleaned);
      }
    }
    if (entryRegions.length === 0 && topRegions.length === 0) {
      return `Account ${accountId} must have at least one AWS region (set top-level "regions" or accounts[${i}].regions).`;
    }
  }

  if (config.resource_types !== undefined) {
    if (!Array.isArray(config.resource_types) || config.resource_types.length === 0) {
      return 'resource_types must be a non-empty array.';
    }
    for (const rt of config.resource_types) {
      const normalizedRt = String(rt ?? '').trim().toUpperCase();
      if (!AWS_INSPECTOR_RESOURCE_TYPES.includes(normalizedRt)) {
        return `Unsupported resource_type "${normalizedRt}". Allowed: ${AWS_INSPECTOR_RESOURCE_TYPES.join(', ')}.`;
      }
    }
  }

  if (config.statuses !== undefined) {
    if (!Array.isArray(config.statuses) || config.statuses.length === 0) {
      return 'statuses must be a non-empty array.';
    }
    for (const st of config.statuses) {
      const normalizedSt = String(st ?? '').trim().toUpperCase();
      if (!AWS_INSPECTOR_STATUSES.includes(normalizedSt)) {
        return `Unsupported status "${normalizedSt}". Allowed: ${AWS_INSPECTOR_STATUSES.join(', ')}.`;
      }
    }
  }

  return null;
}

export function validateConnectorForm(
  values: ConnectorFormValues,
  existingConnectors: readonly ConnectorRecord[],
  editingConnectorId: string | null,
): ConnectorFormErrors {
  const errors: ConnectorFormErrors = {};
  const trimmedName = values.name.trim();
  const normalizedType = values.type.trim().toLowerCase();

  if (trimmedName.length < 2) {
    errors.name = 'Connector name must be at least 2 characters.';
  } else if (trimmedName.length > 120) {
    errors.name = 'Connector name must be 120 characters or fewer.';
  } else {
    const duplicate = existingConnectors.find(
      (item) =>
        item.id !== editingConnectorId &&
        item.name.trim().toLowerCase() === trimmedName.toLowerCase(),
    );
    if (duplicate) {
      errors.name = 'A connector with this name already exists in your tenant.';
    }
  }

  if (!values.owner_group_id.trim()) {
    errors.owner_group_id = 'Select an owning group for domain/group visibility scoping.';
  }

  if (normalizedType === 'microsoft_defender') {
    const entraTenant = values.entra_tenant_id.trim();
    const entraClient = values.entra_client_id.trim();
    const entraSecret = values.entra_client_secret.trim();
    const anyProvided = Boolean(entraTenant || entraClient || entraSecret);

    if (!editingConnectorId || anyProvided) {
      if (!entraTenant) {
        errors.entra_tenant_id = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Tenant (Directory) ID is required.';
      } else if (!UUID_REGEX.test(entraTenant)) {
        errors.entra_tenant_id = 'Entra Tenant ID must be a valid UUID.';
      }

      if (!entraClient) {
        errors.entra_client_id = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Application (Client) ID is required.';
      } else if (!UUID_REGEX.test(entraClient)) {
        errors.entra_client_id = 'Entra Client ID must be a valid UUID.';
      }

      if (!entraSecret) {
        errors.entra_client_secret = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Client Secret is required.';
      }
    }
  } else if (normalizedType === 'aws_inspector') {
    const extId = values.external_id.trim();
    const webhookSecret = values.webhook_secret.trim();
    if (!editingConnectorId) {
      if (!extId) {
        errors.external_id = 'ExternalId is required for cross-account IAM AssumeRole protection.';
      } else if (!AWS_EXTERNAL_ID_REGEX.test(extId)) {
        errors.external_id =
          'ExternalId must be 16-1224 characters using alphanumeric or +=,.@:/-_ characters.';
      }
    } else if (extId && !AWS_EXTERNAL_ID_REGEX.test(extId)) {
      errors.external_id =
        'ExternalId must be 16-1224 characters using alphanumeric or +=,.@:/-_ characters.';
    } else if (!extId && webhookSecret) {
      errors.external_id =
        'Re-enter ExternalId together when rotating or adding a webhook secret (credentials replace as a bundle).';
    }

    if (webhookSecret && webhookSecret.length < 24) {
      errors.webhook_secret = 'EventBridge webhook secret must be at least 24 characters.';
    }
  } else if (normalizedType === 'tenable') {
    const accessKey = values.access_key.trim();
    const secretKey = values.secret_key.trim();
    if (!editingConnectorId) {
      if (!accessKey) {
        errors.access_key = 'Tenable Access Key is required.';
      }
      if (!secretKey) {
        errors.secret_key = 'Tenable Secret Key is required.';
      }
    } else if ((accessKey && !secretKey) || (!accessKey && secretKey)) {
      if (!accessKey) {
        errors.access_key = 'Provide both Access Key and Secret Key together when rotating keys.';
      }
      if (!secretKey) {
        errors.secret_key = 'Provide both Access Key and Secret Key together when rotating keys.';
      }
    }
  } else {
    const trimmedToken = values.api_token.trim();
    if (!editingConnectorId && !trimmedToken) {
      errors.api_token = 'A read-only API token is required when creating a connector.';
    } else if (trimmedToken.toLowerCase().startsWith('write_')) {
      errors.api_token = 'Write-scoped credentials are not allowed. Use a read-only token.';
    }
  }

  const parsedCfg = parseConnectorConfigJson(values.configJson);
  if (parsedCfg.error) {
    errors.configJson = parsedCfg.error;
  } else if (normalizedType === 'microsoft_defender' && parsedCfg.config) {
    const defErr = validateMicrosoftDefenderConfig(parsedCfg.config);
    if (defErr) {
      errors.configJson = defErr;
    }
  } else if (normalizedType === 'aws_inspector' && parsedCfg.config) {
    const awsErr = validateAwsInspectorConfig(parsedCfg.config);
    if (awsErr) {
      errors.configJson = awsErr;
    }
  } else if (normalizedType === 'tenable' && parsedCfg.config && parsedCfg.config.base_url) {
    const rawBaseUrl = String(parsedCfg.config.base_url).trim();
    try {
      const parsedUrl = new URL(rawBaseUrl);
      if (
        parsedUrl.protocol !== 'https:' ||
        !TENABLE_ALLOWED_HOSTS.includes(parsedUrl.hostname.toLowerCase())
      ) {
        errors.configJson = `Tenable base_url must use https:// with an allowlisted host (${TENABLE_ALLOWED_HOSTS.join(', ')}).`;
      }
    } catch {
      errors.configJson = 'Tenable base_url must be a valid https:// URL.';
    }
  }

  return errors;
}

export function buildConnectorMutationPayload(
  values: ConnectorFormValues,
  isEditing: boolean,
): {
  type?: string;
  name: string;
  owner_group_id: string;
  schedule: ConnectorSchedule;
  config: Record<string, unknown>;
  credentials?: Record<string, string>;
} {
  const { config } = parseConnectorConfigJson(values.configJson);
  const normalizedType = values.type.trim().toLowerCase();

  const base: {
    type?: string;
    name: string;
    owner_group_id: string;
    schedule: ConnectorSchedule;
    config: Record<string, unknown>;
    credentials?: Record<string, string>;
  } = {
    name: values.name.trim(),
    owner_group_id: values.owner_group_id.trim(),
    schedule: values.schedule,
    config: config ?? {},
  };

  if (!isEditing) {
    base.type = normalizedType;
  }

  // Credentials are strictly write-only: omit on edit when left blank so existing encrypted secrets remain intact.
  if (normalizedType === 'microsoft_defender') {
    const entraTenant = values.entra_tenant_id.trim();
    const entraClient = values.entra_client_id.trim();
    const entraSecret = values.entra_client_secret.trim();
    if (entraTenant && entraClient && entraSecret) {
      base.credentials = {
        tenant_id: entraTenant,
        client_id: entraClient,
        client_secret: entraSecret,
      };
    }
  } else if (normalizedType === 'aws_inspector') {
    const extId = values.external_id.trim();
    const webhookSecret = values.webhook_secret.trim();
    if (extId) {
      base.credentials = webhookSecret
        ? { external_id: extId, webhook_secret: webhookSecret }
        : { external_id: extId };
    }
  } else if (normalizedType === 'tenable') {
    const accessKey = values.access_key.trim();
    const secretKey = values.secret_key.trim();
    if (accessKey && secretKey) {
      base.credentials = { access_key: accessKey, secret_key: secretKey };
    }
  } else {
    const trimmedToken = values.api_token.trim();
    if (trimmedToken) {
      base.credentials = { api_token: trimmedToken };
    }
  }

  return base;
}
