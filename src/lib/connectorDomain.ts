import type {
  AssetEnvironment,
  AssetType,
  ConnectorAlertType,
  ConnectorDescriptor,
  ConnectorFormValues,
  ConnectorRecord,
  ConnectorSchedule,
  ConnectorStatus,
  GenericAuthType,
  GenericConnectorMode,
  GenericMappingPreviewFinding,
  GenericMappingPreviewResponse,
  GenericPaginationStyle,
  Role,
  Severity,
  SyncRunStatus,
} from '../types/api';

export const CONNECTOR_SCHEDULES: readonly { value: ConnectorSchedule; label: string }[] = [
  { value: 'manual', label: 'Manual only' },
  { value: 'every_15m', label: 'Every 15 minutes' },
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

export interface CrowdStrikeCloudOption {
  id: 'us-1' | 'us-2' | 'eu-1' | 'us-gov-1';
  label: string;
  baseUrl: string;
  host: string;
}

export const CROWDSTRIKE_FALCON_CLOUDS: readonly CrowdStrikeCloudOption[] = [
  {
    id: 'us-1',
    label: 'US-1 (https://api.crowdstrike.com)',
    baseUrl: 'https://api.crowdstrike.com',
    host: 'api.crowdstrike.com',
  },
  {
    id: 'us-2',
    label: 'US-2 (https://api.us-2.crowdstrike.com)',
    baseUrl: 'https://api.us-2.crowdstrike.com',
    host: 'api.us-2.crowdstrike.com',
  },
  {
    id: 'eu-1',
    label: 'EU-1 (https://api.eu-1.crowdstrike.com)',
    baseUrl: 'https://api.eu-1.crowdstrike.com',
    host: 'api.eu-1.crowdstrike.com',
  },
  {
    id: 'us-gov-1',
    label: 'US-GovCloud (https://api.laggar.gcw.crowdstrike.com)',
    baseUrl: 'https://api.laggar.gcw.crowdstrike.com',
    host: 'api.laggar.gcw.crowdstrike.com',
  },
];

export const CROWDSTRIKE_FALCON_ALLOWED_HOSTS: readonly string[] = CROWDSTRIKE_FALCON_CLOUDS.map(
  (item) => item.host,
);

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

export const GENERIC_MODES: readonly { value: GenericConnectorMode; label: string; summary: string }[] = [
  {
    value: 'rest_pull',
    label: 'REST Pull (API)',
    summary: 'Poll an allowlisted HTTPS REST endpoint with auth, pagination, and safe JSONPath mapping.',
  },
  {
    value: 'webhook',
    label: 'Signed Webhook Receiver',
    summary: 'Receive HMAC-SHA256 signed JSON findings pushed to your tenant webhook endpoint.',
  },
  {
    value: 'file_fetch',
    label: 'Scheduled CSV / JSON File Fetch',
    summary: 'Periodically download and normalize a CSV or JSON export from an allowlisted HTTPS URL.',
  },
];

export const GENERIC_AUTH_TYPES: readonly { value: GenericAuthType; label: string }[] = [
  { value: 'api_key_header', label: 'API Key Header' },
  { value: 'bearer', label: 'Bearer Token' },
  { value: 'basic', label: 'HTTP Basic Auth' },
  { value: 'oauth_client_credentials', label: 'OAuth 2.0 Client Credentials' },
  { value: 'none', label: 'None (Public File Fetch only)' },
];

export const GENERIC_PAGINATION_STYLES: readonly { value: GenericPaginationStyle; label: string }[] = [
  { value: 'none', label: 'None (Single Response)' },
  { value: 'cursor', label: 'Cursor Token (JSONPath)' },
  { value: 'page_number', label: 'Page Number (?page=1)' },
  { value: 'offset', label: 'Offset / Limit (?offset=0)' },
  { value: 'next_url', label: 'Next URL (JSONPath)' },
  { value: 'link_header', label: 'RFC 5988 Link Header (rel="next")' },
];

export const GENERIC_CANONICAL_FIELDS: readonly {
  key: string;
  label: string;
  required?: boolean;
  placeholder: string;
}[] = [
  { key: 'source_finding_id', label: 'Source Finding ID *', required: true, placeholder: '$.id' },
  { key: 'title', label: 'Finding Title *', required: true, placeholder: '$.title' },
  { key: 'severity', label: 'Severity', placeholder: '$.severity' },
  { key: 'status', label: 'Status / State', placeholder: '$.status' },
  { key: 'cve_id', label: 'CVE ID', placeholder: '$.cve' },
  { key: 'cvss_score', label: 'CVSS Score', placeholder: '$.cvss' },
  { key: 'asset_name', label: 'Asset Name *', placeholder: '$.asset.name' },
  { key: 'hostname', label: 'Hostname', placeholder: '$.asset.hostname' },
  { key: 'fqdn', label: 'FQDN', placeholder: '$.asset.fqdn' },
  { key: 'ip_address', label: 'IP Address', placeholder: '$.asset.ip' },
  { key: 'description', label: 'Description', placeholder: '$.description' },
  { key: 'remediation', label: 'Remediation / Fix', placeholder: '$.solution' },
  { key: 'location', label: 'Location / Package', placeholder: '$.location' },
  { key: 'port', label: 'Port', placeholder: '$.port' },
  { key: 'protocol', label: 'Protocol', placeholder: '$.protocol' },
];

export const GENERIC_SAMPLE_JSON_PAYLOAD = JSON.stringify(
  {
    items: [
      {
        id: 'GEN-1001',
        title: 'OpenSSL TLS Certificate Verification Bypass',
        severity: 'high',
        status: 'open',
        cve: 'CVE-2024-3094',
        cvss: 8.6,
        asset: {
          name: 'api-edge-01',
          hostname: 'api-edge-01.prod.example.com',
          ip: '10.24.8.21',
        },
        solution: 'Upgrade openssl to 3.0.14 or later.',
      },
      {
        id: 'GEN-1002',
        title: 'Outdated nginx Worker Module',
        severity: 'medium',
        status: 'fixed',
        cve: 'CVE-2024-24989',
        cvss: 5.9,
        asset: {
          name: 'api-edge-02',
          hostname: 'api-edge-02.prod.example.com',
          ip: '10.24.8.22',
        },
        solution: 'Upgrade nginx to 1.25.4+.',
      },
    ],
    meta: { next_cursor: null },
  },
  null,
  2,
);

export const GENERIC_SAMPLE_CSV_PAYLOAD = [
  'finding_id,title,severity,status,cve,cvss,host,ip,fix',
  'CSV-2001,OpenSSH Weak KEX Algorithm,medium,open,CVE-2023-48795,5.9,bastion-01,10.20.1.5,Disable chacha20-poly1305 fallback',
  'CSV-2002,PostgreSQL SCRAM Auth Hardening,high,fixed,CVE-2024-0985,8.0,db-primary-01,10.20.2.9,Upgrade PostgreSQL to 16.2',
].join('\n');

const GENERIC_BLOCKED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.svc',
  '.cluster.local',
];
const GENERIC_HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const GENERIC_IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const GENERIC_HEADER_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const GENERIC_FORBIDDEN_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'upgrade',
  'cookie',
  'proxy-authorization',
  'x-forwarded-for',
  'x-forwarded-host',
]);
const SAFE_JSONPATH_DANGEROUS_TOKENS = [
  '?(',
  '..',
  '@',
  '(',
  ')',
  ';',
  '`',
  '${',
  '{{',
  '}}',
  '\\',
  '__',
];
const SAFE_JSONPATH_FORBIDDEN_KEYS = new Set([
  '__proto__',
  'prototype',
  'constructor',
  '__class__',
  '__globals__',
  '__builtins__',
  '__subclasses__',
  '__dict__',
  '__mro__',
]);

export function validateSafeJsonPathClient(expression: string): string | null {
  const expr = expression.trim();
  if (!expr) {
    return 'JSONPath expression cannot be empty.';
  }
  if (expr.length > 256) {
    return 'JSONPath expression exceeds 256 characters.';
  }
  if (/[\x00-\x1f\x7f]/.test(expr)) {
    return 'JSONPath expression contains control characters.';
  }
  for (const token of SAFE_JSONPATH_DANGEROUS_TOKENS) {
    if (expr.includes(token)) {
      return `Unsafe JSONPath construct "${token}" is not permitted.`;
    }
  }
  if (!expr.startsWith('$')) {
    return 'JSONPath expression must start with "$".';
  }
  let pos = 1;
  let segments = 0;
  let wildcards = 0;
  while (pos < expr.length) {
    segments += 1;
    if (segments > 16) {
      return 'JSONPath expression exceeds maximum depth of 16 segments.';
    }
    const ch = expr[pos];
    if (ch === '.') {
      pos += 1;
      const start = pos;
      while (pos < expr.length && /[A-Za-z0-9_-]/.test(expr[pos]!)) {
        pos += 1;
      }
      if (pos === start) {
        return `Expected property name after '.' at position ${start}.`;
      }
      const key = expr.slice(start, pos);
      if (key.includes('__') || SAFE_JSONPATH_FORBIDDEN_KEYS.has(key.toLowerCase())) {
        return `Property "${key}" is blocked in safe JSONPath expressions.`;
      }
    } else if (ch === '[') {
      pos += 1;
      if (pos >= expr.length) {
        return 'Unclosed "[" in JSONPath expression.';
      }
      if (expr[pos] === '*') {
        if (expr[pos + 1] !== ']') {
          return 'Wildcard must be written as "[*]".';
        }
        wildcards += 1;
        if (wildcards > 2) {
          return 'At most 2 "[*]" wildcards are permitted per expression.';
        }
        pos += 2;
      } else if (expr[pos] === "'" || expr[pos] === '"') {
        const quote = expr[pos];
        pos += 1;
        const start = pos;
        while (pos < expr.length && expr[pos] !== quote) {
          pos += 1;
        }
        if (pos >= expr.length || expr[pos + 1] !== ']') {
          return 'Unclosed quoted bracket key in JSONPath expression.';
        }
        const key = expr.slice(start, pos);
        if (!key || key.includes('__') || SAFE_JSONPATH_FORBIDDEN_KEYS.has(key.toLowerCase())) {
          return `Bracket key "${key}" is invalid or blocked.`;
        }
        pos += 2;
      } else {
        const start = pos;
        while (pos < expr.length && /\d/.test(expr[pos]!)) {
          pos += 1;
        }
        if (pos === start || expr[pos] !== ']') {
          return 'Bracket index must be a non-negative integer, quoted key, or "*".';
        }
        pos += 1;
      }
    } else {
      return `Unexpected character "${ch}" at position ${pos} in JSONPath expression.`;
    }
  }
  return null;
}

export function validateGenericAllowedHostClient(rawHost: string): string | null {
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return 'Host cannot be empty.';
  if (/[*/:@\s]/.test(host)) {
    return `Host "${rawHost}" cannot include wildcards, schemes, ports, or paths.`;
  }
  if (host === 'localhost' || GENERIC_BLOCKED_HOST_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return `Internal or loopback host "${host}" is blocked.`;
  }
  if (GENERIC_IPV4_RE.test(host) || host.includes(':')) {
    return `Direct IP address "${host}" is blocked; specify a public DNS hostname.`;
  }
  if (!GENERIC_HOSTNAME_RE.test(host)) {
    return `Host "${host}" is not a valid public DNS hostname.`;
  }
  return null;
}

export function buildGenericWebhookUrl(
  apiBaseUrl: string,
  tenantId: string,
  connectorId?: string | null,
): string {
  const normalizedBase = apiBaseUrl.trim().replace(/\/+$/, '') || 'https://api.kavach.jyotirmoyb.com';
  const apiRoot = normalizedBase.endsWith('/api/v1') ? normalizedBase : `${normalizedBase}/api/v1`;
  const tid = tenantId.trim() || '<TENANT_ID>';
  const cid = connectorId?.trim() || '<CONNECTOR_ID>';
  return `${apiRoot}/webhooks/generic/${tid}/${cid}`;
}

export const DEFAULT_CONNECTOR_DESCRIPTORS: readonly ConnectorDescriptor[] = [
  {
    type: 'generic',
    display_name: 'Generic Connector (REST / Webhook / File)',
    description:
      'Integrate any vulnerability tool without new code using allowlisted REST pull, signed HMAC webhooks, or scheduled CSV/JSON file fetches with safe JSONPath field mapping.',
    allowed_hosts: ['<configured per connector>'],
    required_credential_fields: [
      'api_key | bearer_token | basic_username+basic_password | oauth_client_id+oauth_client_secret | webhook_secret',
    ],
    optional_config_fields: [
      'mode',
      'allowed_hosts',
      'base_url',
      'endpoint_path',
      'file_url',
      'file_format',
      'csv_delimiter',
      'auth',
      'pagination',
      'mapping',
    ],
    read_only_guidance:
      'Use dedicated read-only API tokens or a strong 24+ character webhook HMAC secret. Explicitly allowlist public vendor hostnames only (private/internal hosts are blocked).',
    implemented: true,
  },
  {
    type: 'crowdstrike_falcon',
    display_name: 'CrowdStrike Falcon (Spotlight)',
    description:
      'Reads endpoint vulnerability findings from CrowdStrike Falcon Spotlight via OAuth2 client credentials. Falcon sensors act as the endpoint agent; Kavach only reads results via API.',
    allowed_hosts: [...CROWDSTRIKE_FALCON_ALLOWED_HOSTS],
    required_credential_fields: ['client_id', 'client_secret'],
    optional_config_fields: [
      'cloud',
      'base_url',
      'page_size',
      'updated_since',
      'fql_filter',
      'default_environment',
    ],
    read_only_guidance:
      'Create a Falcon API client with ONLY "Spotlight vulnerabilities (Vulnerabilities): Read" (and optionally "Hosts: Read" if used), with zero write scopes. Falcon sensors are the endpoint agent; Kavach only reads results via API.',
    implemented: true,
  },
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

export function resolveCrowdStrikeCloudOption(
  cloudOrBaseUrl?: string | null,
): CrowdStrikeCloudOption {
  const cleaned = (cloudOrBaseUrl ?? '').trim().toLowerCase().replace(/\/+$/, '');
  const match = CROWDSTRIKE_FALCON_CLOUDS.find(
    (item) => item.id === cleaned || item.baseUrl === cleaned || item.host === cleaned,
  );
  return match ?? CROWDSTRIKE_FALCON_CLOUDS[0]!;
}

export function defaultConfigJsonForType(connectorType: string): string {
  const normalized = connectorType.trim().toLowerCase();
  if (normalized === 'generic') {
    return JSON.stringify(
      {
        mode: 'rest_pull',
        allowed_hosts: ['api.scanner.example.com'],
        base_url: 'https://api.scanner.example.com',
        endpoint_path: '/v2/findings',
        auth: {
          type: 'api_key_header',
          header_name: 'X-API-Key',
        },
        pagination: {
          style: 'cursor',
          cursor_param: 'cursor',
          cursor_path: '$.meta.next_cursor',
          page_size_param: 'limit',
          page_size: 100,
        },
        mapping: {
          records_path: '$.items[*]',
          field_mapping: {
            source_finding_id: '$.id',
            title: '$.title',
            severity: '$.severity',
            status: '$.status',
            cve_id: '$.cve',
            cvss_score: '$.cvss',
            asset_name: '$.asset.name',
            hostname: '$.asset.hostname',
            ip_address: '$.asset.ip',
            remediation: '$.solution',
          },
          default_environment: 'prod',
          default_asset_type: 'host',
        },
      },
      null,
      2,
    );
  }
  if (normalized === 'crowdstrike_falcon') {
    return JSON.stringify(
      {
        cloud: 'us-1',
        base_url: 'https://api.crowdstrike.com',
        page_size: 400,
        default_environment: 'prod',
      },
      null,
      2,
    );
  }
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

export interface CrowdStrikeFalconSetupGuide {
  architectureNote: string;
  statusSemanticsNote: string;
  clouds: readonly CrowdStrikeCloudOption[];
  scopes: readonly {
    scope: string;
    permission: 'Read';
    writeAllowed: false;
    required: boolean;
    purpose: string;
  }[];
}

export function buildCrowdStrikeFalconSetupGuide(): CrowdStrikeFalconSetupGuide {
  return {
    architectureNote:
      'Falcon sensors deployed on your hosts act as the endpoint agent. Kavach never installs an agent and only reads Spotlight vulnerability results via the CrowdStrike API.',
    statusSemanticsNote:
      'Spotlight "closed" findings are marked fixed in Kavach. Spotlight "expired" findings (host offline / stopped reporting for 45+ days) are marked stale/unknown and NEVER treated as fixed.',
    clouds: CROWDSTRIKE_FALCON_CLOUDS,
    scopes: [
      {
        scope: 'Vulnerabilities (Spotlight vulnerabilities)',
        permission: 'Read',
        writeAllowed: false,
        required: true,
        purpose:
          'Read combined vulnerability findings, CVE/ExPRT intelligence, affected apps, and host metadata.',
      },
      {
        scope: 'Hosts',
        permission: 'Read',
        writeAllowed: false,
        required: false,
        purpose: 'Optional read-only scope if host inventory lookups are used; no write scopes.',
      },
    ],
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

export function formatConnectorAlertTypeLabel(alertType: ConnectorAlertType | string): string {
  if (alertType === 'stuck_run') {
    return 'Stuck sync reaped';
  }
  return 'Repeated sync failures';
}

export function computeSchedulerBackoffMinutes(
  consecutiveFailures: number,
  baseMinutes = 15,
  maxHours = 24,
): number {
  if (consecutiveFailures <= 0) return 0;
  const exp = Math.min(consecutiveFailures - 1, 16);
  const raw = baseMinutes * 2 ** exp;
  return Math.min(raw, Math.max(baseMinutes, maxHours * 60));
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
  falcon_cloud?: string;
  falcon_client_id?: string;
  falcon_client_secret?: string;
  generic_api_key?: string;
  generic_bearer_token?: string;
  generic_basic_username?: string;
  generic_basic_password?: string;
  generic_oauth_client_id?: string;
  generic_oauth_client_secret?: string;
  generic_webhook_secret?: string;
  configJson?: string;
}

export function validateGenericConnectorConfigClient(config: Record<string, unknown>): string | null {
  const mode = String(config.mode ?? 'rest_pull').trim().toLowerCase();
  if (!['rest_pull', 'webhook', 'file_fetch'].includes(mode)) {
    return `Unsupported generic connector mode "${mode}". Allowed: rest_pull, webhook, file_fetch.`;
  }

  const mapping = config.mapping;
  if (!mapping || typeof mapping !== 'object' || Array.isArray(mapping)) {
    return 'Generic connector requires a "mapping" object with records_path and field_mapping.';
  }
  const mapObj = mapping as Record<string, unknown>;
  const recordsPath = String(mapObj.records_path ?? '$').trim() || '$';
  const recErr = validateSafeJsonPathClient(recordsPath);
  if (recErr) {
    return `Invalid mapping.records_path: ${recErr}`;
  }
  const fieldMapping = mapObj.field_mapping;
  if (!fieldMapping || typeof fieldMapping !== 'object' || Array.isArray(fieldMapping)) {
    return 'mapping.field_mapping must be an object mapping canonical fields to safe JSONPath expressions.';
  }
  const fm = fieldMapping as Record<string, unknown>;
  if (!String(fm.source_finding_id ?? '').trim()) {
    return 'mapping.field_mapping must define "source_finding_id".';
  }
  if (!String(fm.title ?? '').trim()) {
    return 'mapping.field_mapping must define "title".';
  }
  if (
    !String(fm.asset_name ?? '').trim() &&
    !String(fm.hostname ?? '').trim() &&
    !String(fm.fqdn ?? '').trim() &&
    !String(fm.ip_address ?? '').trim()
  ) {
    return 'mapping.field_mapping must define at least one asset field (asset_name, hostname, fqdn, or ip_address).';
  }
  for (const [field, expr] of Object.entries(fm)) {
    if (expr === null || expr === undefined || String(expr).trim() === '') continue;
    const exprErr = validateSafeJsonPathClient(String(expr));
    if (exprErr) {
      return `Invalid JSONPath for mapping.field_mapping.${field}: ${exprErr}`;
    }
  }

  const allowedHosts: string[] = [];
  if (mode === 'rest_pull' || mode === 'file_fetch') {
    if (!Array.isArray(config.allowed_hosts) || config.allowed_hosts.length === 0) {
      return 'Generic connector requires a non-empty "allowed_hosts" list of public vendor hostnames.';
    }
    for (const raw of config.allowed_hosts) {
      const hostErr = validateGenericAllowedHostClient(String(raw ?? ''));
      if (hostErr) {
        return hostErr;
      }
      allowedHosts.push(String(raw).trim().toLowerCase().replace(/\.+$/, ''));
    }
  }

  const authObj =
    config.auth && typeof config.auth === 'object' && !Array.isArray(config.auth)
      ? (config.auth as Record<string, unknown>)
      : {};
  const authType = String(authObj.type ?? (mode === 'webhook' ? 'none' : 'bearer'))
    .trim()
    .toLowerCase();
  if (!['none', 'api_key_header', 'bearer', 'basic', 'oauth_client_credentials'].includes(authType)) {
    return `Unsupported auth type "${authType}".`;
  }

  if (mode === 'rest_pull') {
    if (authType === 'none') {
      return 'REST pull mode requires an auth type (api_key_header, bearer, basic, or oauth_client_credentials).';
    }
    const rawBase = String(config.base_url ?? '').trim();
    if (!rawBase) {
      return 'REST pull mode requires "base_url".';
    }
    try {
      const parsed = new URL(rawBase);
      if (parsed.protocol !== 'https:') {
        return 'base_url must use https://.';
      }
      if (!allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return `base_url host "${parsed.hostname}" must appear in allowed_hosts.`;
      }
    } catch {
      return 'base_url must be a valid https:// URL.';
    }
    const endpointPath = String(config.endpoint_path ?? '/').trim();
    if (!endpointPath.startsWith('/') || endpointPath.includes('://')) {
      return 'endpoint_path must be a relative path starting with "/".';
    }
    const pagObj =
      config.pagination && typeof config.pagination === 'object' && !Array.isArray(config.pagination)
        ? (config.pagination as Record<string, unknown>)
        : {};
    const pagStyle = String(pagObj.style ?? 'none').trim().toLowerCase();
    if (!['none', 'cursor', 'page_number', 'offset', 'next_url', 'link_header'].includes(pagStyle)) {
      return `Unsupported pagination style "${pagStyle}".`;
    }
    if (pagStyle === 'cursor') {
      const cp = String(pagObj.cursor_path ?? '').trim();
      const err = validateSafeJsonPathClient(cp);
      if (err) return `Invalid pagination.cursor_path: ${err}`;
    }
    if (pagStyle === 'next_url') {
      const np = String(pagObj.next_url_path ?? '').trim();
      const err = validateSafeJsonPathClient(np);
      if (err) return `Invalid pagination.next_url_path: ${err}`;
    }
  } else if (mode === 'file_fetch') {
    const rawFile = String(config.file_url ?? '').trim();
    if (!rawFile) {
      return 'File fetch mode requires "file_url".';
    }
    try {
      const parsed = new URL(rawFile);
      if (parsed.protocol !== 'https:') {
        return 'file_url must use https://.';
      }
      if (!allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return `file_url host "${parsed.hostname}" must appear in allowed_hosts.`;
      }
    } catch {
      return 'file_url must be a valid https:// URL.';
    }
    const fileFmt = String(config.file_format ?? 'json').trim().toLowerCase();
    if (fileFmt !== 'json' && fileFmt !== 'csv') {
      return 'file_format must be "json" or "csv".';
    }
  }

  if (authType === 'api_key_header') {
    const headerName = String(authObj.header_name ?? 'X-API-Key').trim();
    if (!GENERIC_HEADER_RE.test(headerName) || GENERIC_FORBIDDEN_HEADERS.has(headerName.toLowerCase())) {
      return `API key header "${headerName}" is invalid or restricted.`;
    }
  } else if (authType === 'oauth_client_credentials') {
    const tokenUrl = String(authObj.token_url ?? '').trim();
    if (!tokenUrl) {
      return 'OAuth client credentials auth requires auth.token_url.';
    }
    try {
      const parsed = new URL(tokenUrl);
      if (parsed.protocol !== 'https:' || !allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return 'auth.token_url must use https:// and match a host in allowed_hosts.';
      }
    } catch {
      return 'auth.token_url must be a valid https:// URL.';
    }
  }

  return null;
}

function evalSafeJsonPathDemo(doc: unknown, expression: string): unknown[] {
  const err = validateSafeJsonPathClient(expression);
  if (err) {
    throw new Error(err);
  }
  const expr = expression.trim();
  let current: unknown[] = [doc];
  let pos = 1;
  while (pos < expr.length) {
    const ch = expr[pos];
    if (ch === '.') {
      pos += 1;
      const start = pos;
      while (pos < expr.length && /[A-Za-z0-9_-]/.test(expr[pos]!)) pos += 1;
      const key = expr.slice(start, pos);
      const next: unknown[] = [];
      for (const node of current) {
        if (node && typeof node === 'object' && !Array.isArray(node) && Object.prototype.hasOwnProperty.call(node, key)) {
          next.push((node as Record<string, unknown>)[key]);
        }
      }
      current = next;
    } else if (ch === '[') {
      pos += 1;
      if (expr[pos] === '*') {
        const next: unknown[] = [];
        for (const node of current) {
          if (Array.isArray(node)) next.push(...node);
        }
        current = next;
        pos += 2;
      } else if (expr[pos] === "'" || expr[pos] === '"') {
        const quote = expr[pos];
        pos += 1;
        const start = pos;
        while (pos < expr.length && expr[pos] !== quote) pos += 1;
        const key = expr.slice(start, pos);
        pos += 2;
        const next: unknown[] = [];
        for (const node of current) {
          if (node && typeof node === 'object' && !Array.isArray(node) && Object.prototype.hasOwnProperty.call(node, key)) {
            next.push((node as Record<string, unknown>)[key]);
          }
        }
        current = next;
      } else {
        const start = pos;
        while (pos < expr.length && /\d/.test(expr[pos]!)) pos += 1;
        const idx = Number.parseInt(expr.slice(start, pos), 10);
        pos += 1;
        const next: unknown[] = [];
        for (const node of current) {
          if (Array.isArray(node) && idx >= 0 && idx < node.length) {
            next.push(node[idx]);
          }
        }
        current = next;
      }
    }
  }
  return current;
}

/** Dev-only demo fallback preview mirroring POST /api/v1/connectors/generic/preview. */
export function runLocalDemoGenericPreview(input: {
  mapping: Record<string, unknown>;
  sample_payload: unknown;
  payload_format: 'json' | 'csv';
  csv_delimiter?: string;
}): GenericMappingPreviewResponse {
  const err = validateGenericConnectorConfigClient({
    mode: 'webhook',
    mapping: input.mapping,
  });
  if (err) {
    throw new Error(err);
  }
  const recordsPath = String(input.mapping.records_path ?? '$').trim() || '$';
  const fm = (input.mapping.field_mapping ?? {}) as Record<string, string>;
  let rows: Record<string, unknown>[] = [];
  if (input.payload_format === 'csv') {
    const text = String(input.sample_payload ?? '');
    const delim = input.csv_delimiter || ',';
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (lines.length >= 2) {
      const headers = lines[0]!.split(delim).map((h) => h.trim());
      for (const line of lines.slice(1)) {
        const cols = line.split(delim);
        const rec: Record<string, unknown> = {};
        headers.forEach((h, i) => {
          rec[h] = (cols[i] ?? '').trim();
        });
        rows.push(rec);
      }
    }
  } else {
    const parsed =
      typeof input.sample_payload === 'string'
        ? (JSON.parse(input.sample_payload) as unknown)
        : input.sample_payload;
    const matches = evalSafeJsonPathDemo(parsed, recordsPath);
    for (const item of matches) {
      if (Array.isArray(item)) {
        for (const sub of item) {
          if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
            rows.push(sub as Record<string, unknown>);
          }
        }
      } else if (item && typeof item === 'object') {
        rows.push(item as Record<string, unknown>);
      }
    }
  }

  const pickStr = (row: Record<string, unknown>, field: string): string | null => {
    const expr = fm[field];
    if (!expr) return null;
    const vals = evalSafeJsonPathDemo(row, expr);
    const first = vals.find((v) => v !== null && v !== undefined && String(v).trim() !== '');
    return first === undefined ? null : String(first).trim();
  };

  const findings: GenericMappingPreviewFinding[] = [];
  const errors: string[] = [];
  const defaultEnv = (String(input.mapping.default_environment ?? 'prod') as AssetEnvironment) || 'prod';
  const defaultAssetType = (String(input.mapping.default_asset_type ?? 'host') as AssetType) || 'host';

  rows.slice(0, 25).forEach((row, idx) => {
    const fid = pickStr(row, 'source_finding_id');
    const title = pickStr(row, 'title');
    const hostname = pickStr(row, 'hostname');
    const fqdn = pickStr(row, 'fqdn');
    const ip = pickStr(row, 'ip_address');
    const assetName = pickStr(row, 'asset_name') ?? hostname ?? fqdn ?? ip;
    if (!fid || !title || !assetName) {
      errors.push(`Record #${idx + 1}: missing source_finding_id, title, or asset identifier.`);
      return;
    }
    const rawSev = (pickStr(row, 'severity') ?? 'medium').toLowerCase();
    const severity: Severity = (['critical', 'high', 'medium', 'low', 'info'].includes(rawSev)
      ? rawSev
      : 'medium') as Severity;
    const rawState = (pickStr(row, 'status') ?? 'open').toLowerCase();
    const state = ['closed', 'fixed', 'resolved', 'remediated'].includes(rawState)
      ? 'fixed'
      : rawState === 'reopened'
        ? 'reopened'
        : ['expired', 'stale'].includes(rawState)
          ? 'stale'
          : 'open';
    const cvssRaw = pickStr(row, 'cvss_score');
    const cvssNum = cvssRaw !== null && !Number.isNaN(Number(cvssRaw)) ? Number(cvssRaw) : null;
    const identifiers: { kind: string; value: string }[] = [];
    if (hostname) identifiers.push({ kind: 'hostname', value: hostname.toLowerCase() });
    if (fqdn) identifiers.push({ kind: 'fqdn', value: fqdn.toLowerCase() });
    if (ip) identifiers.push({ kind: 'ip', value: ip });
    findings.push({
      source: 'generic',
      source_finding_id: fid,
      title,
      severity,
      state,
      cve_id: pickStr(row, 'cve_id')?.toUpperCase() ?? null,
      cvss_score: cvssNum,
      asset_name: assetName,
      hostname,
      ip,
      fqdn,
      asset_type: defaultAssetType,
      environment: defaultEnv,
      identifiers,
      remediation: pickStr(row, 'remediation'),
    });
  });

  return {
    total_extracted: rows.length,
    preview_count: findings.length,
    failed_count: errors.length,
    findings,
    errors,
    payload_sha256: 'demo-preview-sha256-000000000000000000000000000000000000000000000',
  };
}

function validateCrowdStrikeFalconConfig(config: Record<string, unknown>): string | null {
  if (config.cloud !== undefined) {
    const cloud = String(config.cloud ?? '').trim().toLowerCase();
    if (!CROWDSTRIKE_FALCON_CLOUDS.some((c) => c.id === cloud)) {
      return `Unsupported CrowdStrike cloud "${cloud}". Allowed: ${CROWDSTRIKE_FALCON_CLOUDS.map((c) => c.id).join(', ')}.`;
    }
  }

  if (config.base_url !== undefined) {
    const rawUrl = String(config.base_url ?? '').trim().replace(/\/+$/, '');
    if (rawUrl) {
      try {
        const parsed = new URL(rawUrl);
        if (
          parsed.protocol !== 'https:' ||
          !CROWDSTRIKE_FALCON_ALLOWED_HOSTS.includes(parsed.hostname.toLowerCase()) ||
          (parsed.pathname && parsed.pathname !== '/') ||
          parsed.search ||
          parsed.hash
        ) {
          return `CrowdStrike base_url must be an allowlisted Falcon cloud URL (${CROWDSTRIKE_FALCON_CLOUDS.map((c) => c.baseUrl).join(', ')}).`;
        }
      } catch {
        return 'CrowdStrike base_url must be a valid https:// Falcon cloud URL.';
      }
    }
  }

  if (config.page_size !== undefined) {
    const num = Number(config.page_size);
    if (!Number.isInteger(num) || num < 1 || num > 5000) {
      return 'CrowdStrike page_size must be an integer between 1 and 5000.';
    }
  }

  return null;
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

  if (normalizedType === 'generic') {
    const parsedForCreds = parseConnectorConfigJson(values.configJson);
    const cfg = parsedForCreds.config ?? {};
    const mode = String(cfg.mode ?? 'rest_pull').trim().toLowerCase();
    const authObj =
      cfg.auth && typeof cfg.auth === 'object' && !Array.isArray(cfg.auth)
        ? (cfg.auth as Record<string, unknown>)
        : {};
    const authType = String(authObj.type ?? (mode === 'webhook' ? 'none' : 'bearer'))
      .trim()
      .toLowerCase();

    if (mode === 'webhook') {
      const secret = values.generic_webhook_secret.trim();
      if (!editingConnectorId && secret.length < 24) {
        errors.generic_webhook_secret = 'Signed webhook mode requires a webhook secret (min 24 characters).';
      } else if (secret && secret.length < 24) {
        errors.generic_webhook_secret = 'Webhook secret must be at least 24 characters.';
      }
    } else if (authType === 'api_key_header') {
      if (!editingConnectorId && !values.generic_api_key.trim()) {
        errors.generic_api_key = 'API key is required for API Key Header auth.';
      }
    } else if (authType === 'bearer') {
      if (!editingConnectorId && !values.generic_bearer_token.trim()) {
        errors.generic_bearer_token = 'Bearer token is required for Bearer auth.';
      }
    } else if (authType === 'basic') {
      const user = values.generic_basic_username.trim();
      const pass = values.generic_basic_password.trim();
      const anyProvided = Boolean(user || pass);
      if (!editingConnectorId || anyProvided) {
        if (!user) {
          errors.generic_basic_username = editingConnectorId
            ? 'Provide both username and password together when rotating Basic credentials.'
            : 'Username is required for HTTP Basic auth.';
        }
        if (!pass) {
          errors.generic_basic_password = editingConnectorId
            ? 'Provide both username and password together when rotating Basic credentials.'
            : 'Password is required for HTTP Basic auth.';
        }
      }
    } else if (authType === 'oauth_client_credentials') {
      const cid = values.generic_oauth_client_id.trim();
      const csec = values.generic_oauth_client_secret.trim();
      const anyProvided = Boolean(cid || csec);
      if (!editingConnectorId || anyProvided) {
        if (!cid) {
          errors.generic_oauth_client_id = editingConnectorId
            ? 'Provide both OAuth Client ID and Secret together when rotating credentials.'
            : 'OAuth Client ID is required.';
        }
        if (!csec) {
          errors.generic_oauth_client_secret = editingConnectorId
            ? 'Provide both OAuth Client ID and Secret together when rotating credentials.'
            : 'OAuth Client Secret is required.';
        }
      }
    }
  } else if (normalizedType === 'crowdstrike_falcon') {
    const cloudId = values.falcon_cloud.trim().toLowerCase();
    if (cloudId && !CROWDSTRIKE_FALCON_CLOUDS.some((item) => item.id === cloudId)) {
      errors.falcon_cloud = 'Select a valid CrowdStrike Falcon cloud region (US-1, US-2, EU-1, or US-GovCloud).';
    }
    const clientId = values.falcon_client_id.trim();
    const clientSecret = values.falcon_client_secret.trim();
    const anyProvided = Boolean(clientId || clientSecret);
    if (!editingConnectorId || anyProvided) {
      if (!clientId) {
        errors.falcon_client_id = editingConnectorId
          ? 'Provide both Falcon Client ID and Client Secret together when rotating credentials.'
          : 'CrowdStrike Falcon OAuth2 Client ID is required.';
      }
      if (!clientSecret) {
        errors.falcon_client_secret = editingConnectorId
          ? 'Provide both Falcon Client ID and Client Secret together when rotating credentials.'
          : 'CrowdStrike Falcon OAuth2 Client Secret is required.';
      }
    }
  } else if (normalizedType === 'microsoft_defender') {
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
  } else if (normalizedType === 'generic' && parsedCfg.config) {
    const genErr = validateGenericConnectorConfigClient(parsedCfg.config);
    if (genErr) {
      errors.configJson = genErr;
    }
  } else if (normalizedType === 'crowdstrike_falcon' && parsedCfg.config) {
    const falconErr = validateCrowdStrikeFalconConfig(parsedCfg.config);
    if (falconErr) {
      errors.configJson = falconErr;
    }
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
  if (normalizedType === 'generic') {
    const mode = String(base.config.mode ?? 'rest_pull').trim().toLowerCase();
    const authObj =
      base.config.auth && typeof base.config.auth === 'object' && !Array.isArray(base.config.auth)
        ? (base.config.auth as Record<string, unknown>)
        : {};
    const authType = String(authObj.type ?? (mode === 'webhook' ? 'none' : 'bearer'))
      .trim()
      .toLowerCase();

    if (mode === 'webhook') {
      const secret = values.generic_webhook_secret.trim();
      if (secret) {
        base.credentials = { webhook_secret: secret };
      }
    } else if (authType === 'api_key_header') {
      const key = values.generic_api_key.trim();
      if (key) {
        base.credentials = { api_key: key };
      }
    } else if (authType === 'bearer') {
      const token = values.generic_bearer_token.trim();
      if (token) {
        base.credentials = { bearer_token: token };
      }
    } else if (authType === 'basic') {
      const username = values.generic_basic_username.trim();
      const password = values.generic_basic_password.trim();
      if (username && password) {
        base.credentials = { basic_username: username, basic_password: password };
      }
    } else if (authType === 'oauth_client_credentials') {
      const clientId = values.generic_oauth_client_id.trim();
      const clientSecret = values.generic_oauth_client_secret.trim();
      if (clientId && clientSecret) {
        base.credentials = { oauth_client_id: clientId, oauth_client_secret: clientSecret };
      }
    } else if (authType === 'none' && !isEditing) {
      base.credentials = { auth_mode: 'none' };
    }
  } else if (normalizedType === 'crowdstrike_falcon') {
    const selectedCloud = resolveCrowdStrikeCloudOption(
      values.falcon_cloud ||
        (typeof base.config.cloud === 'string' ? base.config.cloud : undefined) ||
        (typeof base.config.base_url === 'string' ? base.config.base_url : undefined),
    );
    base.config = {
      ...base.config,
      cloud: selectedCloud.id,
      base_url: selectedCloud.baseUrl,
    };
    const clientId = values.falcon_client_id.trim();
    const clientSecret = values.falcon_client_secret.trim();
    if (clientId && clientSecret) {
      base.credentials = {
        client_id: clientId,
        client_secret: clientSecret,
      };
    }
  } else if (normalizedType === 'microsoft_defender') {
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
