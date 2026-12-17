import type {
  ConnectorDescriptor,
  ConnectorSchedule,
  GenericAuthType,
  GenericConnectorMode,
  GenericPaginationStyle,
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

const DEFAULT_CROWDSTRIKE_CLOUD: CrowdStrikeCloudOption = {
  id: 'us-1',
  label: 'US-1 (https://api.crowdstrike.com)',
  baseUrl: 'https://api.crowdstrike.com',
  host: 'api.crowdstrike.com',
};

export const CROWDSTRIKE_FALCON_CLOUDS: readonly CrowdStrikeCloudOption[] = [
  DEFAULT_CROWDSTRIKE_CLOUD,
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

export const DEFAULT_KAVACH_AWS_PRINCIPAL_ARN =
  'arn:aws:iam::<KAVACH_AWS_ACCOUNT_ID>:role/kavach-inspector-reader';

export const GENERIC_MODES: readonly {
  value: GenericConnectorMode;
  label: string;
  summary: string;
}[] = [
  {
    value: 'rest_pull',
    label: 'REST Pull (API)',
    summary:
      'Poll an allowlisted HTTPS REST endpoint with auth, pagination, and safe JSONPath mapping.',
  },
  {
    value: 'webhook',
    label: 'Signed Webhook Receiver',
    summary: 'Receive HMAC-SHA256 signed JSON findings pushed to your tenant webhook endpoint.',
  },
  {
    value: 'file_fetch',
    label: 'Scheduled CSV / JSON File Fetch',
    summary:
      'Periodically download and normalize a CSV or JSON export from an allowlisted HTTPS URL.',
  },
];

export const GENERIC_AUTH_TYPES: readonly { value: GenericAuthType; label: string }[] = [
  { value: 'api_key_header', label: 'API Key Header' },
  { value: 'bearer', label: 'Bearer Token' },
  { value: 'basic', label: 'HTTP Basic Auth' },
  { value: 'oauth_client_credentials', label: 'OAuth 2.0 Client Credentials' },
  { value: 'none', label: 'None (Public File Fetch only)' },
];

export const GENERIC_PAGINATION_STYLES: readonly {
  value: GenericPaginationStyle;
  label: string;
}[] = [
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
];

export function resolveCrowdStrikeCloudOption(
  cloudOrBaseUrl?: string | null,
): CrowdStrikeCloudOption {
  const cleaned = (cloudOrBaseUrl ?? '').trim().toLowerCase().replace(/\/+$/, '');
  const match = CROWDSTRIKE_FALCON_CLOUDS.find(
    (item) => item.id === cleaned || item.baseUrl === cleaned || item.host === cleaned,
  );
  return match ?? DEFAULT_CROWDSTRIKE_CLOUD;
}
