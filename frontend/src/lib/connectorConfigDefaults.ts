export {
  AWS_INSPECTOR_RESOURCE_TYPES,
  AWS_INSPECTOR_STATUSES,
  MICROSOFT_DEFENDER_SOURCES,
} from './connectorConstants';

export function defaultConfigJsonForType(
  connectorType: string,
  awsResourceTypes: readonly string[] = [
    'AWS_EC2_INSTANCE',
    'AWS_ECR_CONTAINER_IMAGE',
    'AWS_LAMBDA_FUNCTION',
  ],
  awsStatuses: readonly string[] = ['ACTIVE', 'CLOSED', 'SUPPRESSED'],
  defenderSources: readonly string[] = ['defender_cloud', 'defender_endpoint'],
): string {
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
        sources: [...defenderSources],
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
        resource_types: [...awsResourceTypes],
        statuses: [...awsStatuses],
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
  return '{\n  "environment": "prod"\n}';
}
