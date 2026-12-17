import type {
  ConnectorAlertType,
  ConnectorSchedule,
  ConnectorStatus,
  Role,
  SyncRunStatus,
} from '../types/api';
import { resolveApiUrl } from './apiOrigin';
import {
  AWS_INSPECTOR_RESOURCE_TYPES,
  AWS_INSPECTOR_STATUSES,
  CONNECTOR_SCHEDULES,
  CROWDSTRIKE_FALCON_CLOUDS,
  DEFAULT_KAVACH_AWS_PRINCIPAL_ARN,
  type CrowdStrikeCloudOption,
} from './connectorConstants';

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

export function buildGenericWebhookUrl(
  apiBaseUrl: string,
  tenantId: string,
  connectorId?: string | null,
): string {
  const tid = tenantId.trim() || '<TENANT_ID>';
  const cid = connectorId?.trim() || '<CONNECTOR_ID>';
  const path = `/api/v1/webhooks/generic/${tid}/${cid}`;
  if (!apiBaseUrl.trim()) {
    return `<KAVACH_API_ORIGIN>${path}`;
  }
  return resolveApiUrl(apiBaseUrl, path);
}

export function buildAwsInspectorWebhookUrl(
  apiBaseUrl: string,
  tenantId: string,
  connectorId?: string | null,
): string {
  const tid = tenantId.trim() || '<TENANT_ID>';
  const cid = connectorId?.trim() || '<CONNECTOR_ID>';
  const path = `/api/v1/webhooks/aws-inspector/${tid}/${cid}`;
  if (!apiBaseUrl.trim()) {
    return `<KAVACH_API_ORIGIN>${path}`;
  }
  return resolveApiUrl(apiBaseUrl, path);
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

export function formatScheduleLabel(schedule: ConnectorSchedule | (string & {})): string {
  const match = CONNECTOR_SCHEDULES.find((item) => item.value === schedule);
  return match ? match.label : schedule;
}

export function formatConnectorAlertTypeLabel(
  alertType: ConnectorAlertType | (string & {}),
): string {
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
