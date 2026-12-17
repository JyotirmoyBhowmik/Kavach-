import {
  defaultConfigJsonForType,
  generateSecureExternalId,
  resolveCrowdStrikeCloudOption,
} from './connectorDomain';
import type { ConnectorFormValues, ConnectorRecord } from '../types/api';

export function asStringValue(value: unknown, fallback = ''): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return fallback;
}

export function formatConnectorTimestamp(iso: string | null): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function buildInitialConnectorFormValues(
  initialType: string,
  initialGroupId: string,
): ConnectorFormValues {
  return {
    type: initialType,
    name: '',
    owner_group_id: initialGroupId,
    schedule: 'manual',
    api_token: '',
    access_key: '',
    secret_key: '',
    external_id: initialType === 'aws_inspector' ? generateSecureExternalId() : '',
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
    configJson: defaultConfigJsonForType(initialType),
  };
}

export function buildEditConnectorFormValues(connector: ConnectorRecord): ConnectorFormValues {
  const cloudInput =
    typeof connector.config.cloud === 'string'
      ? connector.config.cloud
      : typeof connector.config.base_url === 'string'
        ? connector.config.base_url
        : undefined;
  const resolvedCloud = resolveCrowdStrikeCloudOption(cloudInput);
  return {
    ...buildInitialConnectorFormValues(connector.type, connector.owner_group_id),
    name: connector.name,
    schedule: connector.schedule,
    external_id: '',
    falcon_cloud: resolvedCloud.id,
    configJson: JSON.stringify(connector.config, null, 2),
  };
}
