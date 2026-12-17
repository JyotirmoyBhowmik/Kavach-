import type { ConnectorFormValues, ConnectorSchedule } from '../types/api';
import { resolveCrowdStrikeCloudOption } from './connectorConstants';

export function parseConnectorConfigJson(rawJson: string): {
  config: Record<string, unknown> | null;
  error: string | null;
} {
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
    const rawMode = base.config.mode;
    const mode = (typeof rawMode === 'string' ? rawMode : 'rest_pull').trim().toLowerCase();
    const authObj =
      base.config.auth && typeof base.config.auth === 'object' && !Array.isArray(base.config.auth)
        ? (base.config.auth as Record<string, unknown>)
        : {};
    const rawAuthType = authObj.type;
    const authType = (
      typeof rawAuthType === 'string' ? rawAuthType : mode === 'webhook' ? 'none' : 'bearer'
    )
      .trim()
      .toLowerCase();

    if (mode === 'webhook') {
      const secret = values.generic_webhook_secret.trim();
      if (secret) base.credentials = { webhook_secret: secret };
    } else if (authType === 'api_key_header') {
      const key = values.generic_api_key.trim();
      if (key) base.credentials = { api_key: key };
    } else if (authType === 'bearer') {
      const token = values.generic_bearer_token.trim();
      if (token) base.credentials = { bearer_token: token };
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
      base.credentials = { client_id: clientId, client_secret: clientSecret };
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
