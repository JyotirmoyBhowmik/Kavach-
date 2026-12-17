import type { ConnectorFormValues, ConnectorRecord } from '../types/api';
import { CROWDSTRIKE_FALCON_CLOUDS, TENABLE_ALLOWED_HOSTS } from './connectorConstants';
import {
  asConfigRecord,
  asTrimmedString,
  validateGenericConnectorConfigClient,
} from './connectorGenericValidation';
import { parseConnectorConfigJson } from './connectorPayload';
import {
  CONNECTOR_UUID_REGEX,
  validateAwsInspectorConfig,
  validateCrowdStrikeFalconConfig,
  validateMicrosoftDefenderConfig,
} from './connectorProviderConfigValidation';

const AWS_EXTERNAL_ID_REGEX = /^[\w+=,.@:/-]{16,1224}$/;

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

export function validateConnectorForm(
  values: ConnectorFormValues,
  existingConnectors: readonly ConnectorRecord[],
  editingConnectorId: string | null,
): ConnectorFormErrors {
  const errors: ConnectorFormErrors = {};
  const trimmedName = values.name.trim();
  const normalizedType = values.type.trim().toLowerCase();

  if (trimmedName.length < 2) errors.name = 'Connector name must be at least 2 characters.';
  else if (trimmedName.length > 120)
    errors.name = 'Connector name must be 120 characters or fewer.';
  else if (
    existingConnectors.some(
      (item) =>
        item.id !== editingConnectorId &&
        item.name.trim().toLowerCase() === trimmedName.toLowerCase(),
    )
  ) {
    errors.name = 'A connector with this name already exists in your tenant.';
  }

  if (!values.owner_group_id.trim()) {
    errors.owner_group_id = 'Select an owning group for domain/group visibility scoping.';
  }

  if (normalizedType === 'generic') {
    const cfg = parseConnectorConfigJson(values.configJson).config ?? {};
    const mode = asTrimmedString(cfg.mode || 'rest_pull').toLowerCase();
    const authType = asTrimmedString(
      asConfigRecord(cfg.auth).type || (mode === 'webhook' ? 'none' : 'bearer'),
    ).toLowerCase();
    if (mode === 'webhook') {
      const secret = values.generic_webhook_secret.trim();
      if (!editingConnectorId && secret.length < 24)
        errors.generic_webhook_secret =
          'Signed webhook mode requires a webhook secret (min 24 characters).';
      else if (secret && secret.length < 24)
        errors.generic_webhook_secret = 'Webhook secret must be at least 24 characters.';
    } else if (authType === 'api_key_header') {
      if (!editingConnectorId && !values.generic_api_key.trim())
        errors.generic_api_key = 'API key is required for API Key Header auth.';
    } else if (authType === 'bearer') {
      if (!editingConnectorId && !values.generic_bearer_token.trim())
        errors.generic_bearer_token = 'Bearer token is required for Bearer auth.';
    } else if (authType === 'basic') {
      const user = values.generic_basic_username.trim();
      const pass = values.generic_basic_password.trim();
      if (!editingConnectorId || Boolean(user || pass)) {
        if (!user)
          errors.generic_basic_username = editingConnectorId
            ? 'Provide both username and password together when rotating Basic credentials.'
            : 'Username is required for HTTP Basic auth.';
        if (!pass)
          errors.generic_basic_password = editingConnectorId
            ? 'Provide both username and password together when rotating Basic credentials.'
            : 'Password is required for HTTP Basic auth.';
      }
    } else if (authType === 'oauth_client_credentials') {
      const cid = values.generic_oauth_client_id.trim();
      const csec = values.generic_oauth_client_secret.trim();
      if (!editingConnectorId || Boolean(cid || csec)) {
        if (!cid)
          errors.generic_oauth_client_id = editingConnectorId
            ? 'Provide both OAuth Client ID and Secret together when rotating credentials.'
            : 'OAuth Client ID is required.';
        if (!csec)
          errors.generic_oauth_client_secret = editingConnectorId
            ? 'Provide both OAuth Client ID and Secret together when rotating credentials.'
            : 'OAuth Client Secret is required.';
      }
    }
  } else if (normalizedType === 'crowdstrike_falcon') {
    const cloudId = values.falcon_cloud.trim().toLowerCase();
    if (cloudId && !CROWDSTRIKE_FALCON_CLOUDS.some((item) => item.id === cloudId)) {
      errors.falcon_cloud =
        'Select a valid CrowdStrike Falcon cloud region (US-1, US-2, EU-1, or US-GovCloud).';
    }
    const clientId = values.falcon_client_id.trim();
    const clientSecret = values.falcon_client_secret.trim();
    if (!editingConnectorId || Boolean(clientId || clientSecret)) {
      if (!clientId)
        errors.falcon_client_id = editingConnectorId
          ? 'Provide both Falcon Client ID and Client Secret together when rotating credentials.'
          : 'CrowdStrike Falcon OAuth2 Client ID is required.';
      if (!clientSecret)
        errors.falcon_client_secret = editingConnectorId
          ? 'Provide both Falcon Client ID and Client Secret together when rotating credentials.'
          : 'CrowdStrike Falcon OAuth2 Client Secret is required.';
    }
  } else if (normalizedType === 'microsoft_defender') {
    const entraTenant = values.entra_tenant_id.trim();
    const entraClient = values.entra_client_id.trim();
    const entraSecret = values.entra_client_secret.trim();
    if (!editingConnectorId || Boolean(entraTenant || entraClient || entraSecret)) {
      if (!entraTenant)
        errors.entra_tenant_id = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Tenant (Directory) ID is required.';
      else if (!CONNECTOR_UUID_REGEX.test(entraTenant))
        errors.entra_tenant_id = 'Entra Tenant ID must be a valid UUID.';
      if (!entraClient)
        errors.entra_client_id = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Application (Client) ID is required.';
      else if (!CONNECTOR_UUID_REGEX.test(entraClient))
        errors.entra_client_id = 'Entra Client ID must be a valid UUID.';
      if (!entraSecret)
        errors.entra_client_secret = editingConnectorId
          ? 'Provide Entra Tenant ID, Client ID, and Client Secret together when rotating credentials.'
          : 'Microsoft Entra Client Secret is required.';
    }
  } else if (normalizedType === 'aws_inspector') {
    const extId = values.external_id.trim();
    const webhookSecret = values.webhook_secret.trim();
    if (!editingConnectorId) {
      if (!extId)
        errors.external_id = 'ExternalId is required for cross-account IAM AssumeRole protection.';
      else if (!AWS_EXTERNAL_ID_REGEX.test(extId))
        errors.external_id =
          'ExternalId must be 16-1224 characters using alphanumeric or +=,.@:/-_ characters.';
    } else if (extId && !AWS_EXTERNAL_ID_REGEX.test(extId)) {
      errors.external_id =
        'ExternalId must be 16-1224 characters using alphanumeric or +=,.@:/-_ characters.';
    } else if (!extId && webhookSecret) {
      errors.external_id =
        'Re-enter ExternalId together when rotating or adding a webhook secret (credentials replace as a bundle).';
    }
    if (webhookSecret && webhookSecret.length < 24)
      errors.webhook_secret = 'EventBridge webhook secret must be at least 24 characters.';
  } else if (normalizedType === 'tenable') {
    const accessKey = values.access_key.trim();
    const secretKey = values.secret_key.trim();
    if (!editingConnectorId) {
      if (!accessKey) errors.access_key = 'Tenable Access Key is required.';
      if (!secretKey) errors.secret_key = 'Tenable Secret Key is required.';
    } else if ((accessKey && !secretKey) || (!accessKey && secretKey)) {
      if (!accessKey)
        errors.access_key = 'Provide both Access Key and Secret Key together when rotating keys.';
      if (!secretKey)
        errors.secret_key = 'Provide both Access Key and Secret Key together when rotating keys.';
    }
  } else {
    const trimmedToken = values.api_token.trim();
    if (!editingConnectorId && !trimmedToken)
      errors.api_token = 'A read-only API token is required when creating a connector.';
    else if (trimmedToken.toLowerCase().startsWith('write_'))
      errors.api_token = 'Write-scoped credentials are not allowed. Use a read-only token.';
  }

  const parsedCfg = parseConnectorConfigJson(values.configJson);
  if (parsedCfg.error) {
    errors.configJson = parsedCfg.error;
  } else if (parsedCfg.config) {
    if (normalizedType === 'generic') {
      const err = validateGenericConnectorConfigClient(parsedCfg.config);
      if (err) errors.configJson = err;
    } else if (normalizedType === 'crowdstrike_falcon') {
      const err = validateCrowdStrikeFalconConfig(parsedCfg.config);
      if (err) errors.configJson = err;
    } else if (normalizedType === 'microsoft_defender') {
      const err = validateMicrosoftDefenderConfig(parsedCfg.config);
      if (err) errors.configJson = err;
    } else if (normalizedType === 'aws_inspector') {
      const err = validateAwsInspectorConfig(parsedCfg.config);
      if (err) errors.configJson = err;
    } else if (normalizedType === 'tenable' && parsedCfg.config.base_url) {
      const rawBaseUrl = asTrimmedString(parsedCfg.config.base_url);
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
  }

  return errors;
}
