import {
  AWS_INSPECTOR_RESOURCE_TYPES,
  AWS_INSPECTOR_STATUSES,
  CROWDSTRIKE_FALCON_ALLOWED_HOSTS,
  CROWDSTRIKE_FALCON_CLOUDS,
  MICROSOFT_DEFENDER_ENDPOINT_MODES,
  MICROSOFT_DEFENDER_SECURITY_HOSTS,
  MICROSOFT_DEFENDER_SOURCES,
} from './connectorConstants';
import { asConfigRecord, asTrimmedString } from './connectorGenericValidation';

export const CONNECTOR_UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AWS_ACCOUNT_ID_REGEX = /^\d{12}$/;
const AWS_REGION_REGEX = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const AWS_ROLE_ARN_REGEX = /^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role\/[\w+=,.@/-]{1,512}$/;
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

export function validateCrowdStrikeFalconConfig(config: Record<string, unknown>): string | null {
  if (config.cloud !== undefined) {
    const cloud = asTrimmedString(config.cloud).toLowerCase();
    if (!CROWDSTRIKE_FALCON_CLOUDS.some((c) => c.id === cloud)) {
      return `Unsupported CrowdStrike cloud "${cloud}". Allowed: ${CROWDSTRIKE_FALCON_CLOUDS.map((c) => c.id).join(', ')}.`;
    }
  }
  if (config.base_url !== undefined) {
    const rawUrl = asTrimmedString(config.base_url).replace(/\/+$/, '');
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

export function validateMicrosoftDefenderConfig(config: Record<string, unknown>): string | null {
  if (config.sources !== undefined) {
    if (!Array.isArray(config.sources) || config.sources.length === 0) {
      return 'Microsoft Defender "sources" must be a non-empty array containing defender_cloud and/or defender_endpoint.';
    }
    for (const src of config.sources) {
      const cleaned = asTrimmedString(src).toLowerCase();
      if (!MICROSOFT_DEFENDER_SOURCES.includes(cleaned)) {
        return `Unsupported Microsoft Defender source "${cleaned}". Allowed: ${MICROSOFT_DEFENDER_SOURCES.join(', ')}.`;
      }
    }
  }
  if (config.subscription_ids !== undefined) {
    if (!Array.isArray(config.subscription_ids))
      return 'subscription_ids must be an array of Azure subscription UUIDs.';
    for (const sub of config.subscription_ids) {
      const cleaned = asTrimmedString(sub);
      if (cleaned && !CONNECTOR_UUID_REGEX.test(cleaned))
        return `Invalid Azure subscription UUID "${cleaned}" in subscription_ids.`;
    }
  }
  if (config.security_api_base_url !== undefined) {
    const rawUrl = asTrimmedString(config.security_api_base_url);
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
    const mode = asTrimmedString(config.endpoint_api_mode).toLowerCase();
    if (!MICROSOFT_DEFENDER_ENDPOINT_MODES.includes(mode)) {
      return `Unsupported endpoint_api_mode "${mode}". Allowed: ${MICROSOFT_DEFENDER_ENDPOINT_MODES.join(', ')}.`;
    }
  }
  if (config.arg_page_size !== undefined) {
    const num = Number(config.arg_page_size);
    if (!Number.isInteger(num) || num < 1 || num > 1000)
      return 'arg_page_size must be an integer between 1 and 1000.';
  }
  return null;
}

export function validateAwsInspectorConfig(config: Record<string, unknown>): string | null {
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
      const cleaned = asTrimmedString(reg).toLowerCase();
      if (!cleaned) continue;
      if (!AWS_REGION_REGEX.test(cleaned))
        return `Invalid AWS region "${cleaned}" in regions list.`;
      topRegions.push(cleaned);
    }
  }
  for (let i = 0; i < rawAccounts.length; i += 1) {
    const entry: unknown = rawAccounts[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return `accounts[${String(i)}] must be an object with account_id and role_arn.`;
    }
    const rec = asConfigRecord(entry);
    const accountId = asTrimmedString(rec.account_id);
    const roleArn = asTrimmedString(rec.role_arn);
    if (!AWS_ACCOUNT_ID_REGEX.test(accountId))
      return `accounts[${String(i)}].account_id must be a 12-digit AWS account ID.`;
    const arnMatch = AWS_ROLE_ARN_REGEX.exec(roleArn);
    if (!arnMatch)
      return `accounts[${String(i)}].role_arn must be a valid IAM role ARN (arn:aws:iam::<account>:role/<name>).`;
    const arnAccountId = arnMatch[1] ?? '';
    if (arnAccountId !== accountId) {
      return `accounts[${String(i)}].role_arn account (${arnAccountId}) does not match account_id (${accountId}).`;
    }
    const entryRegions: string[] = [];
    if (Array.isArray(rec.regions) && rec.regions.length > 0) {
      for (const reg of rec.regions) {
        const cleaned = asTrimmedString(reg).toLowerCase();
        if (!cleaned) continue;
        if (!AWS_REGION_REGEX.test(cleaned))
          return `Invalid AWS region "${cleaned}" in accounts[${String(i)}].regions.`;
        entryRegions.push(cleaned);
      }
    }
    if (entryRegions.length === 0 && topRegions.length === 0) {
      return `Account ${accountId} must have at least one AWS region (set top-level "regions" or accounts[${String(i)}].regions).`;
    }
  }
  if (config.resource_types !== undefined) {
    if (!Array.isArray(config.resource_types) || config.resource_types.length === 0)
      return 'resource_types must be a non-empty array.';
    for (const rt of config.resource_types) {
      const normalizedRt = asTrimmedString(rt).toUpperCase();
      if (!AWS_INSPECTOR_RESOURCE_TYPES.includes(normalizedRt)) {
        return `Unsupported resource_type "${normalizedRt}". Allowed: ${AWS_INSPECTOR_RESOURCE_TYPES.join(', ')}.`;
      }
    }
  }
  if (config.statuses !== undefined) {
    if (!Array.isArray(config.statuses) || config.statuses.length === 0)
      return 'statuses must be a non-empty array.';
    for (const st of config.statuses) {
      const normalizedSt = asTrimmedString(st).toUpperCase();
      if (!AWS_INSPECTOR_STATUSES.includes(normalizedSt)) {
        return `Unsupported status "${normalizedSt}". Allowed: ${AWS_INSPECTOR_STATUSES.join(', ')}.`;
      }
    }
  }
  return null;
}
