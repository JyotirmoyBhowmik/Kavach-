/**
 * Typed API helpers wrapping Kavach's versioned /api/v1 endpoints
 * (compatible with generated OpenAPI TypeScript schema).
 */

import { buildMobileHeaders, type MobileApiConfig } from '../lib/securityAndCache';

export interface NotificationPreferences {
  newKevMatches: boolean;
  slaBreaches: boolean;
  offlineAgents: boolean;
}

export interface DeviceSession {
  id: string;
  device_label: string;
  last_active_at: string;
  is_current: boolean;
}

export async function requestJson<T>(
  cfg: MobileApiConfig,
  path: string,
  accessToken: string | null,
  init: RequestInit = {},
): Promise<T> {
  if (!cfg.apiBaseUrl.startsWith('https://') && !cfg.apiBaseUrl.includes('127.0.0.1')) {
    throw new Error('Mobile API endpoint must use HTTPS.');
  }
  const resp = await fetch(`${cfg.apiBaseUrl.replace(/\/$/, '')}${path}`, {
    ...init,
    headers: {
      ...buildMobileHeaders(accessToken),
      ...(init.headers ?? {}),
    },
  });
  if (!resp.ok) {
    throw new Error(`API request failed (HTTP ${String(resp.status)})`);
  }
  return (await resp.json()) as T;
}

export async function listDeviceSessions(
  cfg: MobileApiConfig,
  accessToken: string,
): Promise<{ items: DeviceSession[] }> {
  return requestJson<{ items: DeviceSession[] }>(cfg, '/api/v1/sessions', accessToken);
}

export async function revokeDeviceSession(
  cfg: MobileApiConfig,
  accessToken: string,
  sessionId: string,
): Promise<void> {
  await requestJson<unknown>(
    cfg,
    `/api/v1/sessions/${encodeURIComponent(sessionId)}`,
    accessToken,
    { method: 'DELETE' },
  );
}

export async function triggerAgentScanNow(
  cfg: MobileApiConfig,
  accessToken: string,
  agentId: string,
): Promise<void> {
  await requestJson<unknown>(
    cfg,
    `/api/v1/agents/${encodeURIComponent(agentId)}/scan-now`,
    accessToken,
    { method: 'POST' },
  );
}
