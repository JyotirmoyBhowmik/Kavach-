import type { HealthResponse, ProbeSnapshot, ReadinessResponse } from '../types/api';
import { normalizeApiBaseUrl, parseErrorEnvelope } from './kavachDomain';

export function getConfiguredApiBaseUrl(): string {
  const raw = import.meta.env.VITE_API_BASE_URL as string | undefined;
  return raw ? normalizeApiBaseUrl(raw) : '';
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

async function fetchJsonWithTimeout<T>(url: string, requestId: string, timeoutMs = 4000): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'X-Request-ID': requestId,
      },
      signal: controller.signal,
    });
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const envelope = parseErrorEnvelope(payload, response.headers.get('X-Request-ID') ?? requestId);
      throw new Error(`${envelope.error.code}: ${envelope.error.message}`);
    }
    return payload as T;
  } finally {
    window.clearTimeout(timer);
  }
}

export function buildPreviewProbeSnapshot(targetBaseUrl: string): ProbeSnapshot {
  const now = new Date().toISOString();
  const requestId = generateRequestId();
  return {
    mode: 'preview',
    targetBaseUrl: targetBaseUrl || 'http://localhost:8000',
    requestId,
    health: {
      status: 'ok',
      service: 'Kavach',
      version: '0.1.0',
      environment: 'development',
      timestamp: now,
    },
    readiness: {
      status: 'ready',
      checks: {
        postgres: { status: 'ok', latency_ms: 1.6, detail: null },
        redis: { status: 'ok', latency_ms: 0.7, detail: null },
      },
      timestamp: now,
    },
    errorMessage: null,
    checkedAt: now,
  };
}

export async function runSystemProbe(options: {
  baseUrl: string;
  forceLive: boolean;
}): Promise<ProbeSnapshot> {
  const normalizedBase = options.baseUrl.trim().replace(/\/+$/, '');
  if (!options.forceLive && !normalizedBase) {
    return buildPreviewProbeSnapshot('http://localhost:8000');
  }

  const target = normalizedBase || 'http://localhost:8000';
  const requestId = generateRequestId();
  const checkedAt = new Date().toISOString();

  try {
    const [health, readiness] = await Promise.all([
      fetchJsonWithTimeout<HealthResponse>(`${target}/health`, requestId),
      fetchJsonWithTimeout<ReadinessResponse>(`${target}/ready`, requestId),
    ]);

    return {
      mode: 'live',
      targetBaseUrl: target,
      requestId,
      health,
      readiness,
      errorMessage: null,
      checkedAt,
    };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : 'Unable to reach Kavach API. Start services with "make up" and retry.';
    return {
      mode: 'live',
      targetBaseUrl: target,
      requestId,
      health: null,
      readiness: null,
      errorMessage: message,
      checkedAt,
    };
  }
}
