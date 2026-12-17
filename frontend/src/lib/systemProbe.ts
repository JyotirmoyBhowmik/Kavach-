import type {
  HealthResponse,
  LivenessResponse,
  ProbeSnapshot,
  ReadinessResponse,
} from '../types/api';
import { normalizeApiBaseUrl } from '../api/client';

function generateProbeRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `req-${Date.now().toString(36)}`;
}

export async function runSystemProbe(options: { baseUrl: string }): Promise<ProbeSnapshot> {
  const normalizedBase = normalizeApiBaseUrl(options.baseUrl);
  const requestId = generateProbeRequestId();
  const checkedAt = new Date().toISOString();

  if (!normalizedBase) {
    return {
      mode: 'unconfigured',
      targetBaseUrl: '',
      requestId,
      liveness: null,
      health: null,
      readiness: null,
      errorMessage:
        'VITE_API_BASE_URL is not configured. Enter your FastAPI origin above to run live probes.',
      checkedAt,
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, 4000);

    const [liveRes, healthRes, readyRes] = await Promise.all([
      fetch(`${normalizedBase}/live`, {
        headers: { Accept: 'application/json', 'X-Request-ID': requestId },
        signal: controller.signal,
      }),
      fetch(`${normalizedBase}/health`, {
        headers: { Accept: 'application/json', 'X-Request-ID': requestId },
        signal: controller.signal,
      }),
      fetch(`${normalizedBase}/ready`, {
        headers: { Accept: 'application/json', 'X-Request-ID': requestId },
        signal: controller.signal,
      }),
    ]);

    clearTimeout(timer);

    if (!liveRes.ok || !healthRes.ok || !readyRes.ok) {
      throw new Error(
        `Probe check returned non-2xx status (live: ${String(liveRes.status)}, health: ${String(healthRes.status)}, ready: ${String(readyRes.status)})`,
      );
    }

    const [liveness, health, readiness] = await Promise.all([
      liveRes.json() as Promise<LivenessResponse>,
      healthRes.json() as Promise<HealthResponse>,
      readyRes.json() as Promise<ReadinessResponse>,
    ]);

    return {
      mode: 'live',
      targetBaseUrl: normalizedBase,
      requestId,
      liveness,
      health,
      readiness,
      errorMessage: null,
      checkedAt,
    };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : 'Unable to reach Kavach API. Verify that the API server is running and CORS includes this origin.';
    return {
      mode: 'live',
      targetBaseUrl: normalizedBase,
      requestId,
      liveness: null,
      health: null,
      readiness: null,
      errorMessage: message,
      checkedAt,
    };
  }
}
