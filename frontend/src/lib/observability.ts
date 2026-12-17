/**
 * Lightweight, zero-dependency browser Sentry error reporter for Kavach VMS.
 *
 * Activated strictly when VITE_SENTRY_DSN is configured at build time.
 * Scrubs authorization tokens, query secrets, and email-like strings before
 * dispatching unhandled errors to Sentry's Envelope endpoint via sendBeacon/fetch.
 */

export interface ParsedSentryDsn {
  envelopeUrl: string;
  publicKey: string;
  projectId: string;
}

const SECRET_RE =
  /(bearer\s+[a-z0-9._~+/=-]{8,}|kvk_[a-z0-9_-]{8,}|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/gi;

export function parseSentryDsn(rawDsn: string | undefined): ParsedSentryDsn | null {
  if (!rawDsn || !rawDsn.trim()) return null;
  try {
    const parsed = new URL(rawDsn.trim());
    if (parsed.protocol !== 'https:') return null;
    const publicKey = parsed.username;
    const segments = parsed.pathname.split('/').filter(Boolean);
    const projectId = segments[segments.length - 1];
    if (!publicKey || !projectId || !/^\d+$/.test(projectId)) return null;
    const basePath = segments.slice(0, -1).join('/');
    const prefix = basePath ? `/${basePath}` : '';
    return {
      envelopeUrl: `${parsed.origin}${prefix}/api/${projectId}/envelope/`,
      publicKey,
      projectId,
    };
  } catch {
    return null;
  }
}

export function scrubBrowserMessage(input: string): string {
  return input.replace(SECRET_RE, '[REDACTED]').slice(0, 1000);
}

export function buildSentryEnvelope(
  dsn: ParsedSentryDsn,
  params: {
    message: string;
    stack?: string;
    environment?: string;
    release?: string;
    urlPath?: string;
  },
): string {
  const eventId =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().replace(/-/g, '')
      : `${Date.now().toString(16)}${Math.random().toString(16).slice(2, 18)}`
          .padEnd(32, '0')
          .slice(0, 32);

  const header = JSON.stringify({
    event_id: eventId,
    dsn: `https://${dsn.publicKey}@${new URL(dsn.envelopeUrl).host}/${dsn.projectId}`,
    sent_at: new Date().toISOString(),
  });

  const itemHeader = JSON.stringify({ type: 'event' });
  const payload = JSON.stringify({
    event_id: eventId,
    level: 'error',
    platform: 'javascript',
    environment: params.environment || 'production',
    release: params.release || undefined,
    message: scrubBrowserMessage(params.message),
    request: params.urlPath ? { url: params.urlPath } : undefined,
    extra: params.stack ? { stack: scrubBrowserMessage(params.stack) } : undefined,
  });

  return `${header}\n${itemHeader}\n${payload}`;
}

let initialized = false;

export function initFrontendObservability(options?: {
  dsn?: string;
  environment?: string;
  release?: string;
}): boolean {
  if (initialized || typeof window === 'undefined') return false;
  const parsed = parseSentryDsn(options?.dsn);
  if (!parsed) return false;
  initialized = true;

  const dispatch = (message: string, stack?: string) => {
    const body = buildSentryEnvelope(parsed, {
      message,
      stack,
      environment: options?.environment,
      release: options?.release,
      urlPath: window.location.pathname,
    });
    const url = `${parsed.envelopeUrl}?sentry_key=${encodeURIComponent(parsed.publicKey)}&sentry_version=7`;
    if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
      navigator.sendBeacon(url, body);
      return;
    }
    void fetch(url, { method: 'POST', body, keepalive: true }).catch(() => undefined);
  };

  window.addEventListener('error', (event) => {
    const errorValue: unknown = event.error;
    const stack = errorValue instanceof Error ? errorValue.stack : undefined;
    dispatch(event.message || 'Unhandled window error', stack);
  });

  window.addEventListener('unhandledrejection', (event) => {
    const reason: unknown = event.reason;
    const message =
      reason instanceof Error
        ? reason.message
        : typeof reason === 'string'
          ? reason
          : 'Unhandled promise rejection';
    dispatch(message, reason instanceof Error ? reason.stack : undefined);
  });

  return true;
}
