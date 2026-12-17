const HEALTH_ROOT_PATHS: readonly string[] = ['/live', '/health', '/ready'];
const REPEATED_API_V1_PREFIX_RE = /^(?:\/api\/v1)+(?=\/|$)/i;
const DOUBLED_API_V1_RE = /\/api\/v1\/api\/v1(?:\/|$)/i;

export function normalizeApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return '';
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    // Allow relative path stripping below if a bare prefix was passed.
  }

  return trimmed.replace(REPEATED_API_V1_PREFIX_RE, '').replace(/\/+$/, '');
}

export function validateApiBaseUrl(rawUrl: string): {
  valid: boolean;
  normalized: string;
  error: string | null;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a valid http:// or https:// API origin (for example, http://localhost:8000).',
    };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalized: '',
        error: 'Only http:// and https:// origins are permitted.',
      };
    }
    return {
      valid: true,
      normalized: parsed.origin,
      error: null,
    };
  } catch {
    return {
      valid: false,
      normalized: '',
      error: 'Malformed URL. Use the format http://localhost:8000.',
    };
  }
}

export function getConfiguredApiBaseUrl(): string {
  const raw = import.meta.env.VITE_API_BASE_URL;
  return typeof raw === 'string' ? normalizeApiBaseUrl(raw) : '';
}

function splitPathAndSuffix(path: string): { pathname: string; suffix: string } {
  const normalizedInput = path.startsWith('/') ? path : `/${path}`;
  const queryIdx = normalizedInput.indexOf('?');
  const hashIdx = normalizedInput.indexOf('#');
  let splitAt = -1;
  if (queryIdx !== -1 && hashIdx !== -1) {
    splitAt = Math.min(queryIdx, hashIdx);
  } else if (queryIdx !== -1) {
    splitAt = queryIdx;
  } else if (hashIdx !== -1) {
    splitAt = hashIdx;
  }

  if (splitAt === -1) {
    return { pathname: normalizedInput, suffix: '' };
  }
  return {
    pathname: normalizedInput.slice(0, splitAt) || '/',
    suffix: normalizedInput.slice(splitAt),
  };
}

export function resolveApiUrl(baseUrl: string, path: string): string {
  const origin = normalizeApiBaseUrl(baseUrl);
  const { pathname, suffix } = splitPathAndSuffix(path);
  const cleanPathname = pathname.replace(/\/{2,}/g, '/');

  if (HEALTH_ROOT_PATHS.includes(cleanPathname)) {
    return `${origin}${cleanPathname}${suffix}`;
  }

  const strippedPath = cleanPathname.replace(REPEATED_API_V1_PREFIX_RE, '');
  const apiPathname = strippedPath ? `/api/v1${strippedPath}` : '/api/v1';
  const resolved = `${origin}${apiPathname}${suffix}`;

  if (DOUBLED_API_V1_RE.test(resolved)) {
    throw new Error(`Resolved API URL contains duplicate /api/v1 prefix: ${resolved}`);
  }
  return resolved;
}
