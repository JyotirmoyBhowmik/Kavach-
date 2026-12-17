const GENERIC_BLOCKED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.svc',
  '.cluster.local',
];
const GENERIC_HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const GENERIC_IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const GENERIC_HEADER_RE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const GENERIC_FORBIDDEN_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'upgrade',
  'cookie',
  'proxy-authorization',
  'x-forwarded-for',
  'x-forwarded-host',
]);
const SAFE_JSONPATH_DANGEROUS_TOKENS = [
  '?(',
  '..',
  '@',
  '(',
  ')',
  ';',
  '`',
  '${',
  '{{',
  '}}',
  '\\',
  '__',
];
const SAFE_JSONPATH_FORBIDDEN_KEYS = new Set([
  '__proto__',
  'prototype',
  'constructor',
  '__class__',
  '__globals__',
  '__builtins__',
  '__subclasses__',
  '__dict__',
  '__mro__',
]);

export function asConfigRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

export function asTrimmedString(value: unknown): string {
  return typeof value === 'string'
    ? value.trim()
    : typeof value === 'number' || typeof value === 'boolean'
      ? String(value).trim()
      : '';
}

export function validateSafeJsonPathClient(expression: string): string | null {
  const expr = expression.trim();
  if (!expr) return 'JSONPath expression cannot be empty.';
  if (expr.length > 256) return 'JSONPath expression exceeds 256 characters.';
  for (let i = 0; i < expr.length; i += 1) {
    const code = expr.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return 'JSONPath expression contains control characters.';
    }
  }
  for (const token of SAFE_JSONPATH_DANGEROUS_TOKENS) {
    if (expr.includes(token)) return `Unsafe JSONPath construct "${token}" is not permitted.`;
  }
  if (!expr.startsWith('$')) return 'JSONPath expression must start with "$".';
  let pos = 1;
  let segments = 0;
  let wildcards = 0;
  while (pos < expr.length) {
    segments += 1;
    if (segments > 16) return 'JSONPath expression exceeds maximum depth of 16 segments.';
    const ch = expr.charAt(pos);
    if (ch === '.') {
      pos += 1;
      const start = pos;
      while (pos < expr.length && /[A-Za-z0-9_-]/.test(expr.charAt(pos))) pos += 1;
      if (pos === start) return `Expected property name after '.' at position ${String(start)}.`;
      const key = expr.slice(start, pos);
      if (key.includes('__') || SAFE_JSONPATH_FORBIDDEN_KEYS.has(key.toLowerCase())) {
        return `Property "${key}" is blocked in safe JSONPath expressions.`;
      }
    } else if (ch === '[') {
      pos += 1;
      if (pos >= expr.length) return 'Unclosed "[" in JSONPath expression.';
      const nextCh = expr.charAt(pos);
      if (nextCh === '*') {
        if (expr.charAt(pos + 1) !== ']') return 'Wildcard must be written as "[*]".';
        wildcards += 1;
        if (wildcards > 2) return 'At most 2 "[*]" wildcards are permitted per expression.';
        pos += 2;
      } else if (nextCh === "'" || nextCh === '"') {
        const quote = nextCh;
        pos += 1;
        const start = pos;
        while (pos < expr.length && expr.charAt(pos) !== quote) pos += 1;
        if (pos >= expr.length || expr.charAt(pos + 1) !== ']') {
          return 'Unclosed quoted bracket key in JSONPath expression.';
        }
        const key = expr.slice(start, pos);
        if (!key || key.includes('__') || SAFE_JSONPATH_FORBIDDEN_KEYS.has(key.toLowerCase())) {
          return `Bracket key "${key}" is invalid or blocked.`;
        }
        pos += 2;
      } else {
        const start = pos;
        while (pos < expr.length && /\d/.test(expr.charAt(pos))) pos += 1;
        if (pos === start || expr.charAt(pos) !== ']') {
          return 'Bracket index must be a non-negative integer, quoted key, or "*".';
        }
        pos += 1;
      }
    } else {
      return `Unexpected character "${ch}" at position ${String(pos)} in JSONPath expression.`;
    }
  }
  return null;
}

export function validateGenericAllowedHostClient(rawHost: string): string | null {
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return 'Host cannot be empty.';
  if (/[*/:@\s]/.test(host)) {
    return `Host "${rawHost}" cannot include wildcards, schemes, ports, or paths.`;
  }
  if (host === 'localhost' || GENERIC_BLOCKED_HOST_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return `Internal or loopback host "${host}" is blocked.`;
  }
  if (GENERIC_IPV4_RE.test(host) || host.includes(':')) {
    return `Direct IP address "${host}" is blocked; specify a public DNS hostname.`;
  }
  if (!GENERIC_HOSTNAME_RE.test(host)) return `Host "${host}" is not a valid public DNS hostname.`;
  return null;
}

export function validateGenericConnectorConfigClient(
  config: Record<string, unknown>,
): string | null {
  const mode = asTrimmedString(config.mode || 'rest_pull').toLowerCase();
  if (!['rest_pull', 'webhook', 'file_fetch'].includes(mode)) {
    return `Unsupported generic connector mode "${mode}". Allowed: rest_pull, webhook, file_fetch.`;
  }
  if (!config.mapping || typeof config.mapping !== 'object' || Array.isArray(config.mapping)) {
    return 'Generic connector requires a "mapping" object with records_path and field_mapping.';
  }
  const mapObj = asConfigRecord(config.mapping);
  const recordsPath = asTrimmedString(mapObj.records_path) || '$';
  const recErr = validateSafeJsonPathClient(recordsPath);
  if (recErr) return `Invalid mapping.records_path: ${recErr}`;

  if (
    !mapObj.field_mapping ||
    typeof mapObj.field_mapping !== 'object' ||
    Array.isArray(mapObj.field_mapping)
  ) {
    return 'mapping.field_mapping must be an object mapping canonical fields to safe JSONPath expressions.';
  }
  const fm = asConfigRecord(mapObj.field_mapping);
  if (!asTrimmedString(fm.source_finding_id))
    return 'mapping.field_mapping must define "source_finding_id".';
  if (!asTrimmedString(fm.title)) return 'mapping.field_mapping must define "title".';
  if (
    !asTrimmedString(fm.asset_name) &&
    !asTrimmedString(fm.hostname) &&
    !asTrimmedString(fm.fqdn) &&
    !asTrimmedString(fm.ip_address)
  ) {
    return 'mapping.field_mapping must define at least one asset field (asset_name, hostname, fqdn, or ip_address).';
  }
  for (const [field, expr] of Object.entries(fm)) {
    const cleanedExpr = asTrimmedString(expr);
    if (!cleanedExpr) continue;
    const exprErr = validateSafeJsonPathClient(cleanedExpr);
    if (exprErr) return `Invalid JSONPath for mapping.field_mapping.${field}: ${exprErr}`;
  }

  const allowedHosts: string[] = [];
  if (mode === 'rest_pull' || mode === 'file_fetch') {
    if (!Array.isArray(config.allowed_hosts) || config.allowed_hosts.length === 0) {
      return 'Generic connector requires a non-empty "allowed_hosts" list of public vendor hostnames.';
    }
    for (const raw of config.allowed_hosts) {
      const candidate = asTrimmedString(raw);
      const hostErr = validateGenericAllowedHostClient(candidate);
      if (hostErr) return hostErr;
      allowedHosts.push(candidate.toLowerCase().replace(/\.+$/, ''));
    }
  }

  const authObj = asConfigRecord(config.auth);
  const authType = asTrimmedString(
    authObj.type || (mode === 'webhook' ? 'none' : 'bearer'),
  ).toLowerCase();
  if (
    !['none', 'api_key_header', 'bearer', 'basic', 'oauth_client_credentials'].includes(authType)
  ) {
    return `Unsupported auth type "${authType}".`;
  }

  if (mode === 'rest_pull') {
    if (authType === 'none') {
      return 'REST pull mode requires an auth type (api_key_header, bearer, basic, or oauth_client_credentials).';
    }
    const rawBase = asTrimmedString(config.base_url);
    if (!rawBase) return 'REST pull mode requires "base_url".';
    try {
      const parsed = new URL(rawBase);
      if (parsed.protocol !== 'https:') return 'base_url must use https://.';
      if (!allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return `base_url host "${parsed.hostname}" must appear in allowed_hosts.`;
      }
    } catch {
      return 'base_url must be a valid https:// URL.';
    }
    const endpointPath = asTrimmedString(config.endpoint_path || '/');
    if (!endpointPath.startsWith('/') || endpointPath.includes('://')) {
      return 'endpoint_path must be a relative path starting with "/".';
    }
    const pagObj = asConfigRecord(config.pagination);
    const pagStyle = asTrimmedString(pagObj.style || 'none').toLowerCase();
    if (
      !['none', 'cursor', 'page_number', 'offset', 'next_url', 'link_header'].includes(pagStyle)
    ) {
      return `Unsupported pagination style "${pagStyle}".`;
    }
    if (pagStyle === 'cursor') {
      const err = validateSafeJsonPathClient(asTrimmedString(pagObj.cursor_path));
      if (err) return `Invalid pagination.cursor_path: ${err}`;
    }
    if (pagStyle === 'next_url') {
      const err = validateSafeJsonPathClient(asTrimmedString(pagObj.next_url_path));
      if (err) return `Invalid pagination.next_url_path: ${err}`;
    }
  } else if (mode === 'file_fetch') {
    const rawFile = asTrimmedString(config.file_url);
    if (!rawFile) return 'File fetch mode requires "file_url".';
    try {
      const parsed = new URL(rawFile);
      if (parsed.protocol !== 'https:') return 'file_url must use https://.';
      if (!allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return `file_url host "${parsed.hostname}" must appear in allowed_hosts.`;
      }
    } catch {
      return 'file_url must be a valid https:// URL.';
    }
    const fileFmt = asTrimmedString(config.file_format || 'json').toLowerCase();
    if (fileFmt !== 'json' && fileFmt !== 'csv') return 'file_format must be "json" or "csv".';
  }

  if (authType === 'api_key_header') {
    const headerName = asTrimmedString(authObj.header_name || 'X-API-Key');
    if (
      !GENERIC_HEADER_RE.test(headerName) ||
      GENERIC_FORBIDDEN_HEADERS.has(headerName.toLowerCase())
    ) {
      return `API key header "${headerName}" is invalid or restricted.`;
    }
  } else if (authType === 'oauth_client_credentials') {
    const tokenUrl = asTrimmedString(authObj.token_url);
    if (!tokenUrl) return 'OAuth client credentials auth requires auth.token_url.';
    try {
      const parsed = new URL(tokenUrl);
      if (parsed.protocol !== 'https:' || !allowedHosts.includes(parsed.hostname.toLowerCase())) {
        return 'auth.token_url must use https:// and match a host in allowed_hosts.';
      }
    } catch {
      return 'auth.token_url must be a valid https:// URL.';
    }
  }
  return null;
}
