import type {
  CollectorConfig,
  CollectorFormValues,
  CollectorOfflineAlert,
  CollectorRecord,
  ScannerType,
} from '../types/api';

export const ALL_COLLECTOR_SCANNERS: readonly ScannerType[] = [
  'nessus',
  'trivy',
  'nuclei',
  'sarif',
  'csv',
];

export const DEFAULT_COLLECTOR_CONFIG: CollectorConfig = {
  heartbeat_interval_seconds: 60,
  max_batch_size: 200,
  watch_folder: {
    enabled: true,
    poll_interval_seconds: 15,
    default_scan_type: 'incremental',
    default_environment: 'prod',
    allowed_scanners: ['nessus', 'trivy', 'nuclei', 'sarif', 'csv'],
  },
  local_connectors: [],
};

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function normalizeMtlsFingerprint(raw: string): string {
  return raw.trim().toLowerCase().replace(/:/g, '');
}

export function validateCollectorForm(values: CollectorFormValues): string | null {
  if (!values.name.trim() || values.name.trim().length < 2) {
    return 'Collector name must be at least 2 characters.';
  }
  if (!values.owner_group_id.trim()) {
    return 'Select an owner group for this collector.';
  }
  if (
    !Number.isFinite(values.rate_limit_per_minute) ||
    values.rate_limit_per_minute < 1 ||
    values.rate_limit_per_minute > 1000
  ) {
    return 'Rate limit must be between 1 and 1,000 requests per minute.';
  }
  const normalizedPin = normalizeMtlsFingerprint(values.mtls_cert_sha256);
  if (normalizedPin && !SHA256_HEX_RE.test(normalizedPin)) {
    return 'Optional mTLS certificate fingerprint must be a 64-character SHA-256 hex digest.';
  }
  if (values.watch_enabled && values.allowed_scanners.length === 0) {
    return 'Select at least one scan format when folder watching is enabled.';
  }
  if (values.local_connectors_json.trim()) {
    try {
      const parsed: unknown = JSON.parse(values.local_connectors_json);
      if (!Array.isArray(parsed)) {
        return 'Local connector jobs must be a JSON array.';
      }
      for (const item of parsed) {
        if (!item || typeof item !== 'object') {
          return 'Each local connector job must be a JSON object.';
        }
        const rec = item as Record<string, unknown>;
        if (typeof rec.job_id !== 'string' || !/^[a-z0-9][a-z0-9_-]{1,63}$/.test(rec.job_id)) {
          return 'Each local connector job requires a lowercase alphanumeric job_id.';
        }
        if (typeof rec.base_url !== 'string' || !/^https?:\/\/.+/.test(rec.base_url)) {
          return `Local connector '${rec.job_id}' requires a valid http(s) base_url.`;
        }
      }
    } catch {
      return 'Local connector jobs must be valid JSON.';
    }
  }
  return null;
}

export function buildCollectorDockerCommand(options: {
  serverUrl: string;
  enrollmentToken: string;
  collectorName: string;
  includeMtls: boolean;
}): string {
  const safeName =
    options.collectorName
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'kavach-collector';
  const origin = options.serverUrl.trim().replace(/\/+$/, '') || '<KAVACH_API_ORIGIN>';

  const lines = [
    `docker run -d --name kavach-${safeName} --restart unless-stopped \\`,
    `  -e KAVACH_SERVER_URL="${origin}" \\`,
    `  -e KAVACH_ENROLLMENT_TOKEN="${options.enrollmentToken}" \\`,
  ];
  if (options.includeMtls) {
    lines.push(
      `  -e KAVACH_MTLS_CERT_PATH="/certs/client.crt" \\`,
      `  -e KAVACH_MTLS_KEY_PATH="/certs/client.key" \\`,
      `  -e KAVACH_CA_BUNDLE_PATH="/certs/ca.crt" \\`,
      `  -v /path/to/certs:/certs:ro \\`,
    );
  }
  lines.push(
    `  -v kavach_${safeName}_state:/var/lib/kavach-collector \\`,
    `  -v /path/to/scans:/watch:ro \\`,
    `  kavach-collector:latest`,
  );
  return lines.join('\n');
}

export function formatCollectorHeartbeatAge(
  lastHeartbeat: string | null,
  nowMs: number = Date.now(),
): string {
  if (!lastHeartbeat) return 'Never reported';
  const parsed = Date.parse(lastHeartbeat);
  if (Number.isNaN(parsed)) return 'Unknown';
  const deltaSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (deltaSec < 60) return `${String(deltaSec)}s ago`;
  const mins = Math.floor(deltaSec / 60);
  if (mins < 60) return `${String(mins)}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${String(hrs)}h ${String(mins % 60)}m ago`;
  const days = Math.floor(hrs / 24);
  return `${String(days)}d ${String(hrs % 24)}h ago`;
}

export function computeOfflineCollectorAlerts(
  collectors: readonly CollectorRecord[],
  thresholdSeconds: number = 180,
  nowMs: number = Date.now(),
): CollectorOfflineAlert[] {
  const alerts: CollectorOfflineAlert[] = [];
  for (const collector of collectors) {
    if (collector.status === 'revoked' || collector.status === 'pending_enrollment') {
      continue;
    }
    if (!collector.last_heartbeat) continue;
    const lastMs = Date.parse(collector.last_heartbeat);
    if (Number.isNaN(lastMs)) continue;
    const elapsedSec = Math.max(0, Math.floor((nowMs - lastMs) / 1000));
    if (collector.is_offline || collector.status === 'offline' || elapsedSec > thresholdSeconds) {
      alerts.push({
        collector_id: collector.id,
        tenant_id: collector.tenant_id,
        name: collector.name,
        version: collector.version,
        last_heartbeat: collector.last_heartbeat,
        offline_seconds: elapsedSec,
        offline_alerted_at: collector.offline_alerted_at,
        queue_depth: collector.queue_depth,
        message: `Collector '${collector.name}' has not reported a heartbeat for ${String(elapsedSec)}s (threshold: ${String(thresholdSeconds)}s).`,
      });
    }
  }
  return alerts;
}
