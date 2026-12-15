import { createHmac } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

export interface FakeConnectorFinding {
  id: string;
  asset_name: string;
  hostname: string;
  ip: string;
  cve_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss_score: number;
  is_kev: boolean;
  port: number;
  protocol: string;
  location: string;
  state: 'open' | 'fixed';
}

export interface FakeConnectorServerHandle {
  url: string;
  port: number;
  apiKey: string;
  webhookSecret: string;
  requestLog: Array<{ method: string; path: string; authorized: boolean }>;
  findings: FakeConnectorFinding[];
  signWebhookPayload: (body: string) => string;
  close: () => Promise<void>;
}

export const DEFAULT_FAKE_CONNECTOR_FINDINGS: FakeConnectorFinding[] = [
  {
    id: 'fake-vuln-001',
    asset_name: 'edge-api-gateway-01',
    hostname: 'edge-api-gateway-01.acme.internal',
    ip: '10.24.10.11',
    cve_id: 'CVE-2024-3094',
    title: 'Fake Connector Sync: OpenSSL / XZ Supply-Chain Critical Exposure',
    severity: 'critical',
    cvss_score: 9.8,
    is_kev: true,
    port: 443,
    protocol: 'tcp',
    location: '/usr/lib/x86_64-linux-gnu/liblzma.so.5',
    state: 'open',
  },
  {
    id: 'fake-vuln-002',
    asset_name: 'payments-worker-02',
    hostname: 'payments-worker-02.acme.internal',
    ip: '10.24.12.44',
    cve_id: 'CVE-2024-21626',
    title: 'Fake Connector Sync: Container Runtime Breakout via FD Leak',
    severity: 'high',
    cvss_score: 8.6,
    is_kev: true,
    port: 2375,
    protocol: 'tcp',
    location: '/usr/bin/runc',
    state: 'open',
  },
];

/**
 * Starts a local HTTP server mimicking a vendor vulnerability API (Generic REST / Tenable-compatible)
 * so Playwright E2E connector sync tests run deterministically with zero external network calls.
 */
export async function startFakeConnectorServer(options?: {
  apiKey?: string;
  webhookSecret?: string;
  findings?: FakeConnectorFinding[];
}): Promise<FakeConnectorServerHandle> {
  const apiKey = options?.apiKey ?? 'fake-connector-e2e-token-01';
  const webhookSecret = options?.webhookSecret ?? 'fake-connector-hmac-secret-01';
  const findings = structuredClone(options?.findings ?? DEFAULT_FAKE_CONNECTOR_FINDINGS);
  const requestLog: Array<{ method: string; path: string; authorized: boolean }> = [];

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const method = req.method ?? 'GET';
    const path = req.url ?? '/';
    const authHeader = req.headers.authorization ?? '';
    const apiKeyHeader = String(req.headers['x-api-key'] ?? '');
    const authorized = authHeader === `Bearer ${apiKey}` || apiKeyHeader === apiKey;

    requestLog.push({ method, path, authorized });

    res.setHeader('Content-Type', 'application/json');

    if (path === '/health') {
      res.statusCode = 200;
      res.end(JSON.stringify({ status: 'ok', provider: 'fake-vms-connector' }));
      return;
    }

    if (!authorized) {
      res.statusCode = 401;
      res.end(JSON.stringify({ error: 'unauthorized_connector_key' }));
      return;
    }

    if (path.startsWith('/v1/findings')) {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          source: 'fake_connector',
          next_cursor: null,
          total: findings.length,
          items: findings,
        }),
      );
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Failed to resolve fake connector server port');
  }

  return {
    url: `http://127.0.0.1:${address.port}`,
    port: address.port,
    apiKey,
    webhookSecret,
    requestLog,
    findings,
    signWebhookPayload: (body: string) =>
      createHmac('sha256', webhookSecret).update(body, 'utf8').digest('hex'),
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
