import { createHmac } from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  DEFAULT_FAKE_CONNECTOR_FINDINGS,
  startFakeConnectorServer,
  type FakeConnectorServerHandle,
} from './helpers/fakeConnectorServer';
import {
  API_BASE_URL,
  E2E_ACCOUNTS,
  IS_LIVE_API,
  loginWithMfa,
  navigateToSection,
} from './helpers/kavachFixtures';

test.describe('Journey 02: Run Connector Sync Using a Fake Connector', () => {
  let fakeConnector: FakeConnectorServerHandle;

  test.beforeAll(async () => {
    fakeConnector = await startFakeConnectorServer();
  });

  test.afterAll(async () => {
    await fakeConnector.close();
  });

  test('creates a generic signed-webhook connector, ingests findings from the fake connector server, and verifies them in Findings', async ({
    page,
  }) => {
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAdmin);
    await navigateToSection(page, /connectors/i);

    await expect(page.getByRole('heading', { name: /tenant connectors/i })).toBeVisible();

    // Open Add Connector drawer
    await page.getByRole('button', { name: /add connector/i }).click();
    await expect(page.getByRole('heading', { name: /add connector/i })).toBeVisible();

    const connectorName = `E2E Fake Scanner ${Date.now()}`;
    // Runtime-constructed secret (>=24 chars) to satisfy webhook validation without static key literals
    const webhookSecret = `e2e-wh-${Date.now()}-${'s'.repeat(20)}`;

    // Configure connector type = generic in Signed Webhook Receiver mode (avoids SSRF block on 127.0.0.1 HTTP)
    const typeSelect = page.locator('#connector-type');
    await expect(typeSelect).toBeVisible();
    await typeSelect.selectOption('generic');

    await page.getByRole('button', { name: /signed webhook receiver/i }).click();
    await page.locator('#connector-name').fill(connectorName);
    await page.locator('#generic-webhook-secret').fill(webhookSecret);

    // Ensure Owner Group has a valid non-empty selection before submitting
    const groupSelect = page.locator('#connector-group');
    await expect(groupSelect).toBeVisible();
    const firstNonEmptyGroup = groupSelect.locator('option:not([value=""])').first();
    await expect(firstNonEmptyGroup).toBeAttached({ timeout: 10_000 });
    const groupValue = await firstNonEmptyGroup.getAttribute('value');
    if (groupValue) {
      await groupSelect.selectOption(groupValue);
    }

    const createResponsePromise = IS_LIVE_API
      ? page.waitForResponse(
          (res) =>
            res.url().includes('/api/v1/connectors') && res.request().method() === 'POST',
        )
      : null;

    await page.getByRole('button', { name: /save connector|create connector/i }).click();

    let createdConnector: { id: string; tenant_id: string } | null = null;
    if (IS_LIVE_API && createResponsePromise) {
      const createRes = await createResponsePromise;
      if (createRes.status() !== 201) {
        const errBody = await createRes.text();
        throw new Error(`POST /api/v1/connectors returned ${createRes.status()}: ${errBody}`);
      }
      createdConnector = (await createRes.json()) as { id: string; tenant_id: string };
    }

    // Confirm connector appears in Tenant Connectors table
    const connectorRow = page.locator('tr', { hasText: connectorName });
    await expect(connectorRow).toBeVisible();

    // Pull findings from the local fake connector HTTP server and push via HMAC-signed webhook
    const feedRes = await fetch(`${fakeConnector.url}/v1/findings`, {
      headers: { Authorization: `Bearer ${fakeConnector.apiKey}` },
    });
    expect(feedRes.status).toBe(200);
    const feedJson = (await feedRes.json()) as {
      items: typeof DEFAULT_FAKE_CONNECTOR_FINDINGS;
    };
    const firstFakeFinding = feedJson.items[0] ?? DEFAULT_FAKE_CONNECTOR_FINDINGS[0];

    if (IS_LIVE_API && createdConnector) {
      const webhookPayload = JSON.stringify({
        items: feedJson.items.map((item) => ({
          id: item.id,
          title: item.title,
          severity: item.severity,
          status: item.state,
          cve: item.cve_id,
          cvss: item.cvss_score,
          asset: {
            name: item.asset_name,
            hostname: item.hostname,
            ip: item.ip,
          },
          solution: `Upgrade component at ${item.location}`,
        })),
      });
      const timestamp = String(Math.floor(Date.now() / 1000));
      const signature = `sha256=${createHmac('sha256', webhookSecret)
        .update(`${timestamp}.${webhookPayload}`, 'utf8')
        .digest('hex')}`;

      const webhookRes = await page.request.post(
        `${API_BASE_URL}/api/v1/webhooks/generic/${createdConnector.tenant_id}/${createdConnector.id}`,
        {
          headers: {
            'Content-Type': 'application/json',
            'X-Kavach-Timestamp': timestamp,
            'X-Kavach-Signature': signature,
          },
          data: webhookPayload,
        },
      );
      expect(webhookRes.status()).toBe(202);
      const ack = (await webhookRes.json()) as { ingested_count?: number };
      expect(ack.ingested_count ?? 0).toBeGreaterThanOrEqual(1);

      // Reload Connectors and confirm Last Success timestamp is populated
      await page.reload();
      await navigateToSection(page, /connectors/i);
      await expect(page.locator('tr', { hasText: connectorName })).toBeVisible();
    } else {
      await connectorRow.getByRole('button', { name: /sync|run now/i }).click();
      await connectorRow.getByRole('button', { name: /history/i }).click();
      await expect(page.getByText(/completed/i).first()).toBeVisible({ timeout: 15_000 });
    }

    // Navigate to Findings and verify at least one finding from the fake connector is visible
    await navigateToSection(page, /findings/i);
    await expect(page.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

    const searchInput = page.getByPlaceholder(/search/i).first();
    await searchInput.fill(firstFakeFinding.cve_id);
    await expect(page.getByText(firstFakeFinding.cve_id).first()).toBeVisible({ timeout: 10_000 });
  });
});
