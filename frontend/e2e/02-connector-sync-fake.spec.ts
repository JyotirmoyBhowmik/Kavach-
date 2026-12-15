import { expect, test } from '@playwright/test';
import {
  DEFAULT_FAKE_CONNECTOR_FINDINGS,
  startFakeConnectorServer,
  type FakeConnectorServerHandle,
} from './helpers/fakeConnectorServer';
import { E2E_ACCOUNTS, loginWithMfa, navigateToSection } from './helpers/kavachFixtures';

test.describe('Journey 02: Run Connector Sync Using a Fake Connector', () => {
  let fakeConnector: FakeConnectorServerHandle;

  test.beforeAll(async () => {
    fakeConnector = await startFakeConnectorServer();
  });

  test.afterAll(async () => {
    await fakeConnector.close();
  });

  test('creates a generic connector pointed at the local fake connector, triggers sync, and verifies ingested findings', async ({
    page,
  }) => {
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAdmin);
    await navigateToSection(page, /connectors/i);

    await expect(page.getByRole('heading', { name: /tenant connectors/i })).toBeVisible();

    // Open Add Connector drawer
    await page.getByRole('button', { name: /add connector/i }).click();
    await expect(page.getByRole('heading', { name: /add connector/i })).toBeVisible();

    const connectorName = `E2E Fake Scanner ${Date.now()}`;

    // Configure connector type = generic pointing to fakeConnector.url
    const typeSelect = page.getByLabel(/connector type|source type/i).first();
    if (await typeSelect.isVisible()) {
      await typeSelect.selectOption('generic');
    }
    await page.getByLabel(/connector name/i).fill(connectorName);

    const endpointInput = page.getByLabel(/base url|endpoint url|api url/i).first();
    if (await endpointInput.isVisible()) {
      await endpointInput.fill(`${fakeConnector.url}/v1/findings`);
    }

    const tokenInput = page.getByLabel(/api key|bearer token|api token/i).first();
    if (await tokenInput.isVisible()) {
      await tokenInput.fill(fakeConnector.apiKey);
    }

    await page.getByRole('button', { name: /save connector|create connector/i }).click();

    // Confirm connector appears in Tenant Connectors table
    const connectorRow = page.locator('tr', { hasText: connectorName });
    await expect(connectorRow).toBeVisible();

    // Trigger manual sync
    await connectorRow.getByRole('button', { name: /sync|run now/i }).click();

    // Open History and verify sync run transitions to completed
    await connectorRow.getByRole('button', { name: /history/i }).click();
    await expect(page.getByText(/completed/i).first()).toBeVisible({ timeout: 15_000 });

    // Navigate to Findings and verify at least one finding from the fake connector is visible with source badge
    await navigateToSection(page, /findings/i);
    await expect(page.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

    const firstFakeFinding = DEFAULT_FAKE_CONNECTOR_FINDINGS[0];
    const searchInput = page.getByPlaceholder(/search/i).first();
    await searchInput.fill(firstFakeFinding.cve_id);
    await expect(page.getByText(firstFakeFinding.cve_id).first()).toBeVisible({ timeout: 10_000 });
  });
});
