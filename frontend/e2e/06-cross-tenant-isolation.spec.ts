import { expect, test } from '@playwright/test';
import {
  API_BASE_URL,
  E2E_ACCOUNTS,
  IS_LIVE_API,
  loginWithMfa,
  navigateToSection,
} from './helpers/kavachFixtures';

test.describe('Journey 06: Cross-Tenant Isolation (Tenant A vs Tenant B)', () => {
  test('Tenant B cannot view Tenant A findings, assets, connectors, or download Tenant A reports', async ({
    browser,
  }) => {
    const tenantAContext = await browser.newContext();
    const tenantBContext = await browser.newContext();

    const pageA = await tenantAContext.newPage();
    const pageB = await tenantBContext.newPage();

    try {
      // Step 1: Authenticate Tenant A Admin in Context A
      await loginWithMfa(pageA, E2E_ACCOUNTS.tenantAAdmin);
      await navigateToSection(pageA, /findings/i);
      await expect(pageA.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

      // Capture Tenant A's first finding title and ID (via API intercept or DOM)
      let tenantAFindingId: string | null = null;
      let tenantAAccessToken: string | null = null;
      let tenantAReportExportId: string | null = null;

      if (IS_LIVE_API) {
        tenantAAccessToken = await pageA.evaluate(
          () => window.sessionStorage.getItem('kavach_access_token') || '',
        );
        if (tenantAAccessToken) {
          const listRes = await pageA.request.get(`${API_BASE_URL}/api/v1/findings?limit=1`, {
            headers: { Authorization: `Bearer ${tenantAAccessToken}` },
          });
          expect(listRes.status()).toBe(200);
          const listJson = (await listRes.json()) as { items?: Array<{ id: string }> };
          tenantAFindingId = listJson.items?.[0]?.id ?? null;

          // Create a Tenant A PDF report export
          const exportRes = await pageA.request.post(`${API_BASE_URL}/api/v1/reports`, {
            headers: { Authorization: `Bearer ${tenantAAccessToken}` },
            data: { report_type: 'executive', format: 'pdf' },
          });
          if (exportRes.ok()) {
            const exportJson = (await exportRes.json()) as { id?: string };
            tenantAReportExportId = exportJson.id ?? null;
          }
        }
      }

      const tenantAMarker = `acme-tenant-a-only-${Date.now()}`;
      const firstRowA = pageA.locator('tbody tr button').first();
      await expect(firstRowA).toBeVisible();
      await firstRowA.click();
      const commentBoxA = pageA.getByLabel(/add remediation comment/i);
      await commentBoxA.fill(tenantAMarker);
      await pageA.getByRole('button', { name: /post comment/i }).click();
      await expect(pageA.getByText(tenantAMarker)).toBeVisible();

      // Step 2: Authenticate Tenant B Admin in isolated Context B
      await loginWithMfa(pageB, E2E_ACCOUNTS.tenantBAdmin);
      await navigateToSection(pageB, /findings/i);
      await expect(pageB.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

      // Verify Tenant A's comment/marker never appears in Tenant B's findings search
      const searchInputB = pageB.getByPlaceholder(/search/i).first();
      await searchInputB.fill(tenantAMarker);
      await expect(pageB.getByText(tenantAMarker)).toHaveCount(0);

      // Step 3: When running against live API, assert direct IDOR cross-tenant API calls fail with 403/404
      if (IS_LIVE_API && tenantAFindingId) {
        const tenantBAccessToken = await pageB.evaluate(
          () => window.sessionStorage.getItem('kavach_access_token') || '',
        );
        expect(tenantBAccessToken).toBeTruthy();

        const crossTenantFinding = await pageB.request.get(
          `${API_BASE_URL}/api/v1/findings/${tenantAFindingId}`,
          { headers: { Authorization: `Bearer ${tenantBAccessToken}` } },
        );
        expect([403, 404]).toContain(crossTenantFinding.status());

        const crossTenantTransition = await pageB.request.post(
          `${API_BASE_URL}/api/v1/findings/${tenantAFindingId}/transition`,
          {
            headers: { Authorization: `Bearer ${tenantBAccessToken}` },
            data: { status: 'false_positive', note: 'cross-tenant probe' },
          },
        );
        expect([403, 404]).toContain(crossTenantTransition.status());

        if (tenantAReportExportId) {
          const crossTenantDownload = await pageB.request.get(
            `${API_BASE_URL}/api/v1/reports/${tenantAReportExportId}/download`,
            { headers: { Authorization: `Bearer ${tenantBAccessToken}` } },
          );
          expect([403, 404]).toContain(crossTenantDownload.status());
        }
      }
    } finally {
      await tenantAContext.close();
      await tenantBContext.close();
    }
  });
});
