import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { E2E_ACCOUNTS, loginWithMfa, navigateToSection } from './helpers/kavachFixtures';

test.describe('Journey 05: Executive Dashboard & Report Export (CSV + PDF)', () => {
  test('renders dashboards with accessible data-table toggle and exports valid CSV and PDF reports', async ({
    page,
  }) => {
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAdmin);
    await navigateToSection(page, /executive/i);

    await expect(page.getByRole('heading', { name: /executive|dashboard/i }).first()).toBeVisible();

    // Step 1: Verify accessible chart alternative (Data Table toggle)
    const tableToggle = page.getByRole('button', { name: /table|data table/i }).first();
    if (await tableToggle.isVisible()) {
      await tableToggle.click();
      await expect(page.locator('table').first()).toBeVisible();
    }

    // Step 2: Trigger CSV export download and verify CSV header/content
    const csvDownloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /stream csv|export csv/i }).first().click();
    const csvDownload = await csvDownloadPromise;
    expect(csvDownload.suggestedFilename().toLowerCase()).toContain('.csv');

    const csvPath = await csvDownload.path();
    expect(csvPath).toBeTruthy();
    if (csvPath) {
      const csvContent = await readFile(csvPath, 'utf8');
      expect(csvContent.length).toBeGreaterThan(20);
      expect(csvContent.toLowerCase()).toMatch(/severity|finding|status|sla/);
    }

    // Step 3: Trigger PDF export download and verify valid PDF header bytes (%PDF-)
    const pdfDownloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /export pdf/i }).first().click();
    const pdfDownload = await pdfDownloadPromise;
    expect(pdfDownload.suggestedFilename().toLowerCase()).toContain('.pdf');

    const pdfPath = await pdfDownload.path();
    expect(pdfPath).toBeTruthy();
    if (pdfPath) {
      const pdfBytes = await readFile(pdfPath);
      expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
      expect(pdfBytes.byteLength).toBeGreaterThan(256);
    }
  });
});
