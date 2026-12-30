import { expect, test } from '@playwright/test';
import { E2E_ACCOUNTS, loginWithMfa, navigateToSection } from './helpers/kavachFixtures';

test.describe('Journey 03: Triage a Finding Through to Verified', () => {
  test('walks a finding through open -> assigned -> in_progress -> fixed -> verified with comment & activity timeline', async ({
    page,
  }) => {
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAdmin);
    await navigateToSection(page, /findings/i);
    await expect(page.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

    // Filter to open findings and open the first row
    const statusFilter = page.getByLabel(/filter by workflow status/i);
    if (await statusFilter.isVisible()) {
      await statusFilter.selectOption('open');
    }

    const firstRowButton = page.locator('tbody tr button').first();
    await expect(firstRowButton).toBeVisible();
    await firstRowButton.click();

    // Confirm detail view opens with Workflow Status Transitions panel
    await expect(page.getByRole('heading', { name: /workflow status transitions/i })).toBeVisible();

    // Step 1: Transition open -> assigned
    await page.getByLabel(/transition note/i).fill('E2E triage: assigning to remediation owner');
    await page.getByRole('button', { name: /^move to assigned$/i }).click();
    await expect(page.getByRole('status')).toContainText(/transitioned to assigned/i);

    // Step 2: Post a remediation comment and verify it appears in timeline
    const commentBody = `E2E remediation plan posted at ${new Date().toISOString()}`;
    const commentBox = page.getByLabel(/add remediation comment/i);
    await commentBox.fill(commentBody);
    await page.getByRole('button', { name: /post comment/i }).click();
    await expect(page.getByText(commentBody)).toBeVisible();

    // Step 3: Transition assigned -> in_progress
    await page.getByLabel(/transition note/i).fill('Patch branch opened and canary deployed');
    await page.getByRole('button', { name: /^move to in progress$/i }).click();
    await expect(page.getByRole('status')).toContainText(/transitioned to in progress/i);

    // Step 4: Transition in_progress -> fixed
    await page.getByLabel(/transition note/i).fill('Patched in production across all replicas');
    await page.getByRole('button', { name: /^move to fixed$/i }).click();
    await expect(page.getByRole('status')).toContainText(/transitioned to fixed/i);

    // Step 5: Transition fixed -> verified
    await page.getByLabel(/transition note/i).fill('Rescan clean; verified remediation');
    await page.getByRole('button', { name: /^move to verified$/i }).click();
    await expect(page.getByRole('status')).toContainText(/transitioned to verified/i);

    // Step 6: Verify timeline contains the verified status transition
    await expect(page.getByText(/Rescan clean; verified remediation/i).first()).toBeVisible();
    await expect(page.getByText(/verified/i).first()).toBeVisible();
  });
});
