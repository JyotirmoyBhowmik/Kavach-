import { expect, test } from '@playwright/test';
import { E2E_ACCOUNTS, loginWithMfa, navigateToSection, signOut } from './helpers/kavachFixtures';

test.describe('Journey 04: Request and Approve an Exception (4-Eyes Enforcement)', () => {
  test('analyst requests risk_accepted exception, cannot self-approve, and tenant admin approves it', async ({
    page,
  }) => {
    const exceptionReason = `Compensating WAF rule #442 active pending Q3 upgrade (${Date.now()})`;
    const expiryDate = new Date(Date.now() + 21 * 86_400_000).toISOString().slice(0, 10);

    // Step 1: Analyst logs in with MFA and opens an active finding
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAnalyst);
    await navigateToSection(page, /findings/i);
    await expect(page.getByRole('heading', { name: /findings & remediation/i })).toBeVisible();

    const statusFilter = page.getByLabel(/filter by workflow status/i);
    if (await statusFilter.isVisible()) {
      await statusFilter.selectOption('open');
    }

    const firstRowButton = page.locator('tbody tr button').first();
    await expect(firstRowButton).toBeVisible();
    const firstRowText = (await firstRowButton.innerText()).trim();
    const searchToken =
      firstRowText.match(/CVE-\d{4}-\d+/i)?.[0] ?? firstRowText.split(/[·\n]/)[0]?.trim() ?? '';
    await firstRowButton.click();

    const exceptionsSection = page.locator('section', {
      hasText: /risk acceptance & false positive exceptions/i,
    });
    await expect(
      page.getByRole('heading', { name: /risk acceptance & false positive exceptions/i }),
    ).toBeVisible();

    // Step 2: Analyst submits a risk acceptance exception request with reason and expiry date
    const typeSelect = page.getByLabel(/exception type/i).first();
    if (await typeSelect.isVisible()) {
      await typeSelect.selectOption('risk_accepted');
    }
    const expiryInput = page.locator('#ex-expiry');
    await expiryInput.fill(expiryDate);

    const reasonInput = page.locator('#ex-reason');
    await reasonInput.fill(exceptionReason);

    await page.getByRole('button', { name: /request exception|submit exception/i }).click();

    // Step 3: Verify exception appears as PENDING and requester CANNOT self-approve (4-eyes)
    await expect(exceptionsSection.getByText(exceptionReason)).toBeVisible();
    await expect(exceptionsSection.getByText('PENDING', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: /approve exception/i })).toHaveCount(0);

    // Step 4: Sign out as Analyst and sign in as Tenant Admin (different user)
    await signOut(page);
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAdmin);
    await navigateToSection(page, /findings/i);

    // Locate the same finding and open detail view
    const searchInput = page.getByPlaceholder(/search/i).first();
    if (searchToken) {
      await searchInput.fill(searchToken);
    }
    await page.locator('tbody tr button').first().click();

    // Step 5: Tenant Admin enters decision note and approves the exception
    const adminExceptionsSection = page.locator('section', {
      hasText: /risk acceptance & false positive exceptions/i,
    });
    await expect(adminExceptionsSection.getByText(exceptionReason)).toBeVisible();
    await page
      .getByLabel('Exception decision note')
      .fill('Approved by Security Admin after verifying compensating WAF controls.');
    await page.getByRole('button', { name: /approve exception/i }).click();

    // Step 6: Verify exception transitions to APPROVED and finding status updates to risk_accepted
    await expect(adminExceptionsSection.getByText('APPROVED', { exact: true })).toBeVisible();
    await expect(adminExceptionsSection.getByText(/decided by/i)).toBeVisible();
    await expect(page.getByText(/risk accepted/i).first()).toBeVisible();
  });
});
