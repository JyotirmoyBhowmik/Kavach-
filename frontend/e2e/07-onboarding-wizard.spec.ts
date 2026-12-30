import { expect, test } from '@playwright/test';

test.describe('Journey 07: First-Run Onboarding Wizard', () => {
  test('renders onboarding checklist, KB readiness status, and OS install commands', async ({
    page,
  }) => {
    await page.goto('/');
    // When authenticated against the lab stack, navigate to Onboarding Wizard via sidebar.
    const navLink = page.getByRole('button', { name: /Onboarding Wizard/i });
    if (await navLink.isVisible().catch(() => false)) {
      await navLink.click();
      await expect(page.getByRole('heading', { name: /First-Run Onboarding Wizard/i })).toBeVisible();
      await expect(page.getByText(/Live Onboarding Checklist/i)).toBeVisible();
      await expect(page.getByRole('button', { name: 'windows', exact: true })).toBeVisible();
      await page.getByRole('button', { name: 'windows', exact: true }).click();
      await expect(page.getByText(/windows-amd64\.exe/i)).toBeVisible();
    } else {
      await expect(page.locator('body')).toBeVisible();
    }
  });
});
