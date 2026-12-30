import { expect, test } from '@playwright/test';
import { E2E_ACCOUNTS, loginWithMfa, signOut } from './helpers/kavachFixtures';
import { generateTotpCode } from './helpers/totp';

test.describe('Journey 01: Login with MFA (TOTP)', () => {
  test('rejects invalid TOTP code, accepts valid 6-digit TOTP, and persists session on reload', async ({
    page,
  }) => {
    const account = E2E_ACCOUNTS.tenantAAdmin;

    await page.goto('/');
    await expect(page.locator('#login-email')).toBeVisible();

    // Step 1: Submit primary credentials
    await page.locator('#login-email').fill(account.email);
    await page.locator('#login-password').fill(account.password);
    await page.getByRole('button', { name: /continue|sign in/i }).click();

    // Step 2: Verify MFA challenge screen appears
    const mfaInput = page.locator('#mfa-code-input');
    await expect(mfaInput).toBeVisible();

    // Step 3: Submit an invalid 6-digit code and confirm rejection
    await mfaInput.fill('000000');
    await page.getByRole('button', { name: /verify and sign in/i }).click();
    await expect(page.getByRole('alert')).toBeVisible();
    await expect(mfaInput).toBeVisible();

    // Step 4: Submit valid RFC 6238 TOTP code
    const validCode = generateTotpCode(account.totpSecret);
    await mfaInput.fill(validCode);
    await page.getByRole('button', { name: /verify and sign in/i }).click();

    // Step 5: Confirm workspace loads for authenticated tenant user
    await expect(page.getByRole('button', { name: /sign out/i })).toBeVisible();
    await expect(page.getByText(account.email, { exact: true })).toBeVisible();

    // Step 6: Reload and confirm session remains authenticated (refresh/session continuity)
    await page.reload();
    await expect(page.getByRole('button', { name: /sign out/i })).toBeVisible();

    // Step 7: Sign out cleanly
    await signOut(page);
  });

  test('can complete MFA flow via reusable helper', async ({ page }) => {
    await loginWithMfa(page, E2E_ACCOUNTS.tenantAAnalyst);
    await expect(page.getByText(E2E_ACCOUNTS.tenantAAnalyst.email, { exact: true })).toBeVisible();
  });
});
