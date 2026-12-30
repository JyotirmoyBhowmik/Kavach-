import { expect, type Page } from '@playwright/test';
import { generateTotpCode } from './totp';

export interface E2ECredentials {
  email: string;
  password: string;
  totpSecret: string;
  tenantSlug: string;
  role: 'admin' | 'analyst' | 'remediator' | 'executive' | 'auditor';
}

export const E2E_ACCOUNTS: Record<string, E2ECredentials> = {
  tenantAAdmin: {
    email: process.env.E2E_TENANT_A_ADMIN_EMAIL || 'admin@acme-fintech.kavach.example.com',
    password: process.env.E2E_TENANT_A_ADMIN_PASSWORD || 'KavachE2E!Admin#2026',
    totpSecret: process.env.E2E_TENANT_A_ADMIN_TOTP || 'JBSWY3DPEHPK3PXP',
    tenantSlug: 'acme-fintech',
    role: 'admin',
  },
  tenantAAnalyst: {
    email: process.env.E2E_TENANT_A_ANALYST_EMAIL || 'analyst@acme-fintech.kavach.example.com',
    password: process.env.E2E_TENANT_A_ANALYST_PASSWORD || 'KavachE2E!Analyst#2026',
    totpSecret: process.env.E2E_TENANT_A_ANALYST_TOTP || 'KRSXG5CTMVRXEZLU',
    tenantSlug: 'acme-fintech',
    role: 'analyst',
  },
  tenantBAdmin: {
    email: process.env.E2E_TENANT_B_ADMIN_EMAIL || 'admin@meridian-health.kavach.example.com',
    password: process.env.E2E_TENANT_B_ADMIN_PASSWORD || 'KavachE2E!TenantB#2026',
    totpSecret: process.env.E2E_TENANT_B_ADMIN_TOTP || 'MFRGGZDFMZTWQ2LK',
    tenantSlug: 'meridian-health',
    role: 'admin',
  },
};

export const API_BASE_URL = process.env.E2E_API_BASE_URL || 'http://127.0.0.1:8000';
export const IS_LIVE_API = process.env.E2E_LIVE_API === '1';

/**
 * Performs the full browser login journey including the TOTP MFA challenge screen.
 */
export async function loginWithMfa(page: Page, account: E2ECredentials): Promise<void> {
  await page.goto('/');
  await expect(page.locator('#login-email')).toBeVisible();

  await page.locator('#login-email').fill(account.email);
  await page.locator('#login-password').fill(account.password);
  await page.getByRole('button', { name: /continue|sign in/i }).click();

  // Wait for MFA verification step when MFA is required for the account
  const mfaInput = page.locator('#mfa-code-input');
  await expect(mfaInput).toBeVisible({ timeout: 10_000 });

  const totpCode = generateTotpCode(account.totpSecret);
  await mfaInput.fill(totpCode);
  await page.getByRole('button', { name: /verify and sign in/i }).click();

  // Confirm authenticated shell renders
  await expect(page.getByRole('button', { name: /sign out/i })).toBeVisible({ timeout: 15_000 });
}

/**
 * Signs out cleanly via the workspace sidebar/header button.
 */
export async function signOut(page: Page): Promise<void> {
  await page.getByRole('button', { name: /sign out/i }).click();
  await expect(page.locator('#login-email')).toBeVisible({ timeout: 10_000 });
}

/**
 * Navigates to a top-level section in the Kavach workspace navigation bar.
 */
export async function navigateToSection(page: Page, label: RegExp | string): Promise<void> {
  const navButton = page.getByRole('button', { name: label }).first();
  await expect(navButton).toBeVisible({ timeout: 10_000 });
  await navButton.click();
}
