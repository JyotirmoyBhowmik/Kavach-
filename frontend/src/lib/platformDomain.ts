import type { ActingSessionState, PlatformTenantCounts } from '../types/api';

export function isTenantPendingDelete(
  tenant: Pick<PlatformTenantCounts, 'status' | 'deleted_at'>,
): boolean {
  return tenant.status.toLowerCase() === 'pending_delete' || Boolean(tenant.deleted_at);
}

export function isTenantSuspended(
  tenant: Pick<PlatformTenantCounts, 'status' | 'is_active'>,
): boolean {
  return tenant.status.toLowerCase() === 'suspended' || (!tenant.is_active && tenant.status.toLowerCase() !== 'pending_delete');
}

export function isActingSessionExpired(
  session: Pick<ActingSessionState, 'expires_at'>,
  nowMs = Date.now(),
): boolean {
  const expiresMs = Date.parse(session.expires_at);
  if (Number.isNaN(expiresMs)) return true;
  return expiresMs <= nowMs;
}

export function getActingRemainingSeconds(
  expiresAtIso: string,
  nowMs = Date.now(),
): number {
  const expiresMs = Date.parse(expiresAtIso);
  if (Number.isNaN(expiresMs)) return 0;
  return Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
}

export function formatActingRemaining(
  expiresAtIso: string,
  nowMs = Date.now(),
): string {
  const remaining = getActingRemainingSeconds(expiresAtIso, nowMs);
  if (remaining <= 0) return '00:00';
  const mins = Math.floor(remaining / 60);
  const secs = remaining % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function validateActAsInput(input: {
  tenantId: string;
  reason: string;
  readOnly: boolean;
}): string | null {
  if (!input.tenantId.trim()) {
    return 'Select a target tenant.';
  }
  const cleanReason = input.reason.trim();
  if (cleanReason.length < 3) {
    return input.readOnly
      ? 'Enter a short audit reason (minimum 3 characters).'
      : 'Write-enabled acting sessions require a descriptive audit reason (minimum 3 characters).';
  }
  return null;
}

export function validateSuspendReason(reason: string): string | null {
  const clean = reason.trim();
  if (clean.length < 3) {
    return 'Provide a suspension reason (minimum 3 characters).';
  }
  return null;
}

export function slugifyTenantName(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 78);
}

export type TenantStatusFilter = 'all' | 'active' | 'suspended' | 'pending_delete';

export function filterPlatformTenants(
  tenants: readonly PlatformTenantCounts[],
  query: string,
  statusFilter: TenantStatusFilter,
): PlatformTenantCounts[] {
  const q = query.trim().toLowerCase();
  return tenants.filter((item) => {
    const pendingDelete = isTenantPendingDelete(item);
    const suspended = isTenantSuspended(item);
    if (statusFilter === 'active' && (suspended || pendingDelete)) return false;
    if (statusFilter === 'suspended' && !suspended) return false;
    if (statusFilter === 'pending_delete' && !pendingDelete) return false;
    if (!q) return true;
    return item.name.toLowerCase().includes(q) || item.slug.toLowerCase().includes(q);
  });
}
