import { useState, type FormEvent } from 'react';
import { Check, Copy } from 'lucide-react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import { slugifyTenantName } from '../lib/platformDomain';
import type { TenantOnboardInput, TenantOnboardResult } from '../types/api';

interface CreateTenantModalProps {
  onClose: () => void;
  onCreate: (input: TenantOnboardInput) => Promise<TenantOnboardResult>;
}

export function CreateTenantModal({ onClose, onCreate }: CreateTenantModalProps) {
  const [tenantName, setTenantName] = useState('');
  const [tenantSlug, setTenantSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [adminEmail, setAdminEmail] = useState('');
  const [adminFullName, setAdminFullName] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [onboardResult, setOnboardResult] = useState<TenantOnboardResult | null>(null);
  const [copiedInvite, setCopiedInvite] = useState(false);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setCreateError(null);
    if (tenantName.trim().length < 2) {
      setCreateError('Tenant name must be at least 2 characters.');
      return;
    }
    if (!/^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$/.test(tenantSlug.trim())) {
      setCreateError('Slug must contain 3-80 lowercase letters, numbers, or hyphens.');
      return;
    }
    if (!adminEmail.includes('@') || adminFullName.trim().length < 2) {
      setCreateError('Provide a valid initial tenant admin email and full name.');
      return;
    }
    setCreating(true);
    try {
      const created = await onCreate({
        name: tenantName.trim(),
        slug: tenantSlug.trim(),
        admin_email: adminEmail.trim(),
        admin_full_name: adminFullName.trim(),
      });
      setOnboardResult(created);
      setCopiedInvite(false);
    } catch (err) {
      setCreateError(extractApiErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const copyInviteUrl = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedInvite(true);
    } catch {
      setCopiedInvite(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-tenant-heading"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-lg rounded-lg border border-slate-200 bg-white p-6">
        <h2 id="create-tenant-heading" className="text-lg font-bold text-slate-900">
          Create tenant
        </h2>
        <p className="mt-1 text-xs text-slate-600">
          Provisions an isolated tenant, default domain/group, and an expiring onboarding invite
          link.
        </p>

        {onboardResult ? (
          <div className="mt-5 space-y-4">
            <div className="rounded-md border border-emerald-200 bg-emerald-50 p-4 text-sm text-emerald-900">
              Tenant <span className="font-semibold">{onboardResult.tenant.name}</span> created
              successfully.
            </div>
            {onboardResult.invite.invite_url && (
              <div>
                <p className="text-xs font-medium text-slate-700">
                  Initial tenant admin invite link ({onboardResult.invite.email})
                </p>
                <div className="mt-1.5 flex items-center gap-2">
                  <input
                    type="text"
                    readOnly
                    value={onboardResult.invite.invite_url}
                    aria-label="Onboarding invite URL"
                    className="w-full rounded-md border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800"
                  />
                  <button
                    type="button"
                    onClick={() => void copyInviteUrl(onboardResult.invite.invite_url ?? '')}
                    className="inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                  >
                    {copiedInvite ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            )}
            <div className="flex justify-end">
              <button
                type="button"
                onClick={onClose}
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                Done
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
            {createError && (
              <div
                role="alert"
                className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
              >
                {createError}
              </div>
            )}
            <div>
              <label
                htmlFor="create-tenant-name"
                className="block text-xs font-medium text-slate-700"
              >
                Organization name
              </label>
              <input
                id="create-tenant-name"
                type="text"
                required
                value={tenantName}
                onChange={(e) => {
                  const val = e.target.value;
                  setTenantName(val);
                  if (!slugTouched) setTenantSlug(slugifyTenantName(val));
                }}
                placeholder="e.g. Meridian Cloud Security"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
            <div>
              <label
                htmlFor="create-tenant-slug"
                className="block text-xs font-medium text-slate-700"
              >
                Tenant slug
              </label>
              <input
                id="create-tenant-slug"
                type="text"
                required
                value={tenantSlug}
                onChange={(e) => {
                  setSlugTouched(true);
                  setTenantSlug(e.target.value.toLowerCase());
                }}
                placeholder="meridian-cloud"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
              />
            </div>
            <div>
              <label
                htmlFor="create-admin-email"
                className="block text-xs font-medium text-slate-700"
              >
                Initial tenant admin email
              </label>
              <input
                id="create-admin-email"
                type="email"
                required
                value={adminEmail}
                onChange={(e) => {
                  setAdminEmail(e.target.value);
                }}
                placeholder="security-admin@customer.com"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
            <div>
              <label
                htmlFor="create-admin-name"
                className="block text-xs font-medium text-slate-700"
              >
                Initial tenant admin full name
              </label>
              <input
                id="create-admin-name"
                type="text"
                required
                value={adminFullName}
                onChange={(e) => {
                  setAdminFullName(e.target.value);
                }}
                placeholder="Priya Nair"
                className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="min-h-10 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creating}
                className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                {creating ? 'Creating…' : 'Create tenant'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
