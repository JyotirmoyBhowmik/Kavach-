import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import type {
  DomainListResponse,
  DomainRecord,
  GroupListResponse,
  GroupRecord,
  Role,
  TenantInviteCreateInput,
  TenantInviteResponse,
  TenantResponse,
  TenantSettings,
  UserSummary,
} from '../types/api';

export interface TenantGovernanceHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  tenantSettings: TenantResponse | null;
  domains: DomainRecord[];
  groups: GroupRecord[];
  setTenantSettings: Dispatch<SetStateAction<TenantResponse | null>>;
  setDomains: Dispatch<SetStateAction<DomainRecord[]>>;
  setGroups: Dispatch<SetStateAction<GroupRecord[]>>;
}

export function useTenantGovernanceActions(args: TenantGovernanceHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    tenantSettings,
    domains,
    groups,
    setTenantSettings,
    setDomains,
    setGroups,
  } = args;

  const stateRef = useRef({ tenantSettings, domains, groups });
  stateRef.current = { tenantSettings, domains, groups };

  const refreshTenantSettings = useCallback(async (): Promise<TenantResponse | null> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return stateRef.current.tenantSettings;
    }
    const resp = await apiClient.requestJson<TenantResponse>('/api/v1/tenants/current/settings');
    setTenantSettings(resp);
    return resp;
  }, [apiBase, apiClient, setTenantSettings]);

  const updateTenantSettings = useCallback(
    async (payload: Partial<TenantSettings>): Promise<TenantResponse> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<TenantResponse>(
          '/api/v1/tenants/current/settings',
          {
            method: 'PATCH',
            json: payload,
          },
        );
        setTenantSettings(updated);
        return updated;
      }
      if (!user) throw new Error('Authentication required.');
      const now = new Date().toISOString();
      const updated: TenantResponse = {
        id: user.organization_id,
        name: 'Development Tenant',
        slug: 'dev-tenant',
        is_active: true,
        settings: { ...(tenantSettings?.settings ?? {}), ...payload },
        created_at: tenantSettings?.created_at ?? now,
        updated_at: now,
      };
      setTenantSettings(updated);
      return updated;
    },
    [apiClient, setTenantSettings, tenantSettings, user],
  );

  const createTenantInvite = useCallback(
    async (input: TenantInviteCreateInput): Promise<TenantInviteResponse> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<TenantInviteResponse>('/api/v1/tenants/current/invites', {
          method: 'POST',
          json: {
            email: input.email.trim().toLowerCase(),
            full_name: input.full_name.trim(),
            role: input.role,
          },
        });
      }
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can create tenant invitations.');
      }
      const now = new Date();
      return {
        id: `inv-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        email: input.email.trim().toLowerCase(),
        full_name: input.full_name.trim(),
        role: input.role,
        invite_url: null,
        expires_at: new Date(now.getTime() + 7 * 86_400_000).toISOString(),
        accepted_at: null,
        created_at: now.toISOString(),
      };
    },
    [apiClient, user],
  );

  const refreshDomains = useCallback(async (): Promise<DomainRecord[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return stateRef.current.domains;
    }
    const resp = await apiClient.requestJson<DomainListResponse>('/api/v1/domains');
    setDomains(resp.items);
    return resp.items;
  }, [apiBase, apiClient, setDomains]);

  const createDomain = useCallback(
    async (input: { name: string; slug: string; description?: string }): Promise<DomainRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<DomainRecord>('/api/v1/domains', {
          method: 'POST',
          json: {
            name: input.name.trim(),
            slug: input.slug.trim().toLowerCase(),
            description: input.description?.trim() || null,
          },
        });
        setDomains((prev) => [created, ...prev]);
        return created;
      }
      if (!user || user.role !== 'admin')
        throw new Error('Only administrators can create domains.');
      const created: DomainRecord = {
        id: `dom-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        name: input.name.trim(),
        slug: input.slug.trim().toLowerCase(),
        description: input.description?.trim() || null,
        members: [],
        group_ids: [],
        created_at: new Date().toISOString(),
      };
      setDomains((prev) => [created, ...prev]);
      return created;
    },
    [apiClient, setDomains, user],
  );

  const assignDomainMember = useCallback(
    async (domainId: string, userId: string, role: Role): Promise<DomainRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<DomainRecord>(
          `/api/v1/domains/${encodeURIComponent(domainId)}/members`,
          { method: 'POST', json: { user_id: userId, role } },
        );
        setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
        return updated;
      }
      const existing = domains.find((d) => d.id === domainId);
      if (!existing) throw new Error('Domain not found.');
      const members = existing.members.some((m) => m.user_id === userId)
        ? existing.members.map((m) => (m.user_id === userId ? { user_id: userId, role } : m))
        : [...existing.members, { user_id: userId, role }];
      const updated = { ...existing, members };
      setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
      return updated;
    },
    [apiClient, domains, setDomains],
  );

  const refreshGroups = useCallback(
    async (domainId?: string): Promise<GroupRecord[]> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
        return stateRef.current.groups;
      }
      const qs = domainId ? `?domain_id=${encodeURIComponent(domainId)}` : '';
      const resp = await apiClient.requestJson<GroupListResponse>(`/api/v1/groups${qs}`);
      setGroups(resp.items);
      return resp.items;
    },
    [apiBase, apiClient, setGroups],
  );

  const createGroup = useCallback(
    async (input: {
      name: string;
      slug: string;
      description?: string;
      domainId?: string;
    }): Promise<GroupRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<GroupRecord>('/api/v1/groups', {
          method: 'POST',
          json: {
            name: input.name.trim(),
            slug: input.slug.trim().toLowerCase(),
            description: input.description?.trim() || null,
            domain_id: input.domainId || null,
          },
        });
        setGroups((prev) => [created, ...prev]);
        return created;
      }
      if (!user || user.role !== 'admin') throw new Error('Only administrators can create groups.');
      const created: GroupRecord = {
        id: `grp-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        domain_id: input.domainId ?? '',
        name: input.name.trim(),
        slug: input.slug.trim().toLowerCase(),
        description: input.description?.trim() || null,
        members: [],
        member_ids: [],
        created_at: new Date().toISOString(),
      };
      setGroups((prev) => [created, ...prev]);
      return created;
    },
    [apiClient, setGroups, user],
  );

  const assignGroupMember = useCallback(
    async (groupId: string, userId: string, role: Role): Promise<GroupRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<GroupRecord>(
          `/api/v1/groups/${encodeURIComponent(groupId)}/members`,
          { method: 'POST', json: { user_id: userId, role } },
        );
        setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
        return updated;
      }
      const existing = groups.find((g) => g.id === groupId);
      if (!existing) throw new Error('Group not found.');
      const member_ids = existing.member_ids.includes(userId)
        ? existing.member_ids
        : [...existing.member_ids, userId];
      const members = existing.members.some((m) => m.user_id === userId)
        ? existing.members.map((m) => (m.user_id === userId ? { user_id: userId, role } : m))
        : [...existing.members, { user_id: userId, role }];
      const updated = { ...existing, member_ids, members };
      setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
      return updated;
    },
    [apiClient, groups, setGroups],
  );

  return {
    refreshTenantSettings,
    updateTenantSettings,
    createTenantInvite,
    refreshDomains,
    createDomain,
    assignDomainMember,
    refreshGroups,
    createGroup,
    assignGroupMember,
  };
}
