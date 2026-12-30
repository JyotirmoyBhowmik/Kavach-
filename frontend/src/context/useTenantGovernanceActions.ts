import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import type {
  DomainListResponse,
  DomainRecord,
  GroupListResponse,
  GroupRecord,
  OrgEntityDeleteResult,
  Role,
  TenantInviteCreateInput,
  TenantInviteListResponse,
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

  const listCurrentTenantInvites = useCallback(async (): Promise<TenantInviteResponse[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) return [];
    const resp = await apiClient.requestJson<TenantInviteListResponse>(
      '/api/v1/tenants/current/invites',
    );
    return resp.items;
  }, [apiBase, apiClient]);

  const resendCurrentTenantInvite = useCallback(
    async (inviteId: string): Promise<TenantInviteResponse> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
        throw new Error('Invite resend is only available against the live API.');
      }
      return apiClient.requestJson<TenantInviteResponse>(
        `/api/v1/tenants/current/invites/${encodeURIComponent(inviteId)}/resend`,
        { method: 'POST' },
      );
    },
    [apiBase, apiClient],
  );

  const updateDomain = useCallback(
    async (
      domainId: string,
      input: { name?: string; slug?: string; description?: string | null },
    ): Promise<DomainRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<DomainRecord>(
          `/api/v1/domains/${encodeURIComponent(domainId)}`,
          {
            method: 'PATCH',
            json: {
              ...(input.name !== undefined ? { name: input.name.trim() } : {}),
              ...(input.slug !== undefined ? { slug: input.slug.trim().toLowerCase() } : {}),
              ...(input.description !== undefined
                ? { description: input.description?.trim() || null }
                : {}),
            },
          },
        );
        setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
        return updated;
      }
      const existing = domains.find((d) => d.id === domainId);
      if (!existing) throw new Error('Domain not found.');
      const updated: DomainRecord = {
        ...existing,
        name: input.name?.trim() || existing.name,
        slug: input.slug?.trim().toLowerCase() || existing.slug,
        description:
          input.description !== undefined
            ? input.description?.trim() || null
            : existing.description,
      };
      setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
      return updated;
    },
    [apiClient, domains, setDomains],
  );

  const deleteDomain = useCallback(
    async (domainId: string, reassignToDomainId?: string): Promise<OrgEntityDeleteResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const qs = reassignToDomainId
          ? `?reassign_to_domain_id=${encodeURIComponent(reassignToDomainId)}`
          : '';
        const res = await apiClient.requestJson<OrgEntityDeleteResult>(
          `/api/v1/domains/${encodeURIComponent(domainId)}${qs}`,
          { method: 'DELETE' },
        );
        setDomains((prev) => prev.filter((d) => d.id !== domainId));
        if (reassignToDomainId) {
          await Promise.all([refreshDomains(), refreshGroups()]);
        }
        return res;
      }
      setDomains((prev) => prev.filter((d) => d.id !== domainId));
      return {
        id: domainId,
        deleted: true,
        deleted_at: new Date().toISOString(),
        reassigned_to_domain_id: reassignToDomainId ?? null,
      };
    },
    [apiClient, refreshDomains, refreshGroups, setDomains],
  );

  const updateDomainMemberRole = useCallback(
    async (domainId: string, userId: string, role: Role): Promise<DomainRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<DomainRecord>(
          `/api/v1/domains/${encodeURIComponent(domainId)}/members/${encodeURIComponent(userId)}`,
          { method: 'PATCH', json: { role } },
        );
        setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
        return updated;
      }
      return assignDomainMember(domainId, userId, role);
    },
    [apiClient, assignDomainMember, setDomains],
  );

  const removeDomainMember = useCallback(
    async (domainId: string, userId: string): Promise<DomainRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<DomainRecord>(
          `/api/v1/domains/${encodeURIComponent(domainId)}/members/${encodeURIComponent(userId)}`,
          { method: 'DELETE' },
        );
        setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
        return updated;
      }
      const existing = domains.find((d) => d.id === domainId);
      if (!existing) throw new Error('Domain not found.');
      const updated = {
        ...existing,
        members: existing.members.filter((m) => m.user_id !== userId),
      };
      setDomains((prev) => prev.map((d) => (d.id === domainId ? updated : d)));
      return updated;
    },
    [apiClient, domains, setDomains],
  );

  const updateGroup = useCallback(
    async (
      groupId: string,
      input: { name?: string; slug?: string; description?: string | null; domainId?: string },
    ): Promise<GroupRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<GroupRecord>(
          `/api/v1/groups/${encodeURIComponent(groupId)}`,
          {
            method: 'PATCH',
            json: {
              ...(input.name !== undefined ? { name: input.name.trim() } : {}),
              ...(input.slug !== undefined ? { slug: input.slug.trim().toLowerCase() } : {}),
              ...(input.description !== undefined
                ? { description: input.description?.trim() || null }
                : {}),
              ...(input.domainId ? { domain_id: input.domainId } : {}),
            },
          },
        );
        setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
        return updated;
      }
      const existing = groups.find((g) => g.id === groupId);
      if (!existing) throw new Error('Group not found.');
      const updated: GroupRecord = {
        ...existing,
        name: input.name?.trim() || existing.name,
        slug: input.slug?.trim().toLowerCase() || existing.slug,
        description:
          input.description !== undefined
            ? input.description?.trim() || null
            : existing.description,
        domain_id: input.domainId || existing.domain_id,
      };
      setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
      return updated;
    },
    [apiClient, groups, setGroups],
  );

  const deleteGroup = useCallback(
    async (groupId: string, reassignToGroupId?: string): Promise<OrgEntityDeleteResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const qs = reassignToGroupId
          ? `?reassign_to_group_id=${encodeURIComponent(reassignToGroupId)}`
          : '';
        const res = await apiClient.requestJson<OrgEntityDeleteResult>(
          `/api/v1/groups/${encodeURIComponent(groupId)}${qs}`,
          { method: 'DELETE' },
        );
        setGroups((prev) => prev.filter((g) => g.id !== groupId));
        return res;
      }
      setGroups((prev) => prev.filter((g) => g.id !== groupId));
      return {
        id: groupId,
        deleted: true,
        deleted_at: new Date().toISOString(),
        reassigned_to_group_id: reassignToGroupId ?? null,
      };
    },
    [apiClient, setGroups],
  );

  const updateGroupMemberRole = useCallback(
    async (groupId: string, userId: string, role: Role): Promise<GroupRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<GroupRecord>(
          `/api/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`,
          { method: 'PATCH', json: { role } },
        );
        setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
        return updated;
      }
      return assignGroupMember(groupId, userId, role);
    },
    [apiClient, assignGroupMember, setGroups],
  );

  const removeGroupMember = useCallback(
    async (groupId: string, userId: string): Promise<GroupRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<GroupRecord>(
          `/api/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`,
          { method: 'DELETE' },
        );
        setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
        return updated;
      }
      const existing = groups.find((g) => g.id === groupId);
      if (!existing) throw new Error('Group not found.');
      const updated = {
        ...existing,
        member_ids: existing.member_ids.filter((id) => id !== userId),
        members: existing.members.filter((m) => m.user_id !== userId),
      };
      setGroups((prev) => prev.map((g) => (g.id === groupId ? updated : g)));
      return updated;
    },
    [apiClient, groups, setGroups],
  );

  return {
    refreshTenantSettings,
    updateTenantSettings,
    createTenantInvite,
    listCurrentTenantInvites,
    resendCurrentTenantInvite,
    refreshDomains,
    createDomain,
    updateDomain,
    deleteDomain,
    assignDomainMember,
    updateDomainMemberRole,
    removeDomainMember,
    refreshGroups,
    createGroup,
    updateGroup,
    deleteGroup,
    assignGroupMember,
    updateGroupMemberRole,
    removeGroupMember,
  };
}
