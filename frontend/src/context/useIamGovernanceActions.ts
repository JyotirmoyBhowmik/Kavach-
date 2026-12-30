import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { normalizeUserSummary } from '../lib/authDomain';
import type {
  AuditLogEntry,
  AuditLogListResponse,
  OrgEntityDeleteResult,
  OrganizationStatusResponse,
  Role,
  TeamRecord,
  UserSecurityActionResult,
  UserSummary,
} from '../types/api';
import type { AuditLogQueryOptions } from './authContextTypes';

export interface IamHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  users: UserSummary[];
  teams: TeamRecord[];
  auditLogs: AuditLogEntry[];
  setUsers: Dispatch<SetStateAction<UserSummary[]>>;
  setTeams: Dispatch<SetStateAction<TeamRecord[]>>;
  setAuditLogs: Dispatch<SetStateAction<AuditLogEntry[]>>;
  setAuditLogsTotal: Dispatch<SetStateAction<number>>;
  setAuditLogsNextCursor: Dispatch<SetStateAction<string | null>>;
  setAuditLogsHasMore: Dispatch<SetStateAction<boolean>>;
  setUser: Dispatch<SetStateAction<UserSummary | null>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useIamGovernanceActions(args: IamHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    users,
    teams,
    auditLogs,
    setUsers,
    setTeams,
    setAuditLogs,
    setAuditLogsTotal,
    setAuditLogsNextCursor,
    setAuditLogsHasMore,
    setUser,
    appendAudit,
  } = args;

  const stateRef = useRef({ user, users, teams, auditLogs });
  stateRef.current = { user, users, teams, auditLogs };

  const refreshUsers = useCallback(async (): Promise<UserSummary[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return stateRef.current.users;
    }
    const resp = await apiClient.requestJson<{ items: UserSummary[]; total: number }>(
      '/api/v1/users',
    );
    const normalized = resp.items.map(normalizeUserSummary);
    setUsers(normalized);
    return normalized;
  }, [apiBase, apiClient, setUsers]);

  const refreshTeams = useCallback(async (): Promise<TeamRecord[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return stateRef.current.teams;
    }
    const resp = await apiClient.requestJson<{ items: TeamRecord[]; total: number }>(
      '/api/v1/teams',
    );
    setTeams(resp.items);
    return resp.items;
  }, [apiBase, apiClient, setTeams]);

  const createUser = useCallback(
    async (input: {
      email: string;
      fullName: string;
      password: string;
      role: Role;
      teamIds: string[];
    }): Promise<UserSummary> => {
      const normalized = input.email.trim().toLowerCase();
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = normalizeUserSummary(
          await apiClient.requestJson<UserSummary>('/api/v1/users', {
            method: 'POST',
            json: {
              email: normalized,
              full_name: input.fullName.trim(),
              password: input.password,
              role: input.role,
              team_ids: input.teamIds,
            },
          }),
        );
        setUsers((prev) => [created, ...prev]);
        return created;
      }

      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can create users.');
      }
      if (users.some((u) => u.email === normalized)) {
        throw new Error('A user with this email already exists in the organization.');
      }
      const created: UserSummary = {
        id: `u-${Date.now().toString(36)}`,
        organization_id: user.organization_id,
        email: normalized,
        full_name: input.fullName.trim(),
        role: input.role,
        team_ids: input.teamIds,
        mfa_enabled: false,
        is_active: true,
        auth_provider: 'local',
        last_login_at: null,
      };
      setUsers((prev) => [created, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.created',
        target_type: 'user',
        target_id: created.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { email: created.email, assigned_role: created.role },
      });
      return created;
    },
    [apiClient, appendAudit, setUsers, user, users],
  );

  const updateUserRole = useCallback(
    async (userId: string, newRole: Role): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<UserSummary>(`/api/v1/users/${userId}/role`, {
          method: 'PATCH',
          json: { role: newRole },
        });
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
        return;
      }
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can modify roles.');
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      if (target.role === newRole) return;
      const previousRole = target.role;
      setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, role: newRole } : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.role.changed',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_email: target.email, previous_role: previousRole, new_role: newRole },
      });
    },
    [apiClient, appendAudit, setUsers, user, users],
  );

  const updateUserStatus = useCallback(
    async (userId: string, isActive: boolean): Promise<void> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        await apiClient.requestJson<UserSummary>(`/api/v1/users/${userId}/status`, {
          method: 'PATCH',
          json: { is_active: isActive },
        });
        setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, is_active: isActive } : u)));
        return;
      }
      if (!user || user.role !== 'admin') {
        throw new Error('Only administrators can change account status.');
      }
      if (userId === user.id && !isActive) {
        throw new Error('Administrators cannot deactivate their own account.');
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, is_active: isActive } : u)));
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'user.status.changed',
        target_type: 'user',
        target_id: target.id,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { target_email: target.email, is_active: isActive },
      });
    },
    [apiClient, appendAudit, setUsers, user, users],
  );

  const createTeam = useCallback(
    async (input: {
      name: string;
      slug: string;
      description?: string;
      domainId?: string;
    }): Promise<TeamRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const created = await apiClient.requestJson<TeamRecord>('/api/v1/teams', {
          method: 'POST',
          json: {
            name: input.name.trim(),
            slug: input.slug.trim().toLowerCase(),
            description: input.description?.trim() || null,
            domain_id: input.domainId || null,
          },
        });
        setTeams((prev) => [created, ...prev]);
        return created;
      }
      if (!user || user.role !== 'admin') throw new Error('Only administrators can create teams.');
      const created: TeamRecord = {
        id: `team-${Date.now().toString(36)}`,
        organization_id: user.organization_id,
        name: input.name.trim(),
        slug: input.slug.trim().toLowerCase(),
        description: input.description?.trim() || null,
        member_ids: [],
        created_at: new Date().toISOString(),
      };
      setTeams((prev) => [created, ...prev]);
      return created;
    },
    [apiClient, setTeams, user],
  );

  const assignTeamMember = useCallback(
    async (teamId: string, userId: string, role: Role): Promise<TeamRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<TeamRecord>(
          `/api/v1/teams/${encodeURIComponent(teamId)}/members`,
          {
            method: 'POST',
            json: { user_id: userId, role },
          },
        );
        setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
        return updated;
      }
      const existing = teams.find((t) => t.id === teamId);
      if (!existing) throw new Error('Team not found.');
      const nextMemberIds = existing.member_ids.includes(userId)
        ? existing.member_ids
        : [...existing.member_ids, userId];
      const updated: TeamRecord = { ...existing, member_ids: nextMemberIds };
      setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
      return updated;
    },
    [apiClient, setTeams, teams],
  );

  const refreshAuditLogs = useCallback(
    async (options: AuditLogQueryOptions = {}): Promise<AuditLogListResponse> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
        const currentAuditLogs = stateRef.current.auditLogs;
        return {
          items: currentAuditLogs,
          total: currentAuditLogs.length,
          limit: options.limit ?? 50,
          next_cursor: null,
          has_more: false,
        };
      }
      const params = new URLSearchParams();
      params.set('limit', String(options.limit ?? 50));
      if (options.action && options.action !== 'all') {
        params.set('action', options.action);
      }
      if (options.cursor) {
        params.set('cursor', options.cursor);
      }
      const resp = await apiClient.requestJson<AuditLogListResponse>(
        `/api/v1/audit-logs?${params.toString()}`,
      );
      setAuditLogs((prev) => (options.append ? [...prev, ...resp.items] : resp.items));
      setAuditLogsTotal(resp.total);
      setAuditLogsNextCursor(resp.next_cursor);
      setAuditLogsHasMore(resp.has_more);
      return resp;
    },
    [
      apiBase,
      apiClient,
      setAuditLogs,
      setAuditLogsHasMore,
      setAuditLogsNextCursor,
      setAuditLogsTotal,
    ],
  );

  const fetchCurrentUserProfile = useCallback(async (): Promise<UserSummary | null> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return stateRef.current.user;
    }
    const me = normalizeUserSummary(await apiClient.requestJson<UserSummary>('/api/v1/auth/me'));
    setUser(me);
    return me;
  }, [apiBase, apiClient, setUser]);

  const fetchOrganizationStatus = useCallback(
    async (organizationId: string): Promise<OrganizationStatusResponse | null> => {
      if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase || !organizationId) {
        return null;
      }
      return apiClient.requestJson<OrganizationStatusResponse>(
        `/api/v1/system/organizations/${encodeURIComponent(organizationId)}/status`,
      );
    },
    [apiBase, apiClient],
  );

  const updateUserProfile = useCallback(
    async (
      userId: string,
      payload: { fullName?: string; email?: string },
    ): Promise<UserSummary> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = normalizeUserSummary(
          await apiClient.requestJson<UserSummary>(`/api/v1/users/${encodeURIComponent(userId)}`, {
            method: 'PATCH',
            json: {
              ...(payload.fullName !== undefined ? { full_name: payload.fullName.trim() } : {}),
              ...(payload.email !== undefined ? { email: payload.email.trim().toLowerCase() } : {}),
            },
          }),
        );
        setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
        return updated;
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      const updated: UserSummary = {
        ...target,
        full_name: payload.fullName?.trim() || target.full_name,
        email: payload.email?.trim().toLowerCase() || target.email,
      };
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      return updated;
    },
    [apiClient, setUsers, users],
  );

  const resetUserMfa = useCallback(
    async (userId: string): Promise<UserSecurityActionResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const res = await apiClient.requestJson<UserSecurityActionResult>(
          `/api/v1/users/${encodeURIComponent(userId)}/mfa/reset`,
          { method: 'POST' },
        );
        setUsers((prev) =>
          prev.map((u) =>
            u.id === userId ? { ...u, mfa_enabled: false, mfa_enrollment_required: true } : u,
          ),
        );
        return res;
      }
      setUsers((prev) =>
        prev.map((u) =>
          u.id === userId ? { ...u, mfa_enabled: false, mfa_enrollment_required: true } : u,
        ),
      );
      return {
        user_id: userId,
        action: 'mfa_reset',
        revoked_sessions: 1,
        mfa_enabled: false,
        mfa_enrollment_required: true,
        must_change_password: null,
        executed_at: new Date().toISOString(),
      };
    },
    [apiClient, setUsers],
  );

  const forceUserPasswordReset = useCallback(
    async (userId: string): Promise<UserSecurityActionResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const res = await apiClient.requestJson<UserSecurityActionResult>(
          `/api/v1/users/${encodeURIComponent(userId)}/force-password-reset`,
          { method: 'POST' },
        );
        setUsers((prev) =>
          prev.map((u) => (u.id === userId ? { ...u, must_change_password: true } : u)),
        );
        return res;
      }
      setUsers((prev) =>
        prev.map((u) => (u.id === userId ? { ...u, must_change_password: true } : u)),
      );
      return {
        user_id: userId,
        action: 'force_password_reset',
        revoked_sessions: 1,
        mfa_enabled: null,
        mfa_enrollment_required: null,
        must_change_password: true,
        executed_at: new Date().toISOString(),
      };
    },
    [apiClient, setUsers],
  );

  const revokeAllUserSessions = useCallback(
    async (userId: string): Promise<UserSecurityActionResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        return apiClient.requestJson<UserSecurityActionResult>(
          `/api/v1/users/${encodeURIComponent(userId)}/sessions/revoke`,
          { method: 'POST' },
        );
      }
      return {
        user_id: userId,
        action: 'sessions_revoked',
        revoked_sessions: 2,
        mfa_enabled: null,
        mfa_enrollment_required: null,
        must_change_password: null,
        executed_at: new Date().toISOString(),
      };
    },
    [apiClient],
  );

  const updateUserGroups = useCallback(
    async (userId: string, groupIds: string[], role?: Role): Promise<UserSummary> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = normalizeUserSummary(
          await apiClient.requestJson<UserSummary>(
            `/api/v1/users/${encodeURIComponent(userId)}/groups`,
            { method: 'PUT', json: { group_ids: groupIds, ...(role ? { role } : {}) } },
          ),
        );
        setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
        return updated;
      }
      const target = users.find((u) => u.id === userId);
      if (!target) throw new Error('User not found.');
      const updated: UserSummary = { ...target, team_ids: groupIds, group_ids: groupIds };
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      return updated;
    },
    [apiClient, setUsers, users],
  );

  const updateTeam = useCallback(
    async (
      teamId: string,
      input: { name?: string; slug?: string; description?: string | null; domainId?: string },
    ): Promise<TeamRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<TeamRecord>(
          `/api/v1/teams/${encodeURIComponent(teamId)}`,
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
        setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
        return updated;
      }
      const existing = teams.find((t) => t.id === teamId);
      if (!existing) throw new Error('Team not found.');
      const updated: TeamRecord = {
        ...existing,
        name: input.name?.trim() || existing.name,
        slug: input.slug?.trim().toLowerCase() || existing.slug,
        description:
          input.description !== undefined
            ? input.description?.trim() || null
            : existing.description,
      };
      setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
      return updated;
    },
    [apiClient, setTeams, teams],
  );

  const deleteTeam = useCallback(
    async (teamId: string, reassignToTeamId?: string): Promise<OrgEntityDeleteResult> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const qs = reassignToTeamId
          ? `?reassign_to_team_id=${encodeURIComponent(reassignToTeamId)}`
          : '';
        const res = await apiClient.requestJson<OrgEntityDeleteResult>(
          `/api/v1/teams/${encodeURIComponent(teamId)}${qs}`,
          { method: 'DELETE' },
        );
        setTeams((prev) => prev.filter((t) => t.id !== teamId));
        return res;
      }
      setTeams((prev) => prev.filter((t) => t.id !== teamId));
      return {
        id: teamId,
        deleted: true,
        deleted_at: new Date().toISOString(),
        reassigned_to_team_id: reassignToTeamId ?? null,
      };
    },
    [apiClient, setTeams],
  );

  const updateTeamMemberRole = useCallback(
    async (teamId: string, userId: string, role: Role): Promise<TeamRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<TeamRecord>(
          `/api/v1/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(userId)}`,
          { method: 'PATCH', json: { role } },
        );
        setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
        return updated;
      }
      return assignTeamMember(teamId, userId, role);
    },
    [apiClient, assignTeamMember, setTeams],
  );

  const removeTeamMember = useCallback(
    async (teamId: string, userId: string): Promise<TeamRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        const updated = await apiClient.requestJson<TeamRecord>(
          `/api/v1/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(userId)}`,
          { method: 'DELETE' },
        );
        setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
        return updated;
      }
      const existing = teams.find((t) => t.id === teamId);
      if (!existing) throw new Error('Team not found.');
      const updated = {
        ...existing,
        member_ids: existing.member_ids.filter((id) => id !== userId),
        members: existing.members?.filter((m) => m.user_id !== userId),
      };
      setTeams((prev) => prev.map((t) => (t.id === teamId ? updated : t)));
      return updated;
    },
    [apiClient, setTeams, teams],
  );

  return {
    refreshUsers,
    refreshTeams,
    createUser,
    updateUserRole,
    updateUserStatus,
    updateUserProfile,
    resetUserMfa,
    forceUserPasswordReset,
    revokeAllUserSessions,
    updateUserGroups,
    createTeam,
    updateTeam,
    deleteTeam,
    assignTeamMember,
    updateTeamMemberRole,
    removeTeamMember,
    refreshAuditLogs,
    fetchCurrentUserProfile,
    fetchOrganizationStatus,
  };
}
