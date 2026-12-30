import { useState, type FormEvent } from 'react';
import { Users } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { Role, TeamRecord, UserSummary } from '../types/api';
import {
  DeleteOrgEntityModal,
  EditOrgEntityModal,
  ManageOrgMembersModal,
  type OrgEntityDescriptor,
} from './OrgHierarchyModals';

const ALL_ROLES: readonly Role[] = ['admin', 'analyst', 'remediator', 'auditor', 'executive'];

export interface TeamDirectoryPanelProps {
  visibleTeams: TeamRecord[];
  visibleUsers: UserSummary[];
  isAdmin: boolean;
  onFeedback: (msg: string) => void;
  onError: (msg: string) => void;
}

export function TeamDirectoryPanel({
  visibleTeams,
  visibleUsers,
  isAdmin,
  onFeedback,
  onError,
}: TeamDirectoryPanelProps) {
  const {
    domains,
    createTeam,
    updateTeam,
    deleteTeam,
    assignTeamMember,
    updateTeamMemberRole,
    removeTeamMember,
  } = useAuth();
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [description, setDescription] = useState('');
  const [selectedMemberId, setSelectedMemberId] = useState('');
  const [selectedRole, setSelectedRole] = useState<Role>('remediator');
  const [submitting, setSubmitting] = useState(false);
  const [editTeam, setEditTeam] = useState<OrgEntityDescriptor | null>(null);
  const [deleteTeamTarget, setDeleteTeamTarget] = useState<OrgEntityDescriptor | null>(null);
  const [membersTeamId, setMembersTeamId] = useState<string | null>(null);

  const handleCreateTeam = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!name.trim()) {
      onError('Team name is required.');
      return;
    }
    setSubmitting(true);
    try {
      const created = await createTeam({
        name: name.trim(),
        slug:
          slug.trim() ||
          name
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-'),
        description: description.trim() || undefined,
      });
      setName('');
      setSlug('');
      setDescription('');
      onFeedback(`Created team "${created.name}".`);
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleAssignMember = async (teamId: string) => {
    const userId = selectedMemberId || visibleUsers[0]?.id;
    if (!userId) {
      onError('Select a user to assign to the team.');
      return;
    }
    try {
      await assignTeamMember(teamId, userId, selectedRole);
      onFeedback('Updated team membership.');
    } catch (err) {
      onError(extractApiErrorMessage(err));
    }
  };

  return (
    <section
      aria-labelledby="teams-table-heading"
      className="rounded-lg border border-slate-200 bg-white"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-6 py-4">
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4 text-slate-600 shrink-0" aria-hidden="true" />
          <h2 id="teams-table-heading" className="text-base font-semibold text-slate-900">
            Scoped teams ({visibleTeams.length})
          </h2>
        </div>
        {isAdmin && visibleUsers.length > 0 && (
          <div className="flex items-center gap-2">
            <select
              aria-label="User to assign to team"
              value={selectedMemberId || visibleUsers[0]?.id || ''}
              onChange={(e) => {
                setSelectedMemberId(e.target.value);
              }}
              className="min-h-8 rounded border border-slate-300 bg-white px-2 text-xs text-slate-900"
            >
              {visibleUsers.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.email}
                </option>
              ))}
            </select>
            <select
              aria-label="Team assignment role"
              value={selectedRole}
              onChange={(e) => {
                setSelectedRole(e.target.value as Role);
              }}
              className="min-h-8 rounded border border-slate-300 bg-white px-2 text-xs text-slate-900"
            >
              {ALL_ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {isAdmin && (
        <form
          onSubmit={(e) => void handleCreateTeam(e)}
          className="border-b border-slate-200 bg-slate-50/70 px-6 py-3 flex flex-wrap items-center gap-2"
        >
          <input
            type="text"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
            placeholder="New team name"
            className="min-h-9 rounded border border-slate-300 bg-white px-3 py-1.5 text-sm"
          />
          <input
            type="text"
            value={slug}
            onChange={(e) => {
              setSlug(e.target.value);
            }}
            placeholder="slug (optional)"
            className="min-h-9 w-36 rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs"
          />
          <input
            type="text"
            value={description}
            onChange={(e) => {
              setDescription(e.target.value);
            }}
            placeholder="Scope description"
            className="flex-1 min-h-9 rounded border border-slate-300 bg-white px-3 py-1.5 text-sm"
          />
          <button
            type="submit"
            disabled={submitting}
            className="min-h-9 rounded bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {submitting ? 'Creating…' : 'Create Team'}
          </button>
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th scope="col" className="px-6 py-3 whitespace-nowrap">
                Team Name
              </th>
              <th scope="col" className="px-6 py-3 whitespace-nowrap">
                Slug
              </th>
              <th scope="col" className="px-6 py-3">
                Scope Description
              </th>
              <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                Members
              </th>
              {isAdmin && (
                <th scope="col" className="px-6 py-3 whitespace-nowrap text-right">
                  Action
                </th>
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {visibleTeams.length === 0 ? (
              <tr>
                <td
                  colSpan={isAdmin ? 5 : 4}
                  className="px-6 py-8 text-center text-sm text-slate-500"
                >
                  No teams provisioned yet.
                </td>
              </tr>
            ) : (
              visibleTeams.map((team) => (
                <tr key={team.id} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3.5 font-medium text-slate-900 whitespace-nowrap">
                    {team.name}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-600 whitespace-nowrap">
                    {team.slug}
                  </td>
                  <td className="px-6 py-3.5 text-slate-700">{team.description ?? '—'}</td>
                  <td className="px-6 py-3.5 text-right font-mono tabular-nums text-slate-900">
                    {team.member_ids.length}
                  </td>
                  {isAdmin && (
                    <td className="px-6 py-3.5 text-right">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleAssignMember(team.id)}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Add Member
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setMembersTeamId(team.id);
                          }}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Members
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditTeam({
                              kind: 'team',
                              id: team.id,
                              name: team.name,
                              slug: team.slug,
                              description: team.description,
                              domainId: team.domain_id,
                              members:
                                team.members ??
                                team.member_ids.map((uid) => ({
                                  user_id: uid,
                                  role: 'remediator',
                                })),
                            });
                          }}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setDeleteTeamTarget({
                              kind: 'team',
                              id: team.id,
                              name: team.name,
                              slug: team.slug,
                              description: team.description,
                              domainId: team.domain_id,
                              members: team.members ?? [],
                            });
                          }}
                          className="rounded border border-red-200 bg-white px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-50"
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {editTeam && (
        <EditOrgEntityModal
          entity={editTeam}
          domains={domains}
          onClose={() => {
            setEditTeam(null);
          }}
          onSave={async (payload) => {
            const updated = await updateTeam(editTeam.id, payload);
            onFeedback(`Updated team "${updated.name}".`);
          }}
        />
      )}

      {deleteTeamTarget && (
        <DeleteOrgEntityModal
          entity={deleteTeamTarget}
          alternatives={visibleTeams.map((t) => ({ id: t.id, name: t.name }))}
          onClose={() => {
            setDeleteTeamTarget(null);
          }}
          onConfirm={async (reassignId) => {
            await deleteTeam(deleteTeamTarget.id, reassignId);
            onFeedback(`Deleted team "${deleteTeamTarget.name}".`);
          }}
        />
      )}

      {membersTeamId &&
        (() => {
          const activeTeam = visibleTeams.find((t) => t.id === membersTeamId);
          if (!activeTeam) return null;
          return (
            <ManageOrgMembersModal
              entity={{
                kind: 'team',
                id: activeTeam.id,
                name: activeTeam.name,
                slug: activeTeam.slug,
                description: activeTeam.description,
                members:
                  activeTeam.members ??
                  activeTeam.member_ids.map((uid) => ({ user_id: uid, role: 'remediator' })),
              }}
              users={visibleUsers}
              onClose={() => {
                setMembersTeamId(null);
              }}
              onChangeRole={async (userId, nextRole) => {
                await updateTeamMemberRole(activeTeam.id, userId, nextRole);
                onFeedback(`Updated team member role to ${nextRole}.`);
              }}
              onRemoveMember={async (userId) => {
                await removeTeamMember(activeTeam.id, userId);
                onFeedback(`Removed member from team "${activeTeam.name}".`);
              }}
            />
          );
        })()}
    </section>
  );
}
