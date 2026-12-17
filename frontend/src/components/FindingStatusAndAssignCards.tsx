import { useState, type FormEvent } from 'react';
import { UserPlus } from 'lucide-react';
import { FINDING_STATUS_LABELS } from '../lib/findingDomain';
import type { FindingDetail, FindingStatus, TeamRecord, UserSummary } from '../types/api';

interface FindingStatusAndAssignCardsProps {
  detail: FindingDetail;
  users: readonly UserSummary[];
  teams: readonly TeamRecord[];
  isDetailBusy: boolean;
  assignUserId: string;
  assignGroupId: string;
  onChangeAssignUserId: (id: string) => void;
  onChangeAssignGroupId: (id: string) => void;
  onTransition: (nextStatus: FindingStatus, note: string | null) => Promise<void>;
  onAssign: (event: FormEvent) => Promise<void>;
}

export function FindingStatusAndAssignCards({
  detail,
  users,
  teams,
  isDetailBusy,
  assignUserId,
  assignGroupId,
  onChangeAssignUserId,
  onChangeAssignGroupId,
  onTransition,
  onAssign,
}: FindingStatusAndAssignCardsProps) {
  const [transitionNote, setTransitionNote] = useState('');

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <h3 className="text-sm font-semibold text-slate-900">Workflow Status Transitions</h3>
        <p className="text-xs text-slate-600">
          Current state:{' '}
          <span className="font-semibold text-slate-900">
            {FINDING_STATUS_LABELS[detail.status]}
          </span>
        </p>
        {detail.allowed_transitions.length === 0 ? (
          <p className="text-xs text-slate-500">
            No transitions are permitted for your role from the current status.
          </p>
        ) : (
          <>
            <div>
              <label htmlFor="transition-note" className="block text-xs font-medium text-slate-700">
                Transition note (optional)
              </label>
              <input
                id="transition-note"
                type="text"
                value={transitionNote}
                onChange={(e) => {
                  setTransitionNote(e.target.value);
                }}
                placeholder="PR link, verification command, or rollout note"
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              {detail.allowed_transitions.map((next) => (
                <button
                  key={next}
                  type="button"
                  disabled={isDetailBusy}
                  onClick={() => {
                    const note = transitionNote.trim() || null;
                    void onTransition(next, note).then(() => {
                      setTransitionNote('');
                    });
                  }}
                  className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md border border-slate-300 bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                >
                  Move to {FINDING_STATUS_LABELS[next]}
                </button>
              ))}
            </div>
          </>
        )}
      </section>

      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex items-center gap-2">
          <UserPlus className="h-4 w-4 text-slate-600" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-900">Assignment</h3>
        </div>
        <form onSubmit={(e) => void onAssign(e)} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="assign-user" className="block text-xs font-medium text-slate-700">
                Assignee user
              </label>
              <select
                id="assign-user"
                value={assignUserId}
                disabled={!detail.can_assign || isDetailBusy}
                onChange={(e) => {
                  onChangeAssignUserId(e.target.value);
                }}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
              >
                <option value="">Unassigned</option>
                {users
                  .filter((u) => u.is_active)
                  .map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} ({u.email})
                    </option>
                  ))}
              </select>
            </div>
            <div>
              <label htmlFor="assign-group" className="block text-xs font-medium text-slate-700">
                Assignee group
              </label>
              <select
                id="assign-group"
                value={assignGroupId}
                disabled={!detail.can_assign || isDetailBusy}
                onChange={(e) => {
                  onChangeAssignGroupId(e.target.value);
                }}
                className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 disabled:bg-slate-100"
              >
                <option value="">No group</option>
                {teams.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-slate-500">
              Current: {detail.assigned_to_email ?? detail.assigned_to_group_name ?? 'Unassigned'}
            </span>
            {detail.can_assign && (
              <button
                type="submit"
                disabled={isDetailBusy}
                className="inline-flex min-h-10 shrink-0 items-center whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                Update Assignment
              </button>
            )}
          </div>
        </form>
      </section>
    </div>
  );
}
