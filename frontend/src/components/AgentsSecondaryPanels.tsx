import type { AgentSummary, EnrollmentToken } from '../types/api';

export function EnrollmentTokensTable({
  tokens,
  groupNames,
  isAdmin,
  onOpenToken,
  onEditToken,
  onRevokeToken,
  onDeleteToken,
}: {
  tokens: EnrollmentToken[];
  groupNames: ReadonlyMap<string, string>;
  isAdmin: boolean;
  onOpenToken: (token: EnrollmentToken) => void;
  onEditToken: (token: EnrollmentToken) => void;
  onRevokeToken: (tokenId: string) => void;
  onDeleteToken: (token: EnrollmentToken) => void;
}) {
  if (tokens.length === 0) return null;

  return (
    <div className="space-y-3">
      <h2 className="text-base font-semibold text-slate-900">Recent Enrollment Tokens</h2>
      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
            <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th scope="col" className="px-4 py-3">
                  Label
                </th>
                <th scope="col" className="px-4 py-3">
                  Owner Group
                </th>
                <th scope="col" className="px-4 py-3">
                  Uses Remaining
                </th>
                <th scope="col" className="px-4 py-3">
                  CIDR Scope
                </th>
                <th scope="col" className="px-4 py-3">
                  Expires
                </th>
                <th scope="col" className="px-4 py-3">
                  State
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {tokens.map((tok) => (
                <tr key={tok.id}>
                  <td className="px-4 py-2.5 font-medium text-slate-900">{tok.label}</td>
                  <td className="px-4 py-2.5 text-xs text-slate-600">
                    {groupNames.get(tok.owner_group_id) ?? '—'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs tabular-nums text-slate-700">
                    {String(tok.uses_remaining)} / {String(tok.max_uses)}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-600">
                    {tok.allowed_cidr ?? 'Any IP'}
                  </td>
                  <td className="px-4 py-2.5 text-xs tabular-nums text-slate-700">
                    {new Date(tok.expires_at).toLocaleString('en-US', {
                      month: 'short',
                      day: '2-digit',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </td>
                  <td className="px-4 py-2.5 text-xs font-medium">
                    {tok.is_active ? (
                      <span className="inline-block rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-800">
                        Active
                      </span>
                    ) : tok.revoked_at ? (
                      <span className="inline-block rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-rose-800">
                        Revoked
                      </span>
                    ) : (
                      <span className="inline-block rounded border border-slate-200 bg-slate-100 px-2 py-0.5 text-slate-700">
                        Consumed / Expired
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          onOpenToken(tok);
                        }}
                        className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        Open
                      </button>
                      {isAdmin && !tok.revoked_at && (
                        <button
                          type="button"
                          onClick={() => {
                            onEditToken(tok);
                          }}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Edit
                        </button>
                      )}
                      {isAdmin && tok.is_active && (
                        <button
                          type="button"
                          onClick={() => {
                            onRevokeToken(tok.id);
                          }}
                          className="rounded border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                        >
                          Revoke Token
                        </button>
                      )}
                      {isAdmin && (
                        <button
                          type="button"
                          onClick={() => {
                            onDeleteToken(tok);
                          }}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function RevokeAgentDialog({
  target,
  isRevoking,
  onCancel,
  onConfirm,
}: {
  target: AgentSummary;
  isRevoking: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="revoke-agent-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="revoke-agent-dialog-title" className="text-base font-semibold text-slate-900">
          Revoke agent &ldquo;{target.hostname}&rdquo;?
        </h2>
        <p className="mt-2 text-sm text-slate-600">
          Its mTLS client certificate will be blocklisted immediately and further heartbeats or
          inventory snapshots will be rejected with HTTP 401.
        </p>
        <div className="mt-5 flex justify-end gap-3">
          <button
            type="button"
            disabled={isRevoking}
            onClick={onCancel}
            className="rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={isRevoking}
            onClick={onConfirm}
            className="rounded-md bg-rose-700 px-3.5 py-2 text-sm font-medium text-white hover:bg-rose-800 disabled:opacity-60"
          >
            {isRevoking ? 'Revoking...' : 'Confirm Revoke'}
          </button>
        </div>
      </div>
    </div>
  );
}
