import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Key, Laptop, RefreshCw, Trash2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { validatePasswordStrength } from '../lib/authDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { DeviceSessionResponse } from '../types/api';

interface PasswordAndSessionsPanelProps {
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

export function PasswordAndSessionsPanel({ onStatus, onError }: PasswordAndSessionsPanelProps) {
  const { changePassword, listSessions, revokeSession, revokeOtherSessions } = useAuth();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  const [sessions, setSessions] = useState<DeviceSessionResponse[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const resp = await listSessions(true);
      setSessions(resp.items);
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setLoadingSessions(false);
    }
  }, [listSessions, onError]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleChangePassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!currentPassword) {
      onError('Enter your current password.');
      return;
    }
    if (newPassword !== confirmPassword) {
      onError('New password and confirmation do not match.');
      return;
    }
    const strengthErr = validatePasswordStrength(newPassword);
    if (strengthErr) {
      onError(strengthErr);
      return;
    }
    setChangingPassword(true);
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onStatus('Password updated and other refresh sessions rotated.');
      await loadSessions();
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setChangingPassword(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setRevokingId(sessionId);
    try {
      await revokeSession(sessionId);
      setSessions((prev) => prev.filter((item) => item.id !== sessionId));
      onStatus('Device session revoked.');
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setRevokingId(null);
    }
  };

  const handleRevokeOthers = async () => {
    setRevokingId('all-others');
    try {
      const keepId = sessions.find((s) => s.is_active)?.id ?? null;
      const res = await revokeOtherSessions(keepId);
      onStatus(`Revoked ${String(res.revoked_count)} other active session(s).`);
      await loadSessions();
    } catch (err) {
      onError(extractApiErrorMessage(err));
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section
        aria-labelledby="change-password-heading"
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-4"
      >
        <div className="flex items-center gap-2.5">
          <Key className="h-5 w-5 text-slate-800 shrink-0" aria-hidden="true" />
          <h2 id="change-password-heading" className="text-base font-semibold text-slate-900">
            Change Account Password
          </h2>
        </div>
        <form
          onSubmit={(e) => void handleChangePassword(e)}
          className="space-y-3 border-t border-slate-200 pt-4"
        >
          <div>
            <label htmlFor="pw-current" className="block text-xs font-medium text-slate-700">
              Current Password
            </label>
            <input
              id="pw-current"
              type="password"
              autoComplete="current-password"
              required
              value={currentPassword}
              onChange={(e) => {
                setCurrentPassword(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="pw-next" className="block text-xs font-medium text-slate-700">
              New Password
            </label>
            <input
              id="pw-next"
              type="password"
              autoComplete="new-password"
              required
              value={newPassword}
              onChange={(e) => {
                setNewPassword(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="pw-confirm" className="block text-xs font-medium text-slate-700">
              Confirm New Password
            </label>
            <input
              id="pw-confirm"
              type="password"
              autoComplete="new-password"
              required
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
              }}
              className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
            />
          </div>
          <div className="flex justify-end pt-1">
            <button
              type="submit"
              disabled={changingPassword}
              className="inline-flex min-h-10 items-center rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              {changingPassword ? 'Updating Password…' : 'Update Password'}
            </button>
          </div>
        </form>
      </section>

      <section
        aria-labelledby="device-sessions-heading"
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Laptop className="h-5 w-5 text-slate-800 shrink-0" aria-hidden="true" />
            <h2 id="device-sessions-heading" className="text-base font-semibold text-slate-900">
              Active Device Sessions ({sessions.length})
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadSessions()}
              disabled={loadingSessions}
              className="inline-flex min-h-9 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loadingSessions ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
            {sessions.length > 1 && (
              <button
                type="button"
                disabled={revokingId !== null}
                onClick={() => void handleRevokeOthers()}
                className="inline-flex min-h-9 items-center rounded border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-100 disabled:opacity-50"
              >
                Revoke Others
              </button>
            )}
          </div>
        </div>

        <div className="border-t border-slate-200 pt-3">
          {loadingSessions && sessions.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-500">Loading active sessions…</p>
          ) : sessions.length === 0 ? (
            <p className="py-6 text-center text-sm text-slate-500">
              No active device sessions returned.
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 text-xs">
              {sessions.map((session) => (
                <li key={session.id} className="flex items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <p className="font-medium text-slate-900 truncate">
                      {session.device_name || session.user_agent || 'Web Client Session'}
                      {session.is_active && (
                        <span className="ml-2 font-mono text-[11px] font-semibold text-emerald-700">
                          (Active)
                        </span>
                      )}
                    </p>
                    <p className="mt-0.5 font-mono text-slate-500">
                      IP: {session.ip_address ?? '—'} · Last seen:{' '}
                      {session.last_seen_at
                        ? session.last_seen_at.slice(0, 16).replace('T', ' ')
                        : '—'}
                    </p>
                  </div>
                  {session.is_active && (
                    <button
                      type="button"
                      disabled={revokingId === session.id}
                      onClick={() => void handleRevokeSession(session.id)}
                      className="inline-flex min-h-8 items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 shrink-0"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Revoke</span>
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}
