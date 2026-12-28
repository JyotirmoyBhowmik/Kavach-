import { useEffect, useState } from 'react';
import { LogOut, ShieldAlert } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { formatActingRemaining, isActingSessionExpired } from '../lib/platformDomain';

interface ActingTenantBannerProps {
  onExited?: () => void;
}

export function ActingTenantBanner({ onExited }: ActingTenantBannerProps) {
  const { actingSession, exitActingSession } = useAuth();
  const [remainingText, setRemainingText] = useState<string>(() =>
    actingSession ? formatActingRemaining(actingSession.expires_at) : '',
  );
  const [exiting, setExiting] = useState(false);

  useEffect(() => {
    if (!actingSession) {
      setRemainingText('');
      return;
    }

    const updateTick = () => {
      if (isActingSessionExpired(actingSession)) {
        void exitActingSession().finally(() => {
          onExited?.();
        });
        return;
      }
      setRemainingText(formatActingRemaining(actingSession.expires_at));
    };

    updateTick();
    const timerId = window.setInterval(updateTick, 1000);
    return () => {
      window.clearInterval(timerId);
    };
  }, [actingSession, exitActingSession, onExited]);

  if (!actingSession) {
    return null;
  }

  const handleExit = async () => {
    setExiting(true);
    try {
      await exitActingSession();
      onExited?.();
    } finally {
      setExiting(false);
    }
  };

  return (
    <div
      role="region"
      aria-label="Active acting tenant session"
      className="border-b border-amber-300 bg-amber-50 px-4 py-2.5 text-slate-900 sm:px-6 lg:px-8"
    >
      <div className="mx-auto flex max-w-6xl flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-sm min-w-0">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber-800" aria-hidden="true" />
          <span className="font-semibold text-slate-900">
            Acting as {actingSession.target_tenant_name}
          </span>
          <span aria-hidden="true" className="text-amber-700">
            ·
          </span>
          <span className="font-mono text-xs font-medium text-slate-800">
            {actingSession.read_only ? 'Read-only' : 'Read-write'}
          </span>
          <span aria-hidden="true" className="text-amber-700">
            ·
          </span>
          <span className="text-xs text-slate-700 truncate max-w-md" title={actingSession.reason}>
            Reason: {actingSession.reason}
          </span>
          <span aria-hidden="true" className="text-amber-700">
            ·
          </span>
          <span className="font-mono text-xs font-medium tabular-nums text-amber-900">
            Expires in {remainingText || formatActingRemaining(actingSession.expires_at)}
          </span>
        </div>

        <button
          type="button"
          disabled={exiting}
          onClick={() => void handleExit()}
          className="inline-flex min-h-9 shrink-0 items-center justify-center gap-2 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap"
        >
          <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{exiting ? 'Exiting…' : 'Exit acting session'}</span>
        </button>
      </div>
    </div>
  );
}
