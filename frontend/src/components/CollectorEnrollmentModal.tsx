import { Check, Copy, Terminal, X } from 'lucide-react';
import { buildCollectorDockerCommand } from '../lib/collectorDomain';
import type { CollectorCreateResponse, CollectorRecord } from '../types/api';

interface CollectorEnrollmentModalProps {
  enrollment: CollectorCreateResponse;
  serverOrigin: string;
  copiedKey: 'token' | 'docker' | null;
  onCopy: (text: string, which: 'token' | 'docker') => void;
  onClose: () => void;
}

export function CollectorEnrollmentModal({
  enrollment,
  serverOrigin,
  copiedKey,
  onCopy,
  onClose,
}: CollectorEnrollmentModalProps) {
  const dockerCommand = buildCollectorDockerCommand({
    serverUrl: serverOrigin,
    enrollmentToken: enrollment.enrollment_token,
    collectorName: enrollment.collector.name,
    includeMtls: enrollment.collector.mtls_required,
  });

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Collector Enrollment Token"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-slate-800" />
            <h2 className="text-lg font-semibold text-slate-900">
              One-Time Enrollment Token — {enrollment.collector.name}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close enrollment token dialog"
            className="rounded p-1.5 text-slate-500 hover:bg-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
          {enrollment.notice} Expires{' '}
          <span className="font-mono font-semibold">
            {new Date(enrollment.enrollment_token_expires_at).toLocaleString()}
          </span>
          .
        </div>

        <div>
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-700">Enrollment Token</span>
            <button
              type="button"
              onClick={() => {
                onCopy(enrollment.enrollment_token, 'token');
              }}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
            >
              {copiedKey === 'token' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy Token
                </>
              )}
            </button>
          </div>
          <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-emerald-300">
            {enrollment.enrollment_token}
          </pre>
        </div>

        <div>
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-700">
              Docker Run Command (Outbound HTTPS Only · Zero Inbound Ports)
            </span>
            <button
              type="button"
              onClick={() => {
                onCopy(dockerCommand, 'docker');
              }}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
            >
              {copiedKey === 'docker' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy Command
                </>
              )}
            </button>
          </div>
          <pre className="mt-1.5 overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-100">
            {dockerCommand}
          </pre>
        </div>

        <div className="flex justify-end pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

export function RevokeCollectorModal({
  target,
  isRevoking,
  onConfirm,
  onClose,
}: {
  target: CollectorRecord;
  isRevoking: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Revoke Collector Confirmation"
    >
      <div className="w-full max-w-md rounded-lg bg-white p-6 shadow-xl space-y-4">
        <h2 className="text-base font-semibold text-slate-900">
          Revoke collector &ldquo;{target.name}&rdquo;?
        </h2>
        <p className="text-sm text-slate-600">
          All rotating API keys, signing secrets, and pending enrollment tokens for this collector
          will be invalidated immediately. Subsequent uploads or heartbeats will be rejected.
        </p>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={isRevoking}
            onClick={onConfirm}
            className="rounded-md bg-rose-600 px-4 py-2 text-sm font-medium text-white hover:bg-rose-700 disabled:opacity-50"
          >
            {isRevoking ? 'Revoking...' : 'Revoke Collector'}
          </button>
        </div>
      </div>
    </div>
  );
}
