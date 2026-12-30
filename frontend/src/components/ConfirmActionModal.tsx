import { useState, type FormEvent } from 'react';
import { extractApiErrorMessage } from '../lib/kavachDomain';

interface ConfirmActionModalProps {
  title: string;
  description: string;
  confirmLabel: string;
  variant?: 'danger' | 'primary';
  requireReason?: boolean;
  reasonLabel?: string;
  reasonPlaceholder?: string;
  confirmPhrase?: string;
  onCancel: () => void;
  onConfirm: (reason?: string) => Promise<void>;
}

export function ConfirmActionModal({
  title,
  description,
  confirmLabel,
  variant = 'danger',
  requireReason = false,
  reasonLabel = 'Reason (required)',
  reasonPlaceholder = 'Provide an audit reason',
  confirmPhrase,
  onCancel,
  onConfirm,
}: ConfirmActionModalProps) {
  const [reason, setReason] = useState('');
  const [typedPhrase, setTypedPhrase] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const phraseMismatch = Boolean(confirmPhrase && typedPhrase.trim() !== confirmPhrase);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (requireReason && reason.trim().length < 3) {
      setError('Enter a reason of at least 3 characters.');
      return;
    }
    if (confirmPhrase && typedPhrase.trim() !== confirmPhrase) {
      setError(`Type "${confirmPhrase}" to confirm.`);
      return;
    }
    setSubmitting(true);
    try {
      await onConfirm(reason.trim() || undefined);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-action-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
    >
      <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl">
        <h2 id="confirm-action-title" className="text-base font-bold text-slate-900">
          {title}
        </h2>
        <p className="mt-1.5 text-sm text-slate-600">{description}</p>
        <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-4">
          {error && (
            <div
              role="alert"
              className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800"
            >
              {error}
            </div>
          )}
          {requireReason && (
            <div>
              <label
                htmlFor="confirm-action-reason"
                className="block text-xs font-medium text-slate-700"
              >
                {reasonLabel}
              </label>
              <textarea
                id="confirm-action-reason"
                required
                rows={2}
                value={reason}
                onChange={(e) => {
                  setReason(e.target.value);
                }}
                placeholder={reasonPlaceholder}
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900"
              />
            </div>
          )}
          {confirmPhrase && (
            <div>
              <label
                htmlFor="confirm-action-phrase"
                className="block text-xs font-medium text-slate-700"
              >
                Type <span className="font-mono font-semibold text-slate-900">{confirmPhrase}</span>{' '}
                to confirm
              </label>
              <input
                id="confirm-action-phrase"
                type="text"
                value={typedPhrase}
                onChange={(e) => {
                  setTypedPhrase(e.target.value);
                }}
                className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-sm text-slate-900"
              />
            </div>
          )}
          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              disabled={submitting}
              onClick={onCancel}
              className="min-h-9 rounded-md border border-slate-300 bg-white px-4 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || phraseMismatch}
              className={`min-h-9 rounded-md px-4 py-1.5 text-sm font-medium text-white disabled:opacity-50 ${
                variant === 'danger'
                  ? 'bg-red-700 hover:bg-red-800'
                  : 'bg-slate-900 hover:bg-slate-800'
              }`}
            >
              {submitting ? 'Working…' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
