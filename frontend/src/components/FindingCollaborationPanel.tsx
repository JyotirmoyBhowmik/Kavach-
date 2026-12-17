import { useState, type ChangeEvent, type FormEvent } from 'react';
import { Download, MessageSquare, Paperclip, Send, Ticket } from 'lucide-react';
import type {
  ExceptionType,
  FindingDetail,
  FindingTicket,
  TicketingProvider,
  UserSummary,
} from '../types/api';
import { FindingExceptionsAndTimeline } from './FindingExceptionsAndTimeline';

function formatDateTime(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatShortDate(iso: string | null): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${String(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface FindingCollaborationPanelProps {
  detail: FindingDetail;
  user: UserSummary | null;
  canCreateTicket: boolean;
  linkedTickets: readonly FindingTicket[];
  isDetailBusy: boolean;
  onCreateTicket: (provider: TicketingProvider) => Promise<void>;
  onAddComment: (body: string) => Promise<void>;
  onUploadAttachment: (file: File) => Promise<void>;
  onDownloadAttachment: (attachmentId: string, filename: string) => Promise<void>;
  onRequestException: (payload: {
    exception_type: ExceptionType;
    reason: string;
    expires_at: string;
  }) => Promise<void>;
  onDecideException: (exceptionId: string, approve: boolean, note: string | null) => Promise<void>;
}

export function FindingCollaborationPanel({
  detail,
  user,
  canCreateTicket,
  linkedTickets,
  isDetailBusy,
  onCreateTicket,
  onAddComment,
  onUploadAttachment,
  onDownloadAttachment,
  onRequestException,
  onDecideException,
}: FindingCollaborationPanelProps) {
  const [commentBody, setCommentBody] = useState('');

  const submitComment = async (event: FormEvent) => {
    event.preventDefault();
    if (!commentBody.trim()) return;
    await onAddComment(commentBody);
    setCommentBody('');
  };

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    await onUploadAttachment(file);
  };

  return (
    <>
      <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Ticket className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                External Tickets ({linkedTickets.length})
              </h3>
              <p className="text-xs text-slate-500">
                Jira and ServiceNow tickets with two-way status synchronization.
              </p>
            </div>
          </div>
          {canCreateTicket && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isDetailBusy}
                onClick={() => void onCreateTicket('jira')}
                className="inline-flex min-h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
              >
                <Ticket className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Create Jira Ticket</span>
              </button>
              <button
                type="button"
                disabled={isDetailBusy}
                onClick={() => void onCreateTicket('servicenow')}
                className="inline-flex min-h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
              >
                <Ticket className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Create ServiceNow Ticket</span>
              </button>
            </div>
          )}
        </div>

        {linkedTickets.length === 0 ? (
          <p className="text-xs text-slate-500">
            No Jira or ServiceNow tickets linked to this finding yet.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 border-t border-slate-200">
            {linkedTickets.map((t) => (
              <div
                key={t.id}
                className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
              >
                <div className="space-y-0.5">
                  <p className="font-semibold text-slate-900">
                    {t.provider === 'jira' ? 'Jira' : 'ServiceNow'} ·{' '}
                    {t.external_url ? (
                      <a
                        href={t.external_url}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono underline hover:text-blue-700"
                      >
                        {t.external_ticket_key}
                      </a>
                    ) : (
                      <span className="font-mono">{t.external_ticket_key}</span>
                    )}
                  </p>
                  <p className="font-mono tabular-nums text-slate-500">
                    External status: {t.external_status} · Synced {formatDateTime(t.last_synced_at)}{' '}
                    ({t.sync_direction})
                  </p>
                </div>
                {t.last_error && <span className="font-mono text-red-700">{t.last_error}</span>}
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-center gap-2">
            <MessageSquare className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900">
              Comments ({detail.comments.length})
            </h3>
          </div>
          <div className="max-h-64 space-y-3 overflow-y-auto">
            {detail.comments.length === 0 ? (
              <p className="text-xs text-slate-500">No remediation comments yet.</p>
            ) : (
              detail.comments.map((c) => (
                <div
                  key={c.id}
                  className="space-y-1 rounded-md border border-slate-200 bg-slate-50 p-3"
                >
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500">
                    <span className="font-medium text-slate-800">{c.author_email}</span>
                    <span className="font-mono tabular-nums">{formatDateTime(c.created_at)}</span>
                  </div>
                  <p className="whitespace-pre-wrap text-sm text-slate-800">{c.body}</p>
                </div>
              ))
            )}
          </div>
          {detail.can_comment && (
            <form
              onSubmit={(e) => void submitComment(e)}
              className="space-y-2 border-t border-slate-200 pt-3"
            >
              <label htmlFor="finding-comment-input" className="sr-only">
                Add remediation comment
              </label>
              <textarea
                id="finding-comment-input"
                rows={2}
                value={commentBody}
                onChange={(e) => {
                  setCommentBody(e.target.value);
                }}
                placeholder="Document patch rollout, compensating controls, or test results..."
                className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={isDetailBusy || !commentBody.trim()}
                  className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                >
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Post Comment</span>
                </button>
              </div>
            </form>
          )}
        </section>

        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Paperclip className="h-4 w-4 text-slate-600" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900">
                Evidence Attachments ({detail.attachments.length})
              </h3>
            </div>
            {detail.can_comment && (
              <label className="inline-flex min-h-10 shrink-0 cursor-pointer items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50">
                <Paperclip className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Upload Evidence</span>
                <input
                  type="file"
                  className="sr-only"
                  accept=".txt,.log,.json,.csv,.pdf,.png,.jpg,.jpeg,.md"
                  onChange={(e) => void handleFileChange(e)}
                  disabled={isDetailBusy}
                />
              </label>
            )}
          </div>
          <p className="text-xs text-slate-500">
            Max 2 MiB per file · Allowed: txt, log, json, csv, pdf, png, jpg, md
          </p>
          {detail.attachments.length === 0 ? (
            <p className="text-xs text-slate-500">No evidence files uploaded.</p>
          ) : (
            <div className="divide-y divide-slate-200">
              {detail.attachments.map((att) => (
                <div key={att.id} className="flex items-center justify-between gap-3 py-2.5">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-slate-900">{att.filename}</p>
                    <p className="font-mono text-xs tabular-nums text-slate-500">
                      {formatBytes(att.size_bytes)} · {att.uploaded_by_email} ·{' '}
                      {formatShortDate(att.created_at)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void onDownloadAttachment(att.id, att.filename)}
                    className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Download</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <FindingExceptionsAndTimeline
        detail={detail}
        user={user}
        isDetailBusy={isDetailBusy}
        onRequestException={onRequestException}
        onDecideException={onDecideException}
      />
    </>
  );
}
