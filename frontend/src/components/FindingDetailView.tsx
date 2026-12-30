import type { FormEvent } from 'react';
import { AlertTriangle, CheckCircle2, RotateCcw, ShieldCheck } from 'lucide-react';
import type { KavachApiClient } from '../api/client';
import { formatInventoryFreshness, freshnessTextClass } from '../lib/agentOperations';
import {
  buildMitigationGuidance,
  classifyFixStatus,
  formatFixStatusLabel,
} from '../lib/patchPlanDomain';
import {
  FINDING_STATUS_LABELS,
  VERIFICATION_METHOD_LABELS,
  VERIFICATION_STATUS_LABELS,
} from '../lib/findingDomain';
import { formatSourceDisplayName } from '../lib/identityDomain';
import { formatConfidenceLabel } from '../lib/matchingDomain';
import type {
  ExceptionType,
  FindingDetail,
  FindingListItem,
  FindingStatus,
  FindingTicket,
  Severity,
  TeamRecord,
  TicketingProvider,
  UserSummary,
} from '../types/api';
import { formatCvssDisplay } from '../lib/cvssDomain';
import { CvssBreakdownCard } from './CvssBreakdownCard';
import { FindingCollaborationPanel } from './FindingCollaborationPanel';
import { FindingMatchAndVexPanel } from './FindingMatchAndVexPanel';
import { FindingStatusAndAssignCards } from './FindingStatusAndAssignCards';

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-medium',
  low: 'text-slate-700',
  info: 'text-slate-500',
};

const SLA_TEXT_STYLES: Record<string, string> = {
  overdue: 'text-red-700 font-semibold',
  approaching: 'text-amber-700 font-semibold',
  ok: 'text-emerald-700',
  closed: 'text-slate-500',
  none: 'text-slate-400',
};

const FACTOR_BAR_STYLES: Record<string, string> = {
  cvss: 'bg-slate-900',
  epss: 'bg-orange-600',
  kev: 'bg-red-600',
  vendor_score: 'bg-indigo-600',
  asset_criticality: 'bg-teal-600',
  internet_exposure: 'bg-amber-600',
};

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

function formatSlaCountdown(
  item: Pick<FindingListItem, 'sla_status' | 'sla_due' | 'hours_remaining' | 'is_overdue'>,
): string {
  if (item.sla_status === 'closed') return 'Closed';
  if (!item.sla_due || item.hours_remaining === null) return 'No SLA';
  const absHours = Math.abs(item.hours_remaining);
  const label =
    absHours >= 48 ? `${String(Math.round(absHours / 24))}d` : `${String(Math.round(absHours))}h`;
  if (item.is_overdue) return `Overdue by ${label}`;
  if (item.sla_status === 'approaching') return `Due in ${label} (Approaching)`;
  return `Due in ${label}`;
}

interface FindingDetailViewProps {
  detail: FindingDetail;
  apiClient: KavachApiClient;
  isLiveBackend: boolean;
  canManageVex: boolean;
  user: UserSummary | null;
  users: readonly UserSummary[];
  teams: readonly TeamRecord[];
  findingTickets: readonly FindingTicket[];
  canCreateTicket: boolean;
  isDetailBusy: boolean;
  assignUserId: string;
  assignGroupId: string;
  onChangeAssignUserId: (id: string) => void;
  onChangeAssignGroupId: (id: string) => void;
  onTransition: (nextStatus: FindingStatus, note: string | null) => Promise<void>;
  onTriggerVerification: () => Promise<void>;
  onSimulateVerificationOutcome: (outcome: 'verified' | 'regressed') => Promise<void>;
  onAssign: (event: FormEvent) => Promise<void>;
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
  onVexChanged: () => Promise<void>;
}

export function FindingDetailView({
  detail,
  apiClient,
  isLiveBackend,
  canManageVex,
  user,
  users,
  teams,
  findingTickets,
  canCreateTicket,
  isDetailBusy,
  assignUserId,
  assignGroupId,
  onChangeAssignUserId,
  onChangeAssignGroupId,
  onTransition,
  onTriggerVerification,
  onSimulateVerificationOutcome,
  onAssign,
  onCreateTicket,
  onAddComment,
  onUploadAttachment,
  onDownloadAttachment,
  onRequestException,
  onDecideException,
  onVexChanged,
}: FindingDetailViewProps) {
  const linkedTickets = findingTickets.filter((t) => t.finding_id === detail.id);

  return (
    <>
      <section className="space-y-5 rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
              <span className="font-mono font-semibold text-slate-900">
                {detail.cve_id ?? detail.external_id}
              </span>
              <span aria-hidden="true">·</span>
              <span className={SEVERITY_TEXT_STYLES[detail.severity]}>
                {detail.severity.toUpperCase()}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-medium text-slate-900">
                {FINDING_STATUS_LABELS[detail.status]}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">
                CVSS{' '}
                {detail.cvss_display ?? formatCvssDisplay(detail.cvss_score, detail.cvss_status)}
              </span>
              {detail.is_kev && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-semibold text-red-700">CISA KEV</span>
                </>
              )}
              {detail.reopened_count > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-amber-700">
                    Reopened {detail.reopened_count}×
                  </span>
                </>
              )}
              {detail.match_confidence && (
                <>
                  <span aria-hidden="true">·</span>
                  <span
                    className={
                      detail.match_confidence === 'low'
                        ? 'font-medium text-red-700'
                        : 'text-slate-700'
                    }
                  >
                    {formatConfidenceLabel(detail.match_confidence)}
                  </span>
                </>
              )}
              {detail.vex_suppression_id && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-medium text-emerald-700">VEX suppressed</span>
                </>
              )}
            </div>
            <h2 className="text-lg font-semibold text-slate-900">{detail.title}</h2>
            <p className="text-xs text-slate-600">
              Asset: <span className="font-medium text-slate-900">{detail.asset_name}</span>
              {' · '}Env: <span className="font-mono">{detail.asset_environment}</span>
              {' · '}Criticality:{' '}
              <span className="font-mono tabular-nums">{detail.asset_criticality}/5</span>
              {' · '}Exposure:{' '}
              <span>{detail.internet_exposed ? 'Internet-exposed' : 'Internal'}</span>
            </p>
          </div>

          <div className="flex shrink-0 items-start gap-6">
            <div className="text-right">
              <p className="text-xs text-slate-500">Risk Score</p>
              <p className="font-mono text-2xl font-bold tabular-nums text-slate-900">
                {detail.risk_score.toFixed(1)}
              </p>
            </div>
            <div className="text-right">
              <p className="text-xs text-slate-500">SLA Status</p>
              <p
                className={`font-mono text-sm tabular-nums ${SLA_TEXT_STYLES[detail.sla_status] ?? 'text-slate-500'}`}
              >
                {formatSlaCountdown(detail)}
              </p>
              {detail.sla_due && (
                <p className="font-mono text-xs tabular-nums text-slate-500">
                  {formatShortDate(detail.sla_due)}
                </p>
              )}
            </div>
          </div>
        </div>

        {detail.vulnerability_description && (
          <p className="text-sm leading-relaxed text-slate-700">
            {detail.vulnerability_description}
          </p>
        )}

        {(() => {
          const fixStatus = detail.fix_status ?? classifyFixStatus(detail.match_evidence);
          if (fixStatus === 'fix_available') return null;
          const mitigation =
            detail.mitigation_guidance ||
            buildMitigationGuidance({
              fixStatus,
              packageName: detail.match_evidence?.package_name ?? null,
              ecosystem: detail.match_evidence?.ecosystem ?? null,
              cveOrId: detail.cve_id ?? detail.external_id,
              isKev: detail.is_kev,
              internetExposed: detail.internet_exposed,
            });
          return (
            <div
              role="note"
              className="flex flex-wrap items-start justify-between gap-3 rounded-md border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <p className="font-semibold">
                  {formatFixStatusLabel(fixStatus)} — Compensating Controls &amp; Mitigation
                </p>
                <p className="leading-relaxed text-amber-900">{mitigation}</p>
              </div>
              <span className="shrink-0 rounded border border-amber-400 bg-white px-2 py-0.5 font-medium text-amber-950">
                Use Exception or VEX below
              </span>
            </div>
          );
        })()}

        <CvssBreakdownCard
          cvssScore={detail.cvss_score}
          cvssVector={detail.cvss_vector}
          cvssVersion={detail.cvss_version}
          cvssSource={detail.cvss_source}
          cvssRetrievedAt={detail.cvss_retrieved_at}
          cvssStatus={detail.cvss_status}
          cvssDisplay={detail.cvss_display}
          cvssMismatch={detail.cvss_mismatch}
          cvssCalculatedScore={detail.cvss_calculated_score}
          cvssV4Score={detail.cvss_v4_score}
          cvssV4Vector={detail.cvss_v4_vector}
          cvssBreakdown={detail.cvss_breakdown}
          distroSeverity={detail.distro_severity}
          distroSeveritySource={detail.distro_severity_source}
        />

        <div className="space-y-2 border-t border-slate-200 pt-4 text-xs text-slate-600">
          <p>
            <span className="font-medium text-slate-900">{detail.seen_by_label}</span>
            {' · '}First seen{' '}
            <span className="font-mono tabular-nums">{formatDateTime(detail.first_seen_at)}</span>
            {' · '}Last seen{' '}
            <span className="font-mono tabular-nums">{formatDateTime(detail.last_seen_at)}</span>
            {' · '}Last inventory{' '}
            {(() => {
              const inv = formatInventoryFreshness(detail.last_inventory_at);
              return (
                <span
                  className={`font-mono tabular-nums ${freshnessTextClass(inv.level)}`}
                  title={inv.title}
                >
                  {inv.label}
                  {detail.last_inventory_at ? ` (${formatDateTime(detail.last_inventory_at)})` : ''}
                </span>
              );
            })()}
          </p>
          {detail.has_source_conflict && detail.conflict_summary && (
            <div className="flex items-center gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
              <span>{detail.conflict_summary}</span>
            </div>
          )}
        </div>
      </section>

      <FindingStatusAndAssignCards
        detail={detail}
        users={users}
        teams={teams}
        isDetailBusy={isDetailBusy}
        assignUserId={assignUserId}
        assignGroupId={assignGroupId}
        onChangeAssignUserId={onChangeAssignUserId}
        onChangeAssignGroupId={onChangeAssignGroupId}
        onTransition={onTransition}
        onAssign={onAssign}
      />

      <section
        aria-labelledby="finding-verification-heading"
        className="space-y-4 rounded-lg border border-slate-200 bg-white p-6"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-slate-700" aria-hidden="true" />
              <h3
                id="finding-verification-heading"
                className="text-sm font-semibold text-slate-900"
              >
                Targeted Verification &amp; Regression Loop
              </h3>
            </div>
            <p className="text-xs text-slate-600">
              Fixing schedules an automatic agent inventory check or scoped rescan. Disappearing
              evidence marks the finding Verified; returning evidence auto-reopens it.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {detail.status === 'fixed' && (user?.role === 'admin' || user?.role === 'analyst') && (
              <button
                type="button"
                disabled={isDetailBusy}
                onClick={() => void onTriggerVerification()}
                className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Trigger Verification Check</span>
              </button>
            )}
            {!isLiveBackend && detail.status === 'fixed' && (
              <button
                type="button"
                disabled={isDetailBusy}
                onClick={() => void onSimulateVerificationOutcome('verified')}
                className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-60"
              >
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Simulate Clean Check (Auto-Verify)</span>
              </button>
            )}
            {!isLiveBackend && (detail.status === 'fixed' || detail.status === 'verified') && (
              <button
                type="button"
                disabled={isDetailBusy}
                onClick={() => void onSimulateVerificationOutcome('regressed')}
                className="inline-flex min-h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-60"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Simulate Regression (Auto-Reopen)</span>
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs sm:grid-cols-4">
          <div>
            <p className="text-slate-500">Verification State</p>
            <p className="mt-1 font-mono font-semibold text-slate-900">
              {VERIFICATION_STATUS_LABELS[detail.verification_status ?? 'none']}
            </p>
          </div>
          <div>
            <p className="text-slate-500">Method</p>
            <p className="mt-1 font-mono text-slate-900">
              {detail.verification_method
                ? VERIFICATION_METHOD_LABELS[detail.verification_method]
                : '—'}
            </p>
          </div>
          <div>
            <p className="text-slate-500">Scheduled</p>
            <p className="mt-1 font-mono tabular-nums text-slate-900">
              {formatDateTime(detail.verification_scheduled_at ?? null)}
            </p>
          </div>
          <div>
            <p className="text-slate-500">Completed</p>
            <p className="mt-1 font-mono tabular-nums text-slate-900">
              {formatDateTime(detail.verification_completed_at ?? null)}
            </p>
          </div>
        </div>

        {detail.verification_evidence && Object.keys(detail.verification_evidence).length > 0 && (
          <div className="rounded-xs border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700">
            <span className="font-semibold text-slate-900">Latest verification evidence: </span>
            {Object.entries(detail.verification_evidence)
              .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
              .join(' · ')}
          </div>
        )}

        {(detail.verifications ?? []).length > 0 && (
          <div className="divide-y divide-slate-200 border-t border-slate-200">
            {(detail.verifications ?? []).map((ver) => (
              <div
                key={ver.id}
                className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
              >
                <div className="min-w-0 space-y-0.5">
                  <p className="font-medium text-slate-900">
                    <span className="font-mono">{VERIFICATION_METHOD_LABELS[ver.method]}</span>
                    {' · '}
                    <span
                      className={`rounded-xs border px-1.5 py-0.5 font-mono text-[11px] ${
                        ver.status === 'verified'
                          ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                          : ver.status === 'regressed'
                            ? 'border-red-300 bg-red-50 text-red-800'
                            : 'border-sky-300 bg-sky-50 text-sky-900'
                      }`}
                    >
                      {VERIFICATION_STATUS_LABELS[ver.status]}
                    </span>
                    {ver.target_summary && (
                      <span className="ml-2 font-mono text-slate-600">{ver.target_summary}</span>
                    )}
                  </p>
                  {Object.keys(ver.evidence).length > 0 && (
                    <p className="font-mono text-[11px] text-slate-500">
                      {Object.entries(ver.evidence)
                        .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`)
                        .join(' · ')}
                    </p>
                  )}
                </div>
                <span className="font-mono tabular-nums text-slate-500">
                  {formatDateTime(ver.completed_at ?? ver.scheduled_at)}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-6">
          <h3 className="text-sm font-semibold text-slate-900">Risk Score Factor Breakdown</h3>
          {detail.risk_breakdown ? (
            <div className="space-y-3">
              {detail.risk_breakdown.factors.map((factor) => (
                <div key={factor.factor} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-800">{factor.label}</span>
                    <span className="font-mono tabular-nums text-slate-600">
                      {factor.contribution.toFixed(1)} / {factor.effective_weight_pct.toFixed(0)}{' '}
                      pts
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-sm bg-slate-100">
                    <div
                      className={`h-full ${FACTOR_BAR_STYLES[factor.factor] ?? 'bg-slate-700'}`}
                      style={{
                        width: `${String(Math.min(100, Math.round(factor.normalized_score)))}%`,
                      }}
                    />
                  </div>
                  <p className="text-xs text-slate-500">{factor.explanation}</p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">
              Score breakdown will appear after risk recomputation.
            </p>
          )}
        </section>

        <section className="space-y-3 rounded-lg border border-slate-200 bg-white p-6">
          <h3 className="text-sm font-semibold text-slate-900">
            Source Provenance ({detail.sources.length || detail.seen_sources.length})
          </h3>
          {detail.sources.length > 0 ? (
            <div className="divide-y divide-slate-200">
              {detail.sources.map((src) => (
                <div
                  key={src.id}
                  className="flex items-center justify-between gap-3 py-2.5 text-xs"
                >
                  <div>
                    <p className="font-medium text-slate-900">
                      {formatSourceDisplayName(src.source)}
                    </p>
                    <p className="font-mono text-slate-500">{src.source_finding_id}</p>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <p className="text-slate-800">{src.state}</p>
                    <p className="text-slate-500">{formatShortDate(src.last_seen_at)}</p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-600">{detail.seen_by_label}</p>
          )}
        </section>
      </div>

      <FindingMatchAndVexPanel
        detail={detail}
        apiClient={apiClient}
        canManageVex={canManageVex}
        isLiveBackend={isLiveBackend}
        onVexChanged={onVexChanged}
      />

      <FindingCollaborationPanel
        detail={detail}
        user={user}
        canCreateTicket={canCreateTicket}
        linkedTickets={linkedTickets}
        isDetailBusy={isDetailBusy}
        onCreateTicket={onCreateTicket}
        onAddComment={onAddComment}
        onUploadAttachment={onUploadAttachment}
        onDownloadAttachment={onDownloadAttachment}
        onRequestException={onRequestException}
        onDecideException={onDecideException}
      />
    </>
  );
}
