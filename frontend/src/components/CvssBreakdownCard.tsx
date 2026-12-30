import { AlertTriangle } from 'lucide-react';
import {
  formatCvssDisplay,
  formatCvssSourceLabel,
  formatDistroSeveritySource,
  parseCvssVectorBreakdown,
} from '../lib/cvssDomain';
import type { CvssMetricBreakdownItem } from '../types/vulnerabilities';

interface CvssBreakdownCardProps {
  cvssScore: number | null;
  cvssVector: string | null;
  cvssVersion?: string | null;
  cvssSource?: string | null;
  cvssRetrievedAt?: string | null;
  cvssStatus?: string | null;
  cvssDisplay?: string | null;
  cvssMismatch?: boolean;
  cvssCalculatedScore?: number | null;
  cvssV4Score?: number | null;
  cvssV4Vector?: string | null;
  cvssBreakdown?: CvssMetricBreakdownItem[];
  adjustedCvssScore?: number | null;
  adjustedCvssVector?: string | null;
  adjustedCvssProvenance?: Record<string, unknown> | null;
  distroSeverity?: string | null;
  distroSeveritySource?: string | null;
}

function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function CvssBreakdownCard({
  cvssScore,
  cvssVector,
  cvssVersion,
  cvssSource,
  cvssRetrievedAt,
  cvssStatus,
  cvssDisplay,
  cvssMismatch,
  cvssCalculatedScore,
  cvssV4Score,
  cvssV4Vector,
  cvssBreakdown,
  adjustedCvssScore,
  adjustedCvssVector,
  adjustedCvssProvenance,
  distroSeverity,
  distroSeveritySource,
}: CvssBreakdownCardProps) {
  const display = cvssDisplay || formatCvssDisplay(cvssScore, cvssStatus);
  const parsed = parseCvssVectorBreakdown(cvssVector);
  const metrics =
    cvssBreakdown && cvssBreakdown.length > 0 ? cvssBreakdown : (parsed?.metrics ?? []);
  const resolvedVersion = cvssVersion ?? parsed?.version ?? null;
  const isPending = cvssScore === null && (cvssStatus ?? 'pending').toLowerCase() !== 'rejected';

  return (
    <section
      aria-label="CVSS score provenance and vector breakdown"
      className="rounded-lg border border-slate-200 bg-white p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-3.5">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Authoritative CVSS &amp; Vector Breakdown
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            NVD base score takes precedence; falls back to clearly labelled CNA or vendor score.
            Distro severity is kept separate and never presented as CVSS.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-right">
          <div>
            <div className="text-[11px] uppercase tracking-wide text-slate-500">CVSS Score</div>
            <div
              className={`font-mono text-lg font-bold tabular-nums ${
                isPending ? 'text-amber-700' : 'text-slate-900'
              }`}
            >
              {display}
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              {resolvedVersion ? `v${resolvedVersion} · ` : ''}
              {cvssSource ? formatCvssSourceLabel(cvssSource) : isPending ? 'Awaiting NVD' : '—'}
            </div>
          </div>

          {adjustedCvssScore !== null && adjustedCvssScore !== undefined && (
            <div className="border-l border-slate-200 pl-4 text-right">
              <div className="text-[11px] uppercase tracking-wide text-slate-500">
                Adjusted Score
              </div>
              <div className="font-mono text-lg font-bold tabular-nums text-sky-900">
                {adjustedCvssScore.toFixed(1)}
              </div>
              <div className="font-mono text-[11px] text-slate-500">
                {typeof adjustedCvssProvenance?.base_source === 'string'
                  ? `ctx · ${adjustedCvssProvenance.base_source}`
                  : 'Asset context'}
              </div>
            </div>
          )}

          {distroSeverity && (
            <div className="border-l border-slate-200 pl-4 text-right">
              <div className="text-[11px] uppercase tracking-wide text-slate-500">
                {formatDistroSeveritySource(distroSeveritySource)}
              </div>
              <div className="font-mono text-sm font-semibold uppercase text-slate-800">
                {distroSeverity}
              </div>
              <div className="text-[11px] text-slate-400">Separate from CVSS</div>
            </div>
          )}
        </div>
      </div>

      {cvssMismatch && (
        <div className="mt-3 flex items-center gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>
            Vector/score mismatch detected: reported {display} differs from calculated CVSS{' '}
            {resolvedVersion ? `v${resolvedVersion}` : ''} base score{' '}
            {cvssCalculatedScore !== null && cvssCalculatedScore !== undefined
              ? cvssCalculatedScore.toFixed(1)
              : '—'}
            .
          </span>
        </div>
      )}

      {cvssVector && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="break-all font-mono text-slate-700">{cvssVector}</span>
          {cvssRetrievedAt && (
            <span className="font-mono text-[11px] text-slate-500">
              Retrieved {formatDate(cvssRetrievedAt)}
            </span>
          )}
        </div>
      )}

      {metrics.length > 0 ? (
        <dl className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          {metrics.map((item) => (
            <div
              key={item.metric}
              className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2"
            >
              <dt className="text-[11px] font-medium text-slate-500">
                {item.label} <span className="font-mono text-slate-400">({item.metric})</span>
              </dt>
              <dd className="mt-0.5 text-xs font-semibold text-slate-900">
                {item.value}{' '}
                <span className="font-mono font-normal text-slate-500">[{item.code}]</span>
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="mt-3 text-xs text-slate-500">
          {isPending
            ? 'CVSS pending — excluded explicitly from the risk score breakdown until NVD or CNA analysis arrives.'
            : 'No CVSS vector string available for metric breakdown.'}
        </p>
      )}

      {adjustedCvssVector && adjustedCvssVector !== cvssVector && (
        <div className="mt-3 border-t border-slate-100 pt-2.5 text-xs text-slate-600">
          <span className="font-semibold text-slate-800">Adjusted vector:</span>{' '}
          <span className="break-all font-mono text-[11px] text-slate-700">
            {adjustedCvssVector}
          </span>
        </div>
      )}

      {cvssV4Score !== null &&
        cvssV4Score !== undefined &&
        cvssV4Vector &&
        cvssV4Vector !== cvssVector && (
          <div className="mt-4 border-t border-slate-100 pt-3 text-xs text-slate-600">
            <span className="font-semibold text-slate-800">CVSS v4.0 (secondary):</span>{' '}
            <span className="font-mono font-semibold text-slate-900">{cvssV4Score.toFixed(1)}</span>{' '}
            <span className="break-all font-mono text-[11px] text-slate-500">{cvssV4Vector}</span>
          </div>
        )}
    </section>
  );
}
