import { KavachProblemError, type KavachApiClient, type ProblemDetails } from './client';
import type {
  AssessmentCreatePayload,
  AssessmentDetail,
  AssessmentDiffResponse,
  AssessmentListResponse,
  AssessmentReportCreatePayload,
  AssessmentReportListResponse,
  AssessmentReportSummary,
  AssessmentReportType,
} from '../types/api';

function extractFilenameFromDisposition(
  headerValue: string | null,
  fallback: string,
): string {
  if (!headerValue) return fallback;
  const match = /filename="?([^";]+)"?/i.exec(headerValue);
  return match?.[1] ? match[1] : fallback;
}

function triggerBrowserDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    setTimeout(() => {
      URL.revokeObjectURL(objectUrl);
    }, 1000);
  }
}

export async function listAssessmentsApi(
  client: KavachApiClient,
  limit = 50,
): Promise<AssessmentListResponse> {
  return client.requestJson<AssessmentListResponse>(
    `/api/v1/assessments?limit=${encodeURIComponent(String(limit))}`,
    { method: 'GET' },
  );
}

export async function createAssessmentApi(
  client: KavachApiClient,
  payload: AssessmentCreatePayload,
): Promise<AssessmentDetail> {
  return client.requestJson<AssessmentDetail>('/api/v1/assessments', {
    method: 'POST',
    json: {
      title: payload.title,
      scope_type: payload.scope_type,
      scope_id: payload.scope_id ?? null,
      asset_ids: payload.asset_ids ?? [],
      previous_assessment_id: payload.previous_assessment_id ?? null,
    },
  });
}

export async function getAssessmentDetailApi(
  client: KavachApiClient,
  assessmentId: string,
): Promise<AssessmentDetail> {
  return client.requestJson<AssessmentDetail>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}`,
    { method: 'GET' },
  );
}

export async function getAssessmentDiffApi(
  client: KavachApiClient,
  assessmentId: string,
  againstAssessmentId?: string | null,
): Promise<AssessmentDiffResponse> {
  const qs = againstAssessmentId
    ? `?against_assessment_id=${encodeURIComponent(againstAssessmentId)}`
    : '';
  return client.requestJson<AssessmentDiffResponse>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/diff${qs}`,
    { method: 'GET' },
  );
}

export async function listAssessmentReportsApi(
  client: KavachApiClient,
  assessmentId: string,
): Promise<AssessmentReportListResponse> {
  return client.requestJson<AssessmentReportListResponse>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/reports`,
    { method: 'GET' },
  );
}

export async function generateAssessmentReportApi(
  client: KavachApiClient,
  assessmentId: string,
  payload: AssessmentReportCreatePayload,
): Promise<AssessmentReportSummary> {
  return client.requestJson<AssessmentReportSummary>(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/reports`,
    {
      method: 'POST',
      json: {
        report_type: payload.report_type,
        format: payload.format,
        title: payload.title ?? null,
      },
    },
  );
}

export async function downloadAssessmentReportApi(
  client: KavachApiClient,
  reportId: string,
  fallbackFilename: string,
): Promise<{ filename: string; sha256: string | null }> {
  const response = await client.request(
    `/api/v1/assessments/reports/${encodeURIComponent(reportId)}/download`,
    {
      method: 'GET',
      headers: { Accept: '*/*' },
    },
  );
  if (!response.ok) {
    const reqId = response.headers.get('X-Request-ID');
    const errBody: unknown = await response.json().catch(() => null);
    throw new KavachProblemError(
      errBody && typeof errBody === 'object' && 'code' in errBody
        ? (errBody as ProblemDetails)
        : null,
      `Unable to download report (HTTP ${String(response.status)})`,
      response.status,
      reqId,
    );
  }
  const blob = await response.blob();
  const filename = extractFilenameFromDisposition(
    response.headers.get('Content-Disposition'),
    fallbackFilename,
  );
  triggerBrowserDownload(blob, filename);
  return {
    filename,
    sha256: response.headers.get('X-Content-SHA256'),
  };
}

export async function streamAssessmentCsvApi(
  client: KavachApiClient,
  assessmentId: string,
  reportType: AssessmentReportType,
): Promise<{ filename: string; snapshotSha256: string | null }> {
  const response = await client.request(
    `/api/v1/assessments/${encodeURIComponent(assessmentId)}/reports/stream.csv?report_type=${encodeURIComponent(reportType)}`,
    {
      method: 'GET',
      headers: { Accept: 'text/csv, */*' },
    },
  );
  if (!response.ok) {
    const reqId = response.headers.get('X-Request-ID');
    const errBody: unknown = await response.json().catch(() => null);
    throw new KavachProblemError(
      errBody && typeof errBody === 'object' && 'code' in errBody
        ? (errBody as ProblemDetails)
        : null,
      `Unable to stream CSV report (HTTP ${String(response.status)})`,
      response.status,
      reqId,
    );
  }
  const blob = await response.blob();
  const fallback = `kavach-assessment-${assessmentId.slice(0, 8)}-${reportType}.csv`;
  const filename = extractFilenameFromDisposition(
    response.headers.get('Content-Disposition'),
    fallback,
  );
  triggerBrowserDownload(blob, filename);
  return {
    filename,
    snapshotSha256: response.headers.get('X-Assessment-Snapshot-SHA256'),
  };
}
