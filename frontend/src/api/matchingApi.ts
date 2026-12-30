import { KavachProblemError, type KavachApiClient, type ProblemDetails } from './client';
import type {
  AccuracyFeedbackItem,
  AccuracyFeedbackListResponse,
  AccuracyFeedbackStatus,
  AccuracyScorecard,
  FalsePositiveReportPayload,
  MatchJobStatus,
  MatchRunRequest,
  MatchRunSummary,
  VexSuppression,
  VexSuppressionCreatePayload,
  VexSuppressionListResponse,
} from '../types/findings';

function throwIfError(error: unknown, response: Response, fallbackMessage: string): never {
  const reqId = response.headers.get('X-Request-ID');
  if (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    'detail' in error &&
    'status' in error
  ) {
    throw new KavachProblemError(error as ProblemDetails, fallbackMessage, response.status, reqId);
  }
  throw new Error(`${fallbackMessage} (HTTP ${String(response.status)})`);
}

export async function getMatchingStatusApi(client: KavachApiClient): Promise<MatchJobStatus> {
  const { data, error, response } = await client.GET('/api/v1/findings/match/status');
  if (!data) {
    throwIfError(error, response, 'Unable to load vulnerability matching status');
  }
  return data as unknown as MatchJobStatus;
}

export async function triggerVulnerabilityMatchingApi(
  client: KavachApiClient,
  payload: MatchRunRequest = {},
): Promise<MatchRunSummary> {
  const { data, error, response } = await client.POST('/api/v1/findings/match', {
    body: {
      asset_ids: payload.asset_ids ?? null,
      full_rescan: payload.full_rescan ?? false,
      max_assets: payload.max_assets ?? null,
      time_budget_seconds: payload.time_budget_seconds ?? null,
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to run vulnerability matching');
  }
  return data as unknown as MatchRunSummary;
}

export async function listVexSuppressionsApi(
  client: KavachApiClient,
  params: {
    cve_or_advisory_id?: string | null;
    asset_id?: string | null;
    active_only?: boolean;
  } = {},
): Promise<VexSuppressionListResponse> {
  const { data, error, response } = await client.GET('/api/v1/vex-suppressions', {
    params: {
      query: {
        cve_or_advisory_id: params.cve_or_advisory_id ?? undefined,
        asset_id: params.asset_id ?? undefined,
        active_only: params.active_only ?? false,
      },
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to load VEX statements');
  }
  return data as unknown as VexSuppressionListResponse;
}

export async function createVexSuppressionApi(
  client: KavachApiClient,
  payload: VexSuppressionCreatePayload,
): Promise<VexSuppression> {
  const { data, error, response } = await client.POST('/api/v1/vex-suppressions', {
    body: {
      cve_or_advisory_id: payload.cve_or_advisory_id,
      state: payload.state,
      justification: payload.justification ?? null,
      impact_statement: payload.impact_statement ?? null,
      asset_id: payload.asset_id ?? null,
      package_name: payload.package_name ?? null,
      ecosystem: payload.ecosystem ?? null,
      expires_at: payload.expires_at ?? null,
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to save VEX statement');
  }
  return data as unknown as VexSuppression;
}

export async function revokeVexSuppressionApi(
  client: KavachApiClient,
  vexId: string,
): Promise<VexSuppression> {
  const { data, error, response } = await client.DELETE('/api/v1/vex-suppressions/{vex_id}', {
    params: {
      path: { vex_id: vexId },
    },
  });
  if (!data) {
    throwIfError(error, response, 'Unable to revoke VEX statement');
  }
  return data as unknown as VexSuppression;
}

export async function reportFindingFalsePositiveApi(
  client: KavachApiClient,
  findingId: string,
  payload: FalsePositiveReportPayload,
): Promise<AccuracyFeedbackItem> {
  const { data, error, response } = await client.POST(
    '/api/v1/findings/{finding_id}/false-positive',
    {
      params: { path: { finding_id: findingId } },
      body: {
        reason: payload.reason,
        justification: payload.justification,
        scope_asset_only: payload.scope_asset_only,
        expires_at: payload.expires_at ?? null,
      },
    },
  );
  if (!data) {
    throwIfError(error, response, 'Unable to report false positive');
  }
  return data as unknown as AccuracyFeedbackItem;
}

export async function listAccuracyFeedbackApi(
  client: KavachApiClient,
  status?: AccuracyFeedbackStatus | null,
): Promise<AccuracyFeedbackListResponse> {
  const { data, error, response } = await client.GET('/api/v1/accuracy/feedback', {
    params: status ? { query: { status } } : undefined,
  });
  if (!data) {
    throwIfError(error, response, 'Unable to load false-positive review queue');
  }
  return data as unknown as AccuracyFeedbackListResponse;
}

export async function reviewAccuracyFeedbackApi(
  client: KavachApiClient,
  feedbackId: string,
  payload: { decision: 'confirmed_error' | 'rejected'; review_note?: string | null },
): Promise<AccuracyFeedbackItem> {
  const { data, error, response } = await client.POST(
    '/api/v1/accuracy/feedback/{feedback_id}/review',
    {
      params: { path: { feedback_id: feedbackId } },
      body: {
        decision: payload.decision,
        review_note: payload.review_note ?? null,
      },
    },
  );
  if (!data) {
    throwIfError(error, response, 'Unable to submit feedback review decision');
  }
  return data as unknown as AccuracyFeedbackItem;
}

export async function getAccuracyScorecardApi(client: KavachApiClient): Promise<AccuracyScorecard> {
  const { data, error, response } = await client.GET('/api/v1/accuracy/scorecard');
  if (!data) {
    throwIfError(error, response, 'Unable to load accuracy scorecard');
  }
  return data as unknown as AccuracyScorecard;
}
