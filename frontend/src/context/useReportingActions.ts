import { useCallback, useMemo, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  buildCompactSecurityPdfClient,
  buildDashboardCsvStringClient,
  computeDashboardMetricsClient,
} from '../lib/reportingDomain';
import type {
  AgentSummary,
  AssetRecord,
  AuditLogEntry,
  CollectorRecord,
  ConnectorAlertRecord,
  ConnectorRecord,
  DashboardMetricsResponse,
  FindingListItem,
  ReportExportCreateInput,
  ReportExportRecord,
  ReportType,
  TeamRecord,
  UserSummary,
} from '../types/api';

export interface ReportingHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  teams: TeamRecord[];
  assets: AssetRecord[];
  findingsList: FindingListItem[];
  connectors: ConnectorRecord[];
  connectorAlerts: ConnectorAlertRecord[];
  collectors: CollectorRecord[];
  agents: AgentSummary[];
  liveDashboardMetrics: DashboardMetricsResponse | null;
  liveReportExports: ReportExportRecord[];
  demoReportExports: ReportExportRecord[];
  setLiveDashboardMetrics: Dispatch<SetStateAction<DashboardMetricsResponse | null>>;
  setLiveReportExports: Dispatch<SetStateAction<ReportExportRecord[]>>;
  setDemoReportExports: Dispatch<SetStateAction<ReportExportRecord[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

function triggerDownloadBlob(blob: Blob, filename: string): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1000);
}

export function useReportingActions(args: ReportingHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    teams,
    assets,
    findingsList,
    connectors,
    connectorAlerts,
    collectors,
    agents,
    liveDashboardMetrics,
    liveReportExports,
    demoReportExports,
    setLiveDashboardMetrics,
    setLiveReportExports,
    setDemoReportExports,
    appendAudit,
  } = args;

  const isDemoMode = import.meta.env.VITE_DEMO_MODE === 'true';

  const demoDashboardMetrics = useMemo<DashboardMetricsResponse | null>(() => {
    if (!isDemoMode || !user) return null;
    const tenantWide =
      user.role === 'admin' || user.role === 'auditor' || user.role === 'executive';
    const allowedTeamSet = new Set(user.team_ids);
    const scopedAssets = tenantWide
      ? assets.filter((a) => a.organization_id === user.organization_id)
      : assets.filter(
          (a) => a.organization_id === user.organization_id && allowedTeamSet.has(a.owner_team_id),
        );
    const scopedAssetIds = new Set(scopedAssets.map((a) => a.id));
    return computeDashboardMetricsClient({
      tenantId: user.organization_id,
      scopeKey: tenantWide ? 'tenant' : `groups:${user.team_ids.join(',')}`,
      groups: tenantWide ? teams : teams.filter((t) => allowedTeamSet.has(t.id)),
      assets: scopedAssets,
      findings: findingsList.filter((f) => scopedAssetIds.has(f.asset_id)),
      connectors: tenantWide
        ? connectors
        : connectors.filter((c) => allowedTeamSet.has(c.owner_group_id)),
      connectorAlerts,
      collectors: tenantWide
        ? collectors
        : collectors.filter((c) => allowedTeamSet.has(c.owner_group_id)),
      agents: tenantWide ? agents : agents.filter((a) => allowedTeamSet.has(a.owner_group_id)),
    });
  }, [
    agents,
    assets,
    collectors,
    connectorAlerts,
    connectors,
    findingsList,
    isDemoMode,
    teams,
    user,
  ]);

  const dashboardMetrics = isDemoMode ? demoDashboardMetrics : liveDashboardMetrics;

  const reportExports = useMemo<ReportExportRecord[]>(() => {
    if (!user) return [];
    const source = isDemoMode ? demoReportExports : liveReportExports;
    return source.filter(
      (item) => item.tenant_id === user.organization_id && item.requested_by_user_id === user.id,
    );
  }, [demoReportExports, isDemoMode, liveReportExports, user]);

  const fallbackRef = useRef({ demoDashboardMetrics, reportExports });
  fallbackRef.current = { demoDashboardMetrics, reportExports };

  const refreshDashboardMetrics = useCallback(
    async (refresh = false): Promise<DashboardMetricsResponse | null> => {
      if (!user) return null;
      if (!isDemoMode && apiBase) {
        const res = await apiClient.requestJson<DashboardMetricsResponse>(
          `/api/v1/dashboards/metrics${refresh ? '?refresh=true' : ''}`,
        );
        setLiveDashboardMetrics(res);
        return res;
      }
      return fallbackRef.current.demoDashboardMetrics;
    },
    [apiBase, apiClient, isDemoMode, setLiveDashboardMetrics, user],
  );

  const refreshMyReports = useCallback(async (): Promise<ReportExportRecord[]> => {
    if (!user) return [];
    if (!isDemoMode && apiBase) {
      const res = await apiClient.requestJson<{ items: ReportExportRecord[]; total: number }>(
        '/api/v1/reports',
      );
      setLiveReportExports(res.items);
      return res.items;
    }
    return fallbackRef.current.reportExports;
  }, [apiBase, apiClient, isDemoMode, setLiveReportExports, user]);

  const generateReportExport = useCallback(
    async (input: ReportExportCreateInput): Promise<ReportExportRecord> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const created = await apiClient.requestJson<ReportExportRecord>('/api/v1/reports', {
          method: 'POST',
          json: input,
        });
        setLiveReportExports((prev) => [created, ...prev.filter((r) => r.id !== created.id)]);
        return created;
      }
      if (!demoDashboardMetrics) throw new Error('Dashboard metrics are not ready.');
      const now = new Date();
      const effectiveType = user.role === 'executive' ? 'executive' : input.report_type;
      const title = input.title?.trim() || `Kavach ${effectiveType} report`;
      const payloadText =
        input.format === 'csv'
          ? buildDashboardCsvStringClient(demoDashboardMetrics, effectiveType)
          : buildCompactSecurityPdfClient(demoDashboardMetrics, effectiveType, title);
      const created: ReportExportRecord = {
        id: `rep-${Date.now().toString(36)}`,
        tenant_id: user.organization_id,
        requested_by_user_id: user.id,
        report_type: effectiveType,
        format: input.format,
        title,
        filename: `kavach-${effectiveType}-report-${now.toISOString().slice(0, 10)}.${input.format}`,
        content_type: input.format === 'csv' ? 'text/csv; charset=utf-8' : 'application/pdf',
        size_bytes: new Blob([payloadText]).size,
        sha256: `demo-${Date.now().toString(16)}`,
        scope_key: demoDashboardMetrics.scope_key,
        download_url: `/api/v1/reports/demo/download`,
        expires_at: new Date(now.getTime() + 7 * 86_400_000).toISOString(),
        created_at: now.toISOString(),
        demo_blob_text: payloadText,
      };
      setDemoReportExports((prev) => [created, ...prev]);
      return created;
    },
    [
      apiBase,
      apiClient,
      demoDashboardMetrics,
      isDemoMode,
      setDemoReportExports,
      setLiveReportExports,
      user,
    ],
  );

  const downloadReportExport = useCallback(
    async (reportId: string): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const resp = await apiClient.request(
          `/api/v1/reports/${encodeURIComponent(reportId)}/download`,
        );
        if (!resp.ok) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        const blob = await resp.blob();
        const match = /filename="([^"]+)"/i.exec(resp.headers.get('Content-Disposition') ?? '');
        triggerDownloadBlob(blob, match?.[1] ?? `kavach-report-${reportId}`);
        return;
      }
      const record = demoReportExports.find((item) => item.id === reportId);
      if (!record || record.tenant_id !== user.organization_id)
        throw new Error('Report export not found.');
      if (record.requested_by_user_id !== user.id) {
        throw new Error('Only the requester who generated this report may download it.');
      }
      triggerDownloadBlob(
        new Blob([record.demo_blob_text ?? ''], { type: record.content_type }),
        record.filename,
      );
    },
    [apiBase, apiClient, demoReportExports, isDemoMode, user],
  );

  const streamCsvReport = useCallback(
    async (reportType: ReportType): Promise<void> => {
      if (!user) throw new Error('Authentication required.');
      if (!isDemoMode && apiBase) {
        const resp = await apiClient.request(
          `/api/v1/reports/stream.csv?report_type=${encodeURIComponent(reportType)}`,
        );
        if (!resp.ok) {
          const data: unknown = await resp.json().catch(() => null);
          throw new Error(
            extractApiErrorMessage(data, resp.headers.get('X-Request-ID'), resp.status),
          );
        }
        const blob = await resp.blob();
        const match = /filename="([^"]+)"/i.exec(resp.headers.get('Content-Disposition') ?? '');
        triggerDownloadBlob(
          blob,
          match?.[1] ?? `kavach-${reportType}-report-${new Date().toISOString().slice(0, 10)}.csv`,
        );
        return;
      }
      if (!demoDashboardMetrics) throw new Error('Dashboard metrics are not ready.');
      const effectiveType = user.role === 'executive' ? 'executive' : reportType;
      const csvText = buildDashboardCsvStringClient(demoDashboardMetrics, effectiveType);
      triggerDownloadBlob(
        new Blob([csvText], { type: 'text/csv; charset=utf-8' }),
        `kavach-${effectiveType}-report-${new Date().toISOString().slice(0, 10)}.csv`,
      );
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'report.csv_streamed',
        target_type: 'dashboard_report',
        target_id: demoDashboardMetrics.scope_key,
        ip_address: '127.0.0.1',
        outcome: 'success',
        details: { report_type: reportType },
      });
    },
    [apiBase, apiClient, appendAudit, demoDashboardMetrics, isDemoMode, user],
  );

  return {
    dashboardMetrics,
    reportExports,
    refreshDashboardMetrics,
    refreshMyReports,
    generateReportExport,
    downloadReportExport,
    streamCsvReport,
  };
}
