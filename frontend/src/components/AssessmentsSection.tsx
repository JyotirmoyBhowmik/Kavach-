import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileCheck2,
  FileSpreadsheet,
  GitCompare,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  createAssessmentApi,
  downloadAssessmentReportApi,
  generateAssessmentReportApi,
  getAssessmentDetailApi,
  getAssessmentDiffApi,
  listAssessmentReportsApi,
  listAssessmentsApi,
  streamAssessmentCsvApi,
} from '../api/assessmentsApi';
import { useAuth } from '../context/AuthContext';
import {
  canCreateAssessmentForRole,
  filterAssessmentConfigChecks,
  filterAssessmentFindings,
  filterDiffItems,
  formatBytesCompact,
  getAllowedReportTypesForRole,
  truncateDigest,
  validateCreateAssessmentInput,
  type DiffFilterChangeType,
} from '../lib/assessmentDomain';
import type {
  AssessmentReportFormat,
  AssessmentReportType,
  AssessmentScopeType,
} from '../types/api';

type DetailTab = 'overview' | 'findings' | 'diff' | 'reports';

const SEVERITY_BADGE_CLASSES: Record<string, string> = {
  critical: 'border-rose-300 bg-rose-50 text-rose-800',
  high: 'border-amber-300 bg-amber-50 text-amber-900',
  medium: 'border-yellow-300 bg-yellow-50 text-yellow-900',
  low: 'border-slate-300 bg-slate-100 text-slate-800',
  info: 'border-slate-200 bg-slate-50 text-slate-600',
};

const DIFF_BADGE_CLASSES: Record<string, string> = {
  new: 'border-rose-300 bg-rose-50 text-rose-800',
  fixed: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  unchanged: 'border-slate-200 bg-slate-100 text-slate-700',
};

const CONFIG_STATUS_CLASSES: Record<string, string> = {
  pass: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  fail: 'border-rose-300 bg-rose-50 text-rose-800',
  warn: 'border-amber-300 bg-amber-50 text-amber-900',
  error: 'border-rose-300 bg-rose-50 text-rose-900',
  not_applicable: 'border-slate-200 bg-slate-100 text-slate-600',
};

const REPORT_TYPE_LABELS: Record<AssessmentReportType, string> = {
  executive_summary: 'Executive Summary',
  technical_asset: 'Technical Report (Per Asset)',
  compliance_config: 'Configuration Compliance Summary',
};

export function AssessmentsSection() {
  const { apiClient, user, domains, groups, assets } = useAuth();
  const queryClient = useQueryClient();

  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [showCreateForm, setShowCreateForm] = useState(false);

  // Create assessment form state
  const [newTitle, setNewTitle] = useState('');
  const [newScopeType, setNewScopeType] = useState<AssessmentScopeType>(() =>
    user?.role === 'admin' ? 'tenant' : 'group',
  );
  const [newScopeId, setNewScopeId] = useState('');
  const [newAssetIds, setNewAssetIds] = useState<string[]>([]);
  const [newPrevId, setNewPrevId] = useState('');
  const [createError, setCreateError] = useState<string | null>(null);
  const [isCreating, setIsCreating] = useState(false);

  // Findings filters
  const [findingSearch, setFindingSearch] = useState('');
  const [findingSeverity, setFindingSeverity] = useState('all');
  const [findingStatus, setFindingStatus] = useState('all');
  const [findingAssetId, setFindingAssetId] = useState('all');
  const [findingConfidence, setFindingConfidence] = useState('all');
  const [findingKevOnly, setFindingKevOnly] = useState(false);

  // Config check filters
  const [configSearch, setConfigSearch] = useState('');
  const [configStatus, setConfigStatus] = useState('all');
  const [configAssetId, setConfigAssetId] = useState('all');

  // Diff filters & baseline override
  const [diffChangeType, setDiffChangeType] = useState<DiffFilterChangeType>('all');
  const [diffSearch, setDiffSearch] = useState('');
  const [againstIdOverride, setAgainstIdOverride] = useState<string>('');

  // Report generation controls
  const allowedReportTypes = useMemo(
    () => getAllowedReportTypesForRole(user?.role ?? 'auditor'),
    [user?.role],
  );
  const [reportType, setReportType] = useState<AssessmentReportType>(
    () => allowedReportTypes[0] ?? 'executive_summary',
  );
  const [reportFormat, setReportFormat] = useState<AssessmentReportFormat>('pdf');
  const [reportTitleInput, setReportTitleInput] = useState('');
  const [reportFeedback, setReportFeedback] = useState<string | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!allowedReportTypes.includes(reportType)) {
      setReportType(allowedReportTypes[0] ?? 'executive_summary');
    }
  }, [allowedReportTypes, reportType]);

  const listQuery = useQuery({
    queryKey: ['assessments-list', user?.id],
    queryFn: () => listAssessmentsApi(apiClient, 50),
    enabled: Boolean(user),
  });

  const assessments = useMemo(() => listQuery.data?.items ?? [], [listQuery.data?.items]);

  useEffect(() => {
    if (assessments.length === 0) {
      setSelectedAssessmentId(null);
      return;
    }
    if (!selectedAssessmentId || !assessments.some((a) => a.id === selectedAssessmentId)) {
      setSelectedAssessmentId(assessments[0]?.id ?? null);
    }
  }, [assessments, selectedAssessmentId]);

  useEffect(() => {
    setAgainstIdOverride('');
    setFindingAssetId('all');
    setConfigAssetId('all');
  }, [selectedAssessmentId]);

  const detailQuery = useQuery({
    queryKey: ['assessment-detail', selectedAssessmentId],
    queryFn: () => {
      if (!selectedAssessmentId) throw new Error('No assessment selected');
      return getAssessmentDetailApi(apiClient, selectedAssessmentId);
    },
    enabled: Boolean(selectedAssessmentId),
  });

  const diffQuery = useQuery({
    queryKey: ['assessment-diff', selectedAssessmentId, againstIdOverride],
    queryFn: () => {
      if (!selectedAssessmentId) throw new Error('No assessment selected');
      return getAssessmentDiffApi(
        apiClient,
        selectedAssessmentId,
        againstIdOverride ? againstIdOverride : undefined,
      );
    },
    enabled: Boolean(selectedAssessmentId) && activeTab === 'diff',
  });

  const reportsQuery = useQuery({
    queryKey: ['assessment-reports', selectedAssessmentId],
    queryFn: () => {
      if (!selectedAssessmentId) throw new Error('No assessment selected');
      return listAssessmentReportsApi(apiClient, selectedAssessmentId);
    },
    enabled: Boolean(selectedAssessmentId) && activeTab === 'reports',
  });

  const canCreate = canCreateAssessmentForRole(user?.role ?? 'auditor');
  const isTenantAdmin = user?.role === 'admin';
  const isExecutive = user?.role === 'executive';

  const handleCopyText = useCallback(async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      setTimeout(() => {
        setCopiedId((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      // ignore clipboard errors cleanly
    }
  }, []);

  const handleCreateSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const validationMsg = validateCreateAssessmentInput({
      title: newTitle,
      scopeType: newScopeType,
      scopeId: newScopeId,
      assetIds: newAssetIds,
    });
    if (validationMsg) {
      setCreateError(validationMsg);
      return;
    }

    setCreateError(null);
    setIsCreating(true);
    try {
      const created = await createAssessmentApi(apiClient, {
        title: newTitle.trim(),
        scope_type: newScopeType,
        scope_id: newScopeType === 'domain' || newScopeType === 'group' ? newScopeId : null,
        asset_ids: newScopeType === 'assets' ? newAssetIds : [],
        previous_assessment_id: newPrevId ? newPrevId : null,
      });
      await queryClient.invalidateQueries({ queryKey: ['assessments-list'] });
      setSelectedAssessmentId(created.id);
      setShowCreateForm(false);
      setNewTitle('');
      setNewAssetIds([]);
      setNewPrevId('');
      setActiveTab('overview');
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : 'Unable to capture assessment.');
    } finally {
      setIsCreating(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!selectedAssessmentId) return;
    setReportError(null);
    setReportFeedback(null);
    setIsGeneratingReport(true);
    try {
      const created = await generateAssessmentReportApi(apiClient, selectedAssessmentId, {
        report_type: reportType,
        format: reportFormat,
        title: reportTitleInput.trim() || null,
      });
      await queryClient.invalidateQueries({
        queryKey: ['assessment-reports', selectedAssessmentId],
      });
      setReportTitleInput('');
      setReportFeedback(
        `Generated ${created.format.toUpperCase()} report (SHA-256: ${truncateDigest(created.content_sha256, 16)}).`,
      );
    } catch (err) {
      setReportError(err instanceof Error ? err.message : 'Failed to generate report.');
    } finally {
      setIsGeneratingReport(false);
    }
  };

  const handleDownloadReport = async (reportId: string, filename: string) => {
    setReportError(null);
    try {
      const res = await downloadAssessmentReportApi(apiClient, reportId, filename);
      setReportFeedback(
        `Downloaded ${res.filename}${res.sha256 ? ` · Verified SHA-256: ${truncateDigest(res.sha256, 16)}` : ''}`,
      );
    } catch (err) {
      setReportError(err instanceof Error ? err.message : 'Report download failed.');
    }
  };

  const handleStreamCsv = async () => {
    if (!selectedAssessmentId) return;
    setReportError(null);
    try {
      const res = await streamAssessmentCsvApi(apiClient, selectedAssessmentId, reportType);
      setReportFeedback(`Streamed CSV export: ${res.filename}`);
    } catch (err) {
      setReportError(err instanceof Error ? err.message : 'CSV stream failed.');
    }
  };

  const detail = detailQuery.data ?? null;

  const assetOptions = useMemo(() => {
    if (!detail) return [];
    const map = new Map<string, string>();
    for (const item of detail.findings_snapshot) {
      map.set(item.asset_id, item.asset_name);
    }
    for (const chk of detail.config_results_snapshot) {
      map.set(chk.asset_id, chk.asset_name);
    }
    return Array.from(map.entries())
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [detail]);

  const filteredFindings = useMemo(
    () =>
      detail
        ? filterAssessmentFindings(detail.findings_snapshot, {
            search: findingSearch,
            severity: findingSeverity,
            status: findingStatus,
            assetId: findingAssetId,
            confidence: findingConfidence,
            kevOnly: findingKevOnly,
          })
        : [],
    [
      detail,
      findingSearch,
      findingSeverity,
      findingStatus,
      findingAssetId,
      findingConfidence,
      findingKevOnly,
    ],
  );

  const filteredConfigs = useMemo(
    () =>
      detail
        ? filterAssessmentConfigChecks(detail.config_results_snapshot, {
            search: configSearch,
            status: configStatus,
            assetId: configAssetId,
          })
        : [],
    [detail, configSearch, configStatus, configAssetId],
  );

  const filteredDiffs = useMemo(
    () =>
      diffQuery.data
        ? filterDiffItems(diffQuery.data.items, {
            changeType: diffChangeType,
            search: diffSearch,
          })
        : [],
    [diffQuery.data, diffChangeType, diffSearch],
  );

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-xl font-bold tracking-tight text-slate-900">
            Vulnerability Assessments & Reports
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Point-in-time scoped posture snapshots, baseline diffs, OS-specific remediation
            commands, and audit-logged exports (PDF, CSV, JSON, SARIF).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => {
              void listQuery.refetch();
              if (selectedAssessmentId) {
                void detailQuery.refetch();
              }
            }}
            className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>

          {canCreate && (
            <button
              type="button"
              onClick={() => {
                setShowCreateForm((prev) => !prev);
                setCreateError(null);
              }}
              className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{showCreateForm ? 'Cancel' : 'New Assessment'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Create Assessment Form */}
      {showCreateForm && canCreate && (
        <section
          aria-label="Capture new vulnerability assessment"
          className="rounded-lg border border-slate-200 bg-white p-6"
        >
          <h2 className="text-base font-semibold text-slate-900">
            Capture Point-in-Time Assessment Snapshot
          </h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Freezes current asset inventory snapshot hashes, KB feed sync watermarks, findings with
            evidence, and configuration benchmark results into an immutable audit record.
          </p>

          <form onSubmit={(e) => void handleCreateSubmit(e)} className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div>
                <label
                  htmlFor="assessment-title"
                  className="block text-xs font-medium text-slate-700"
                >
                  Assessment Title
                </label>
                <input
                  id="assessment-title"
                  type="text"
                  value={newTitle}
                  onChange={(e) => {
                    setNewTitle(e.target.value);
                  }}
                  placeholder="e.g. Q4 Production Cloud Posture Snapshot"
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="assessment-scope-type"
                  className="block text-xs font-medium text-slate-700"
                >
                  Scope Type
                </label>
                <select
                  id="assessment-scope-type"
                  value={newScopeType}
                  onChange={(e) => {
                    setNewScopeType(e.target.value as AssessmentScopeType);
                    setNewScopeId('');
                    setNewAssetIds([]);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                >
                  {isTenantAdmin && <option value="tenant">Tenant-wide (All Assets)</option>}
                  <option value="domain">Domain</option>
                  <option value="group">Owner Group</option>
                  <option value="assets">Specific Assets</option>
                </select>
              </div>

              <div>
                <label
                  htmlFor="assessment-baseline"
                  className="block text-xs font-medium text-slate-700"
                >
                  Baseline Comparison
                </label>
                <select
                  id="assessment-baseline"
                  value={newPrevId}
                  onChange={(e) => {
                    setNewPrevId(e.target.value);
                  }}
                  className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                >
                  <option value="">Auto-match latest comparable scope</option>
                  {assessments.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.title} ({new Date(item.captured_at).toLocaleDateString()})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {newScopeType === 'domain' && (
              <div>
                <label
                  htmlFor="assessment-domain-id"
                  className="block text-xs font-medium text-slate-700"
                >
                  Target Domain
                </label>
                <select
                  id="assessment-domain-id"
                  value={newScopeId}
                  onChange={(e) => {
                    setNewScopeId(e.target.value);
                  }}
                  className="mt-1 block w-full max-w-md rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                >
                  <option value="">Select domain...</option>
                  {domains.map((dom) => (
                    <option key={dom.id} value={dom.id}>
                      {dom.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {newScopeType === 'group' && (
              <div>
                <label
                  htmlFor="assessment-group-id"
                  className="block text-xs font-medium text-slate-700"
                >
                  Target Owner Group
                </label>
                <select
                  id="assessment-group-id"
                  value={newScopeId}
                  onChange={(e) => {
                    setNewScopeId(e.target.value);
                  }}
                  className="mt-1 block w-full max-w-md rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-500 focus:outline-none"
                >
                  <option value="">Select group...</option>
                  {groups.map((grp) => (
                    <option key={grp.id} value={grp.id}>
                      {grp.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {newScopeType === 'assets' && (
              <div>
                <span className="block text-xs font-medium text-slate-700">
                  Select Target Assets ({newAssetIds.length} selected)
                </span>
                <div className="mt-1.5 grid max-h-44 grid-cols-1 gap-2 overflow-y-auto rounded-md border border-slate-200 p-3 sm:grid-cols-2 lg:grid-cols-3">
                  {assets.map((asset) => {
                    const checked = newAssetIds.includes(asset.id);
                    return (
                      <label
                        key={asset.id}
                        className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 px-2.5 py-1.5 text-xs hover:bg-slate-50"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setNewAssetIds((prev) => [...prev, asset.id]);
                            } else {
                              setNewAssetIds((prev) => prev.filter((id) => id !== asset.id));
                            }
                          }}
                          className="h-3.5 w-3.5 rounded border-slate-300"
                        />
                        <span className="truncate font-medium text-slate-900">{asset.name}</span>
                        <span className="ml-auto font-mono text-[11px] text-slate-500">
                          {asset.environment}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            {createError && (
              <p role="alert" className="text-xs font-medium text-rose-700">
                {createError}
              </p>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="submit"
                disabled={isCreating}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isCreating ? 'Capturing Snapshot...' : 'Capture Assessment'}</span>
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Assessments History Table */}
      <section
        aria-label="Vulnerability assessment history"
        className="rounded-lg border border-slate-200 bg-white"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <h2 className="text-base font-semibold text-slate-900">Captured Assessments</h2>
          <span className="font-mono text-xs tabular-nums text-slate-500">
            {assessments.length} snapshot{assessments.length === 1 ? '' : 's'}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[740px] text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th scope="col" className="px-6 py-3">
                  Assessment
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Scope
                </th>
                <th scope="col" className="px-4 py-3 whitespace-nowrap">
                  Grade
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Open / KEV
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  SLA / Config
                </th>
                <th scope="col" className="px-4 py-3 text-right whitespace-nowrap">
                  Delta vs Prev
                </th>
                <th scope="col" className="px-6 py-3 text-right whitespace-nowrap">
                  Captured
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {listQuery.isLoading ? (
                <tr>
                  <td colSpan={7} className="px-6 py-6 text-center text-xs text-slate-500">
                    Loading assessments...
                  </td>
                </tr>
              ) : assessments.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-6 py-8 text-center text-sm text-slate-500">
                    No vulnerability assessments captured yet. Capture a snapshot to freeze current
                    inventory, KB versions, findings, and compliance results.
                  </td>
                </tr>
              ) : (
                assessments.map((item) => {
                  const isSelected = item.id === selectedAssessmentId;
                  return (
                    <tr
                      key={item.id}
                      onClick={() => {
                        setSelectedAssessmentId(item.id);
                      }}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-100/80' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="px-6 py-3.5">
                        <div className="font-semibold text-slate-900">{item.title}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          SHA-256: {truncateDigest(item.snapshot_sha256, 12)} ·{' '}
                          {item.risk_summary.total_assets} asset
                          {item.risk_summary.total_assets === 1 ? '' : 's'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <span className="inline-block rounded border border-slate-300 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-medium uppercase text-slate-700">
                          {item.scope_type}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <span className="inline-block rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs font-bold text-slate-900">
                          {item.risk_summary.posture_grade}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-xs text-slate-800 whitespace-nowrap">
                        {item.risk_summary.open_findings} open ·{' '}
                        <span className="font-semibold text-rose-700">
                          {item.risk_summary.kev_open_count} KEV
                        </span>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                        {item.risk_summary.sla_summary.compliance_pct.toFixed(1)}% SLA ·{' '}
                        {item.config_summary.compliance_pct.toFixed(1)}% Cfg
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-xs whitespace-nowrap">
                        {item.diff_summary.has_baseline ? (
                          <span>
                            <span className="text-rose-700">+{item.diff_summary.new_count}</span> /{' '}
                            <span className="text-emerald-700">
                              -{item.diff_summary.fixed_count}
                            </span>
                          </span>
                        ) : (
                          <span className="text-slate-400">Baseline</span>
                        )}
                      </td>
                      <td className="px-6 py-3.5 text-right font-mono text-xs text-slate-600 whitespace-nowrap">
                        {new Date(item.captured_at).toLocaleString()}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Assessment Detail Workspace */}
      {detail && (
        <section
          aria-label="Selected assessment workspace"
          className="rounded-lg border border-slate-200 bg-white"
        >
          {/* Detail Top Bar + Sub-navigation */}
          <div className="border-b border-slate-200 px-6 py-4">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg font-bold text-slate-900">{detail.title}</h2>
                  <span className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 font-mono text-xs font-semibold uppercase text-slate-700">
                    {detail.scope_type}
                  </span>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-500">
                  Captured {new Date(detail.captured_at).toLocaleString()} · Snapshot SHA-256:{' '}
                  {truncateDigest(detail.snapshot_sha256, 20)}
                </p>
              </div>

              <div role="tablist" aria-label="Assessment views" className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: 'overview', label: 'Overview & Inputs' },
                    {
                      id: 'findings',
                      label: `Findings & Remediation (${String(detail.findings_snapshot.length)})`,
                    },
                    { id: 'diff', label: 'Baseline Diff' },
                    { id: 'reports', label: 'Config & Reports' },
                  ] as const
                )
                  .filter((tab) => !(isExecutive && tab.id === 'findings'))
                  .map((tab) => {
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => {
                          setActiveTab(tab.id);
                        }}
                        className={`min-h-9 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                          active
                            ? 'bg-slate-900 text-white'
                            : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                        }`}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
              </div>
            </div>
          </div>

          <div className="p-6">
            {/* TAB 1: OVERVIEW & INPUTS */}
            {activeTab === 'overview' && (
              <div className="space-y-6">
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="rounded-lg border border-slate-200 p-4">
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      Risk Posture Grade
                    </p>
                    <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
                      {detail.risk_summary.posture_grade}
                    </p>
                    <p className="mt-1 text-xs text-slate-600 tabular-nums">
                      Avg open score: {detail.risk_summary.avg_open_risk_score.toFixed(1)} · Max:{' '}
                      {detail.risk_summary.max_risk_score.toFixed(1)}
                    </p>
                  </div>

                  <div className="rounded-lg border border-slate-200 p-4">
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      Open Findings / KEV
                    </p>
                    <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
                      {detail.risk_summary.open_findings}{' '}
                      <span className="text-sm font-semibold text-rose-700">
                        ({detail.risk_summary.kev_open_count} KEV)
                      </span>
                    </p>
                    <p className="mt-1 font-mono text-xs text-slate-600 tabular-nums">
                      Crit {detail.risk_summary.open_by_severity.critical ?? 0} · High{' '}
                      {detail.risk_summary.open_by_severity.high ?? 0} · Med{' '}
                      {detail.risk_summary.open_by_severity.medium ?? 0}
                    </p>
                  </div>

                  <div className="rounded-lg border border-slate-200 p-4">
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      SLA Compliance
                    </p>
                    <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
                      {detail.risk_summary.sla_summary.compliance_pct.toFixed(1)}%
                    </p>
                    <p className="mt-1 text-xs text-slate-600 tabular-nums">
                      Overdue: {detail.risk_summary.sla_summary.overdue_count} · Approaching:{' '}
                      {detail.risk_summary.sla_summary.approaching_count}
                    </p>
                  </div>

                  <div className="rounded-lg border border-slate-200 p-4">
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
                      Config Compliance
                    </p>
                    <p className="mt-1 font-mono text-2xl font-bold text-slate-900 tabular-nums">
                      {detail.config_summary.compliance_pct.toFixed(1)}%
                    </p>
                    <p className="mt-1 text-xs text-slate-600 tabular-nums">
                      Pass {detail.config_summary.pass_count} · Fail{' '}
                      {detail.config_summary.fail_count} · Warn {detail.config_summary.warn_count}
                    </p>
                  </div>
                </div>

                {/* Snapshot Inputs Provenance */}
                <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                  <div className="rounded-lg border border-slate-200 p-4">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Frozen Inventory Snapshot Inputs (
                      {detail.inputs_snapshot.inventory_snapshot_count})
                    </h3>
                    <p className="mt-0.5 font-mono text-xs text-slate-500">
                      Inventory Digest:{' '}
                      {truncateDigest(detail.inputs_snapshot.inventory_digest_sha256, 24)}
                    </p>
                    <div className="mt-3 max-h-56 overflow-y-auto border-t border-slate-200 pt-2">
                      {detail.inputs_snapshot.inventory_snapshots.length === 0 ? (
                        <p className="text-xs text-slate-500">
                          No agent inventory snapshots attached to scoped assets.
                        </p>
                      ) : (
                        <ul className="divide-y divide-slate-100 text-xs">
                          {detail.inputs_snapshot.inventory_snapshots.map((inv) => (
                            <li
                              key={`${inv.asset_id}-${inv.agent_id}`}
                              className="flex items-center justify-between gap-3 py-2"
                            >
                              <div>
                                <span className="font-semibold text-slate-900">
                                  {inv.asset_name}
                                </span>
                                <span className="ml-2 font-mono text-[11px] text-slate-500">
                                  seq #{inv.sequence} · {inv.package_count} pkgs · {inv.port_count}{' '}
                                  ports
                                </span>
                              </div>
                              <span className="font-mono text-[11px] text-slate-600">
                                {truncateDigest(inv.state_hash, 12)}
                              </span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 p-4">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Knowledge Base Advisory Version (
                      {detail.inputs_snapshot.kb_data_version.feed_count} feeds)
                    </h3>
                    <p className="mt-0.5 font-mono text-xs text-slate-500">
                      Watermark:{' '}
                      {detail.inputs_snapshot.kb_data_version.kb_watermark_at
                        ? new Date(
                            detail.inputs_snapshot.kb_data_version.kb_watermark_at,
                          ).toLocaleString()
                        : 'No synced feeds'}
                    </p>
                    <div className="mt-3 max-h-56 overflow-y-auto border-t border-slate-200 pt-2">
                      {detail.inputs_snapshot.kb_data_version.feeds.length === 0 ? (
                        <p className="text-xs text-slate-500">No KB feed states recorded.</p>
                      ) : (
                        <ul className="divide-y divide-slate-100 text-xs">
                          {detail.inputs_snapshot.kb_data_version.feeds.map((feed) => (
                            <li
                              key={feed.feed_key}
                              className="flex items-center justify-between gap-3 py-2"
                            >
                              <div>
                                <span className="font-mono font-semibold text-slate-900">
                                  {feed.feed_key}
                                </span>
                                <span className="ml-2 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-600">
                                  {feed.status}
                                </span>
                              </div>
                              <span className="font-mono text-[11px] text-slate-500">
                                {feed.etag || 'no-etag'}
                              </span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </div>

                {/* Top Risky Assets */}
                {detail.risk_summary.top_risky_assets.length > 0 && (
                  <div className="rounded-lg border border-slate-200">
                    <div className="border-b border-slate-200 px-4 py-3">
                      <h3 className="text-sm font-semibold text-slate-900">
                        Top Risky Assets in Assessment Scope
                      </h3>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-200 bg-slate-50 font-semibold uppercase text-slate-600">
                          <tr>
                            <th scope="col" className="px-4 py-2.5">
                              Asset
                            </th>
                            <th scope="col" className="px-4 py-2.5">
                              OS / Environment
                            </th>
                            <th scope="col" className="px-4 py-2.5">
                              Owner Group
                            </th>
                            <th scope="col" className="px-4 py-2.5 text-right">
                              Open (KEV)
                            </th>
                            <th scope="col" className="px-4 py-2.5 text-right">
                              Max / Agg Risk
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {detail.risk_summary.top_risky_assets.map((row) => (
                            <tr key={row.asset_id}>
                              <td className="px-4 py-2.5 font-semibold text-slate-900">
                                {row.asset_name}
                              </td>
                              <td className="px-4 py-2.5 text-slate-700">
                                {row.os_name} ·{' '}
                                <span className="font-mono text-slate-500">{row.environment}</span>
                              </td>
                              <td className="px-4 py-2.5 text-slate-600">{row.owner_group_name}</td>
                              <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-800">
                                {row.open_count}{' '}
                                <span className="text-rose-700">({row.kev_count} KEV)</span>
                              </td>
                              <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-900">
                                {row.max_risk_score.toFixed(1)} /{' '}
                                {row.aggregate_risk_score.toFixed(1)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 2: FINDINGS & OS REMEDIATION */}
            {activeTab === 'findings' && !isExecutive && (
              <div className="space-y-4">
                <div className="flex items-start gap-2.5 rounded-md border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950">
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-amber-700"
                    aria-hidden="true"
                  />
                  <div>
                    <span className="font-semibold">Remediation Testing Requirement:</span>{' '}
                    OS-specific package upgrade and KB commands are synthesized from advisory data
                    and{' '}
                    <span className="font-semibold">
                      must be tested in staging before production rollout
                    </span>
                    .
                  </div>
                </div>

                {/* Filters Bar */}
                <div className="flex flex-wrap items-center gap-2.5">
                  <input
                    type="search"
                    aria-label="Filter assessment findings"
                    value={findingSearch}
                    onChange={(e) => {
                      setFindingSearch(e.target.value);
                    }}
                    placeholder="Search CVE, package, command..."
                    className="min-h-8 min-w-[220px] flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900"
                  />
                  <select
                    aria-label="Filter by severity"
                    value={findingSeverity}
                    onChange={(e) => {
                      setFindingSeverity(e.target.value);
                    }}
                    className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 shrink-0"
                  >
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                  <select
                    aria-label="Filter by status"
                    value={findingStatus}
                    onChange={(e) => {
                      setFindingStatus(e.target.value);
                    }}
                    className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 shrink-0"
                  >
                    <option value="all">All Statuses</option>
                    <option value="open_only">Active / Open Only</option>
                    <option value="open">Open</option>
                    <option value="fixed">Fixed</option>
                    <option value="risk_accepted">Risk Accepted</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                  <select
                    aria-label="Filter by asset"
                    value={findingAssetId}
                    onChange={(e) => {
                      setFindingAssetId(e.target.value);
                    }}
                    className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 shrink-0"
                  >
                    <option value="all">All Assets</option>
                    {assetOptions.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter by confidence"
                    value={findingConfidence}
                    onChange={(e) => {
                      setFindingConfidence(e.target.value);
                    }}
                    className="min-h-8 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 shrink-0"
                  >
                    <option value="all">Any Confidence</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <label className="inline-flex min-h-8 cursor-pointer items-center gap-2 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 whitespace-nowrap shrink-0">
                    <input
                      type="checkbox"
                      checked={findingKevOnly}
                      onChange={(e) => {
                        setFindingKevOnly(e.target.checked);
                      }}
                      className="h-3.5 w-3.5 rounded border-slate-300"
                    />
                    <span>KEV Only</span>
                  </label>
                </div>

                {/* Filtered Findings Cards */}
                {filteredFindings.length === 0 ? (
                  <p className="rounded-lg border border-slate-200 p-6 text-center text-xs text-slate-500">
                    No findings match the current filter criteria.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {filteredFindings.map((f) => (
                      <article
                        key={f.finding_id}
                        className="rounded-lg border border-slate-200 bg-white p-4"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                                  SEVERITY_BADGE_CLASSES[f.severity.toLowerCase()] ??
                                  SEVERITY_BADGE_CLASSES.info ??
                                  ''
                                }`}
                              >
                                {f.severity}
                              </span>
                              <span className="font-mono text-xs font-bold text-slate-900">
                                {f.cve_id || f.external_id}
                              </span>
                              {f.is_kev && (
                                <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-800">
                                  CISA KEV
                                </span>
                              )}
                              <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] text-slate-700">
                                {f.status}
                              </span>
                            </div>
                            <h3 className="text-sm font-semibold text-slate-900">{f.title}</h3>
                            <p className="text-xs text-slate-600">
                              Asset:{' '}
                              <span className="font-medium text-slate-900">{f.asset_name}</span> (
                              {f.os_name || f.os_family || 'OS unknown'}) · Confidence:{' '}
                              <span className="font-mono">{f.match_confidence ?? 'n/a'}</span> ·
                              Source:{' '}
                              <span className="font-mono">
                                {f.evidence.data_source || f.scanner}
                              </span>
                            </p>
                          </div>

                          <div className="text-right font-mono text-xs tabular-nums">
                            <div className="font-bold text-slate-900">
                              Risk {f.risk_score.toFixed(1)}
                            </div>
                            <div className="text-[11px] text-slate-500">SLA: {f.sla_status}</div>
                          </div>
                        </div>

                        {/* Evidence Grid */}
                        <div className="mt-3 grid grid-cols-1 gap-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs sm:grid-cols-3">
                          <div>
                            <span className="text-slate-500">Package / Component:</span>{' '}
                            <span className="font-mono font-medium text-slate-900">
                              {f.evidence.package_name || f.evidence.location || 'host'}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500">Installed:</span>{' '}
                            <span className="font-mono text-slate-800">
                              {f.evidence.installed_version || 'n/a'}
                            </span>
                          </div>
                          <div>
                            <span className="text-slate-500">Fixed Target:</span>{' '}
                            <span className="font-mono font-semibold text-emerald-800">
                              {f.evidence.fixed_version ||
                                (f.remediation.kb_ids.length > 0
                                  ? f.remediation.kb_ids.join(', ')
                                  : 'See guidance')}
                            </span>
                          </div>
                          {f.match_explanation && (
                            <div className="sm:col-span-3 text-slate-700">
                              <span className="text-slate-500">Match Evidence:</span>{' '}
                              {f.match_explanation}
                            </div>
                          )}
                        </div>

                        {/* OS Remediation Command */}
                        <div className="mt-3 rounded-md border border-slate-200 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                              <Terminal className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
                              <span>Recommended Remediation</span>
                              <span className="rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-900">
                                TO BE TESTED BEFORE ROLLOUT
                              </span>
                            </div>
                            {f.remediation.command && (
                              <button
                                type="button"
                                onClick={() => {
                                  if (f.remediation.command) {
                                    void handleCopyText(f.finding_id, f.remediation.command);
                                  }
                                }}
                                className="inline-flex min-h-7 items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                              >
                                {copiedId === f.finding_id ? (
                                  <>
                                    <Check
                                      className="h-3 w-3 text-emerald-700"
                                      aria-hidden="true"
                                    />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                    <span>Copy Command</span>
                                  </>
                                )}
                              </button>
                            )}
                          </div>
                          {f.remediation.command ? (
                            <pre className="mt-2 overflow-x-auto rounded bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100">
                              {f.remediation.command}
                            </pre>
                          ) : (
                            <p className="mt-1.5 text-xs text-slate-700">{f.remediation.notes}</p>
                          )}
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 3: BASELINE DIFF */}
            {activeTab === 'diff' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <GitCompare className="h-4 w-4 text-slate-600" aria-hidden="true" />
                    <label
                      htmlFor="diff-baseline-select"
                      className="text-xs font-medium text-slate-700"
                    >
                      Compare against:
                    </label>
                    <select
                      id="diff-baseline-select"
                      value={againstIdOverride}
                      onChange={(e) => {
                        setAgainstIdOverride(e.target.value);
                      }}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                    >
                      <option value="">
                        Recorded Baseline ({detail.previous_assessment_id?.slice(0, 8) || 'None'})
                      </option>
                      {assessments
                        .filter((a) => a.id !== detail.id)
                        .map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.title} ({new Date(a.captured_at).toLocaleDateString()})
                          </option>
                        ))}
                    </select>
                  </div>

                  <div className="flex items-center gap-2">
                    <input
                      type="search"
                      aria-label="Search diff findings"
                      value={diffSearch}
                      onChange={(e) => {
                        setDiffSearch(e.target.value);
                      }}
                      placeholder="Filter CVE or asset..."
                      className="rounded-md border border-slate-300 px-3 py-1.5 text-xs"
                    />
                    <select
                      aria-label="Filter diff change type"
                      value={diffChangeType}
                      onChange={(e) => {
                        setDiffChangeType(e.target.value as DiffFilterChangeType);
                      }}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="all">All Changes</option>
                      <option value="new">New Only</option>
                      <option value="fixed">Fixed Only</option>
                      <option value="unchanged">Unchanged Only</option>
                    </select>
                  </div>
                </div>

                {diffQuery.data && (
                  <>
                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                      <div className="rounded-md border border-slate-200 p-3">
                        <p className="text-[11px] font-medium uppercase text-slate-500">
                          Previous Open
                        </p>
                        <p className="mt-0.5 font-mono text-lg font-bold text-slate-900 tabular-nums">
                          {diffQuery.data.previous_open_count}
                        </p>
                      </div>
                      <div className="rounded-md border border-slate-200 p-3">
                        <p className="text-[11px] font-medium uppercase text-slate-500">
                          Current Open
                        </p>
                        <p className="mt-0.5 font-mono text-lg font-bold text-slate-900 tabular-nums">
                          {diffQuery.data.current_open_count}
                        </p>
                      </div>
                      <div className="rounded-md border border-rose-200 bg-rose-50/40 p-3">
                        <p className="text-[11px] font-medium uppercase text-rose-700">New</p>
                        <p className="mt-0.5 font-mono text-lg font-bold text-rose-800 tabular-nums">
                          +{diffQuery.data.new_count}
                        </p>
                      </div>
                      <div className="rounded-md border border-emerald-200 bg-emerald-50/40 p-3">
                        <p className="text-[11px] font-medium uppercase text-emerald-700">Fixed</p>
                        <p className="mt-0.5 font-mono text-lg font-bold text-emerald-800 tabular-nums">
                          -{diffQuery.data.fixed_count}
                        </p>
                      </div>
                      <div className="col-span-2 rounded-md border border-slate-200 p-3 sm:col-span-1">
                        <p className="text-[11px] font-medium uppercase text-slate-500">
                          Unchanged
                        </p>
                        <p className="mt-0.5 font-mono text-lg font-bold text-slate-700 tabular-nums">
                          {diffQuery.data.unchanged_count}
                        </p>
                      </div>
                    </div>

                    <div className="overflow-x-auto rounded-lg border border-slate-200">
                      <table className="w-full min-w-[680px] text-left text-xs">
                        <thead className="border-b border-slate-200 bg-slate-50 font-semibold uppercase text-slate-600">
                          <tr>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Change
                            </th>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              CVE / Key
                            </th>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Asset
                            </th>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Severity
                            </th>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Transition
                            </th>
                            <th scope="col" className="px-4 py-2.5 text-right whitespace-nowrap">
                              Risk
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {filteredDiffs.length === 0 ? (
                            <tr>
                              <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                                No diff entries match the selected filter.
                              </td>
                            </tr>
                          ) : (
                            filteredDiffs.map((row) => (
                              <tr key={`${row.asset_id}-${row.canonical_vuln_key}`}>
                                <td className="px-4 py-2.5 whitespace-nowrap">
                                  <span
                                    className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                                      DIFF_BADGE_CLASSES[row.change_type] ?? ''
                                    }`}
                                  >
                                    {row.change_type}
                                  </span>
                                </td>
                                <td className="px-4 py-2.5 font-mono font-semibold text-slate-900">
                                  <span className="whitespace-nowrap">
                                    {row.cve_id || row.canonical_vuln_key}
                                  </span>
                                  <div className="font-sans text-[11px] font-normal text-slate-600">
                                    {row.title}
                                  </div>
                                </td>
                                <td className="px-4 py-2.5 text-slate-800 whitespace-nowrap">
                                  {row.asset_name}
                                </td>
                                <td className="px-4 py-2.5 whitespace-nowrap">
                                  <span
                                    className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                      SEVERITY_BADGE_CLASSES[row.severity.toLowerCase()] ??
                                      SEVERITY_BADGE_CLASSES.info ??
                                      ''
                                    }`}
                                  >
                                    {row.severity}
                                  </span>
                                </td>
                                <td className="px-4 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                                  {row.previous_status || 'none'} → {row.current_status || 'absent'}
                                </td>
                                <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-900 whitespace-nowrap">
                                  {row.risk_score.toFixed(1)}
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>
            )}

            {/* TAB 4: CONFIG COMPLIANCE & REPORTS */}
            {activeTab === 'reports' && (
              <div className="space-y-6">
                {/* Generate Assessment Report Card */}
                <div className="rounded-lg border border-slate-200 p-5">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Generate Audit-Tracked Report
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-600">
                    Every report records a SHA-256 content digest and emits an immutable audit log
                    on generation and every authorized download.
                  </p>

                  <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-4">
                    <div>
                      <label
                        htmlFor="report-type-select"
                        className="block text-xs font-medium text-slate-700"
                      >
                        Report Type
                      </label>
                      <select
                        id="report-type-select"
                        value={reportType}
                        onChange={(e) => {
                          setReportType(e.target.value as AssessmentReportType);
                        }}
                        className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
                      >
                        {allowedReportTypes.map((rt) => (
                          <option key={rt} value={rt}>
                            {REPORT_TYPE_LABELS[rt]}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label
                        htmlFor="report-format-select"
                        className="block text-xs font-medium text-slate-700"
                      >
                        Format
                      </label>
                      <select
                        id="report-format-select"
                        value={reportFormat}
                        onChange={(e) => {
                          setReportFormat(e.target.value as AssessmentReportFormat);
                        }}
                        className="mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
                      >
                        <option value="pdf">PDF (Bounded Print-Ready)</option>
                        <option value="csv">CSV (Spreadsheet Safe)</option>
                        <option value="json">JSON (Structured Evidence)</option>
                        <option value="sarif">SARIF v2.1.0</option>
                      </select>
                    </div>

                    <div className="sm:col-span-2">
                      <label
                        htmlFor="report-custom-title"
                        className="block text-xs font-medium text-slate-700"
                      >
                        Custom Report Title (Optional)
                      </label>
                      <input
                        id="report-custom-title"
                        type="text"
                        value={reportTitleInput}
                        onChange={(e) => {
                          setReportTitleInput(e.target.value);
                        }}
                        placeholder="Defaults to assessment title and report type"
                        className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                      />
                    </div>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                    <div className="text-xs">
                      {reportFeedback && (
                        <span className="font-medium text-emerald-800">{reportFeedback}</span>
                      )}
                      {reportError && (
                        <span role="alert" className="font-medium text-rose-700">
                          {reportError}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleStreamCsv()}
                        className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
                      >
                        <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Stream CSV Direct</span>
                      </button>
                      <button
                        type="button"
                        disabled={isGeneratingReport}
                        onClick={() => void handleGenerateReport()}
                        className="inline-flex min-h-9 items-center gap-1.5 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
                      >
                        <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {isGeneratingReport ? 'Generating...' : 'Generate & Archive Report'}
                        </span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* Generated Reports Table */}
                <div className="rounded-lg border border-slate-200">
                  <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3">
                    <h3 className="text-sm font-semibold text-slate-900">
                      Audit-Tracked Assessment Reports
                    </h3>
                    <span className="font-mono text-xs text-slate-500">
                      {reportsQuery.data?.items.length ?? 0} export(s)
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200 bg-slate-50 font-semibold uppercase text-slate-600">
                        <tr>
                          <th scope="col" className="px-4 py-2.5">
                            Report
                          </th>
                          <th scope="col" className="px-4 py-2.5">
                            Type · Format
                          </th>
                          <th scope="col" className="px-4 py-2.5">
                            Content SHA-256
                          </th>
                          <th scope="col" className="px-4 py-2.5 text-right">
                            Size
                          </th>
                          <th scope="col" className="px-4 py-2.5">
                            Generated
                          </th>
                          <th scope="col" className="px-4 py-2.5 text-right">
                            Action
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {!reportsQuery.data || reportsQuery.data.items.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                              No archived reports for this assessment yet.
                            </td>
                          </tr>
                        ) : (
                          reportsQuery.data.items.map((rep) => (
                            <tr key={rep.id}>
                              <td className="px-4 py-2.5 font-medium text-slate-900">
                                {rep.title}
                                <div className="font-mono text-[11px] font-normal text-slate-500">
                                  By {rep.requested_by_email}
                                </div>
                              </td>
                              <td className="px-4 py-2.5 font-mono text-slate-700">
                                <span className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold uppercase">
                                  {rep.format}
                                </span>{' '}
                                · {rep.report_type}
                              </td>
                              <td className="px-4 py-2.5 font-mono text-slate-600">
                                {truncateDigest(rep.content_sha256, 16)}
                              </td>
                              <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-800">
                                {formatBytesCompact(rep.size_bytes)}
                              </td>
                              <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">
                                {new Date(rep.created_at).toLocaleString()}
                              </td>
                              <td className="px-4 py-2.5 text-right">
                                <button
                                  type="button"
                                  onClick={() => void handleDownloadReport(rep.id, rep.filename)}
                                  className="inline-flex min-h-8 items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                                >
                                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                                  <span>Download</span>
                                </button>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Compliance Checks Table */}
                {!isExecutive && (
                  <div className="rounded-lg border border-slate-200">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3">
                      <div className="flex items-center gap-2">
                        <ShieldCheck className="h-4 w-4 text-slate-700" aria-hidden="true" />
                        <h3 className="text-sm font-semibold text-slate-900">
                          Configuration Benchmark Results ({filteredConfigs.length})
                        </h3>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="search"
                          aria-label="Filter config checks"
                          value={configSearch}
                          onChange={(e) => {
                            setConfigSearch(e.target.value);
                          }}
                          placeholder="Search check ID or host..."
                          className="rounded-md border border-slate-300 px-2.5 py-1 text-xs"
                        />
                        <select
                          aria-label="Filter config check status"
                          value={configStatus}
                          onChange={(e) => {
                            setConfigStatus(e.target.value);
                          }}
                          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs"
                        >
                          <option value="all">All Statuses</option>
                          <option value="fail">Fail</option>
                          <option value="warn">Warn</option>
                          <option value="pass">Pass</option>
                          <option value="error">Error</option>
                        </select>
                        <select
                          aria-label="Filter config check asset"
                          value={configAssetId}
                          onChange={(e) => {
                            setConfigAssetId(e.target.value);
                          }}
                          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs"
                        >
                          <option value="all">All Assets</option>
                          {assetOptions.map((a) => (
                            <option key={a.id} value={a.id}>
                              {a.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full min-w-[680px] text-left text-xs">
                        <thead className="border-b border-slate-200 bg-slate-50 font-semibold uppercase text-slate-600">
                          <tr>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Status
                            </th>
                            <th scope="col" className="px-4 py-2.5 whitespace-nowrap">
                              Asset
                            </th>
                            <th scope="col" className="px-4 py-2.5">
                              Check · Benchmark
                            </th>
                            <th scope="col" className="px-4 py-2.5">
                              Expected vs Observed
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {filteredConfigs.length === 0 ? (
                            <tr>
                              <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                                No configuration checks match the current filter.
                              </td>
                            </tr>
                          ) : (
                            filteredConfigs.map((chk) => (
                              <tr key={`${chk.asset_id}-${chk.benchmark}-${chk.check_id}`}>
                                <td className="px-4 py-2.5 whitespace-nowrap">
                                  <span
                                    className={`inline-block rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                      CONFIG_STATUS_CLASSES[chk.status.toLowerCase()] ??
                                      CONFIG_STATUS_CLASSES.not_applicable ??
                                      ''
                                    }`}
                                  >
                                    {chk.status}
                                  </span>
                                </td>
                                <td className="px-4 py-2.5 font-medium text-slate-900 whitespace-nowrap">
                                  {chk.asset_name}
                                </td>
                                <td className="px-4 py-2.5">
                                  <div className="font-semibold text-slate-900">{chk.title}</div>
                                  <div className="font-mono text-[11px] text-slate-500 whitespace-nowrap">
                                    {chk.check_id} · {chk.benchmark}
                                  </div>
                                </td>
                                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700">
                                  <div>
                                    <span className="text-slate-500">exp:</span>{' '}
                                    {chk.expected || 'n/a'}
                                  </div>
                                  <div>
                                    <span className="text-slate-500">obs:</span>{' '}
                                    {chk.observed_summary || 'n/a'}
                                  </div>
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
