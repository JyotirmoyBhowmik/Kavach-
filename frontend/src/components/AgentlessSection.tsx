import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  KeyRound,
  Layers,
  OctagonAlert,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import {
  approveScanScopeApi,
  createInitialPreviewAgentlessState,
  createScanScheduleApi,
  createScanScopeApi,
  getAgentlessControlsApi,
  listScanJobsApi,
  listScanSchedulesApi,
  listScanScopesApi,
  rejectScanScopeApi,
  revokeScanScopeApi,
  toggleGlobalKillSwitchApi,
  toggleScanScheduleApi,
  toggleTenantKillSwitchApi,
  triggerScanJobApi,
  updateTenantDenylistApi,
} from '../api/agentlessApi';
import { useAuth } from '../context/AuthContext';
import {
  ENGINE_LICENSE_CATALOG,
  extractMultiSourceFindings,
  formatScanWindowSummary,
  parseCsvTargetList,
  summarizeJobCounts,
  summarizeScopeCounts,
} from '../lib/agentlessDomain';
import { SOURCE_DISPLAY_NAMES } from '../lib/identityDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  ScanControlStatus,
  ScanJobRecord,
  ScanJobStatus,
  ScanJobTriggerPayload,
  ScanScheduleCreatePayload,
  ScanScheduleRecord,
  ScanScopeApprovePayload,
  ScanScopeCreatePayload,
  ScanScopeRecord,
  ScanScopeStatus,
} from '../types/api';
import {
  ApproveScopeModal,
  CreateScopeModal,
  DispatchJobOrScheduleModal,
  ReasonDialogModal,
} from './AgentlessModals';

type AgentlessTab = 'scopes' | 'schedules' | 'policies' | 'jobs';

const SCOPE_STATUS_STYLE: Record<ScanScopeStatus, { label: string; cls: string }> = {
  approved: { label: 'Approved', cls: 'border-emerald-300 bg-emerald-50 text-emerald-800' },
  pending_approval: {
    label: 'Pending Approval',
    cls: 'border-amber-300 bg-amber-50 text-amber-900',
  },
  rejected: { label: 'Rejected', cls: 'border-rose-300 bg-rose-50 text-rose-800' },
  revoked: { label: 'Revoked', cls: 'border-slate-300 bg-slate-100 text-slate-700' },
};

const JOB_STATUS_STYLE: Record<ScanJobStatus, { label: string; cls: string }> = {
  queued: { label: 'Queued', cls: 'border-slate-300 bg-slate-50 text-slate-700' },
  dispatched: { label: 'Dispatched', cls: 'border-blue-300 bg-blue-50 text-blue-800' },
  running: { label: 'Running', cls: 'border-blue-300 bg-blue-50 text-blue-900' },
  completed: { label: 'Completed', cls: 'border-emerald-300 bg-emerald-50 text-emerald-800' },
  failed: { label: 'Failed', cls: 'border-rose-300 bg-rose-50 text-rose-800' },
  rejected: { label: 'Collector Refused', cls: 'border-rose-300 bg-rose-50 text-rose-900' },
  cancelled: { label: 'Kill-Switched', cls: 'border-amber-300 bg-amber-50 text-amber-900' },
  expired: { label: 'Expired', cls: 'border-slate-300 bg-slate-100 text-slate-600' },
};

function formatTargetsCompact(targets: {
  cidrs?: string[];
  hostnames?: string[];
  container_images?: string[];
  filesystem_paths?: string[];
}): string {
  const all = [
    ...(targets.cidrs ?? []),
    ...(targets.hostnames ?? []),
    ...(targets.container_images ?? []),
    ...(targets.filesystem_paths ?? []),
  ];
  return all.length > 0 ? all.join(', ') : '—';
}

export function AgentlessSection() {
  const {
    user,
    tenant,
    authMode,
    apiClient,
    teams,
    collectors,
    findings,
    refreshTeams,
    refreshCollectors,
  } = useAuth();
  const isAdmin = user?.role === 'admin';
  const canAuthor = user?.role === 'admin' || user?.role === 'analyst';
  const isDemo = authMode === 'demo';

  const [activeTab, setActiveTab] = useState<AgentlessTab>('scopes');
  const [controls, setControls] = useState<ScanControlStatus | null>(null);
  const [scopes, setScopes] = useState<ScanScopeRecord[]>([]);
  const [schedules, setSchedules] = useState<ScanScheduleRecord[]>([]);
  const [jobs, setJobs] = useState<ScanJobRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Modals
  const [showCreateScope, setShowCreateScope] = useState(false);
  const [approveTarget, setApproveTarget] = useState<ScanScopeRecord | null>(null);
  const [rejectTarget, setRejectTarget] = useState<ScanScopeRecord | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ScanScopeRecord | null>(null);
  const [dispatchMode, setDispatchMode] = useState<{
    mode: 'job' | 'schedule';
    scopeId?: string;
  } | null>(null);
  const [killSwitchModal, setKillSwitchModal] = useState<{
    scope: 'tenant' | 'global';
    nextActive: boolean;
  } | null>(null);

  // Deny-list editor state
  const [denylistCidrsInput, setDenylistCidrsInput] = useState('');
  const [denylistHostsInput, setDenylistHostsInput] = useState('');
  const [savingDenylist, setSavingDenylist] = useState(false);

  const previewInitRef = useRef(false);
  const refreshRefs = useRef({ refreshTeams, refreshCollectors, teams, collectors });
  refreshRefs.current = { refreshTeams, refreshCollectors, teams, collectors };

  const loadAgentlessData = useCallback(async () => {
    setLoading(true);
    setErrorMessage(null);
    try {
      await Promise.all([
        refreshRefs.current.refreshTeams(),
        refreshRefs.current.refreshCollectors(),
      ]);
      if (isDemo) {
        if (!previewInitRef.current) {
          const seed = createInitialPreviewAgentlessState(
            tenant?.id ?? user?.tenant_id ?? 'tenant-default',
            refreshRefs.current.teams[0]?.id ?? 'group-platform',
            refreshRefs.current.collectors[0]?.id ?? 'collector-vpc-01',
            user?.email ?? 'security.admin@northstar.internal',
          );
          setControls(seed.controls);
          setScopes(seed.scopes);
          setSchedules(seed.schedules);
          setJobs(seed.jobs);
          setDenylistCidrsInput(seed.controls.default_denylist_cidrs.join(', '));
          setDenylistHostsInput(seed.controls.default_denylist_hostnames.join(', '));
          previewInitRef.current = true;
        }
        return;
      }

      const [ctrlRes, scopeRes, schedRes, jobRes] = await Promise.all([
        getAgentlessControlsApi(apiClient),
        listScanScopesApi(apiClient),
        listScanSchedulesApi(apiClient),
        listScanJobsApi(apiClient),
      ]);
      setControls(ctrlRes);
      setScopes(scopeRes.items);
      setSchedules(schedRes.items);
      setJobs(jobRes.items);
      setDenylistCidrsInput(ctrlRes.default_denylist_cidrs.join(', '));
      setDenylistHostsInput(ctrlRes.default_denylist_hostnames.join(', '));
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [apiClient, isDemo, tenant?.id, user?.email, user?.tenant_id]);

  useEffect(() => {
    void loadAgentlessData();
  }, [loadAgentlessData]);

  const scopeMap = useMemo(() => new Map(scopes.map((s) => [s.id, s])), [scopes]);
  const collectorMap = useMemo(() => new Map(collectors.map((c) => [c.id, c])), [collectors]);
  const scopeCounts = useMemo(() => summarizeScopeCounts(scopes), [scopes]);
  const jobCounts = useMemo(() => summarizeJobCounts(jobs), [jobs]);
  const multiSourceRows = useMemo(() => {
    const fromLive = extractMultiSourceFindings(findings as never[]);
    if (fromLive.length > 0 || !isDemo) return fromLive;
    return [
      {
        findingId: 'ms-dedup-1',
        assetName: 'app-prod-01.internal',
        vulnerabilityId: 'CVE-2024-6387',
        title: 'OpenSSH regreSSHion signal handler race condition (8.5p1 - 9.7p1)',
        severity: 'high',
        primarySource: 'kavach_matcher',
        sources: ['kavach_matcher', 'nmap', 'nuclei'],
        hasAgentAndAgentless: true,
      },
      {
        findingId: 'ms-dedup-2',
        assetName: 'ghcr.io/northstar/settlement-worker:2.4.1',
        vulnerabilityId: 'CVE-2024-4741',
        title: 'OpenSSL SSL_free_buffers use-after-free',
        severity: 'high',
        primarySource: 'trivy',
        sources: ['kavach_matcher', 'trivy'],
        hasAgentAndAgentless: true,
      },
    ];
  }, [findings, isDemo]);

  const handleCreateScope = async (payload: ScanScopeCreatePayload) => {
    if (isDemo) {
      const now = new Date().toISOString();
      const created: ScanScopeRecord = {
        id: `sc-${Date.now().toString(36)}`,
        tenant_id: user?.tenant_id ?? 'tenant-default',
        owner_group_id: payload.owner_group_id,
        name: payload.name,
        description: payload.description ?? null,
        cidrs: payload.cidrs,
        hostnames: payload.hostnames,
        container_images: payload.container_images,
        filesystem_paths: payload.filesystem_paths,
        allowlist_cidrs: payload.allowlist_cidrs,
        denylist_cidrs: payload.denylist_cidrs,
        allowlist_hostnames: payload.allowlist_hostnames,
        denylist_hostnames: payload.denylist_hostnames,
        allow_public_targets: payload.allow_public_targets,
        public_ownership_attestation: payload.public_ownership_attestation ?? null,
        allowed_engines: payload.allowed_engines,
        allow_intrusive_nuclei: payload.allow_intrusive_nuclei,
        max_rate_limit_rps: payload.max_rate_limit_rps,
        max_concurrency: payload.max_concurrency,
        scan_window: payload.scan_window,
        status: 'pending_approval',
        authorization_statement: null,
        created_by_email: user?.email ?? null,
        approved_by_email: null,
        approved_at: null,
        rejection_reason: null,
        revoked_at: null,
        created_at: now,
        updated_at: now,
      };
      setScopes((prev) => [created, ...prev]);
      setStatusNotice(`Submitted scope "${created.name}" for tenant_admin approval.`);
      return;
    }
    const created = await createScanScopeApi(apiClient, payload);
    setScopes((prev) => [created, ...prev]);
    setStatusNotice(`Submitted scope "${created.name}" for tenant_admin approval.`);
  };

  const handleApproveScope = async (scopeId: string, payload: ScanScopeApprovePayload) => {
    if (isDemo) {
      const now = new Date().toISOString();
      setScopes((prev) =>
        prev.map((s) =>
          s.id === scopeId
            ? {
                ...s,
                status: 'approved',
                authorization_statement: payload.authorization_statement,
                allow_intrusive_nuclei: payload.allow_intrusive_nuclei ?? s.allow_intrusive_nuclei,
                approved_by_email: user?.email ?? 'tenant.admin',
                approved_at: now,
                rejection_reason: null,
                updated_at: now,
              }
            : s,
        ),
      );
      setStatusNotice('Scope approved and statement of authorization recorded.');
      return;
    }
    const updated = await approveScanScopeApi(apiClient, scopeId, payload);
    setScopes((prev) => prev.map((s) => (s.id === scopeId ? updated : s)));
    setStatusNotice(`Scope "${updated.name}" approved.`);
  };

  const handleRejectScope = async (reason: string) => {
    if (!rejectTarget) return;
    if (isDemo) {
      setScopes((prev) =>
        prev.map((s) =>
          s.id === rejectTarget.id ? { ...s, status: 'rejected', rejection_reason: reason } : s,
        ),
      );
      return;
    }
    const updated = await rejectScanScopeApi(apiClient, rejectTarget.id, reason);
    setScopes((prev) => prev.map((s) => (s.id === rejectTarget.id ? updated : s)));
  };

  const handleRevokeScope = async (reason: string) => {
    if (!revokeTarget) return;
    if (isDemo) {
      const now = new Date().toISOString();
      setScopes((prev) =>
        prev.map((s) =>
          s.id === revokeTarget.id
            ? { ...s, status: 'revoked', revoked_at: now, rejection_reason: reason }
            : s,
        ),
      );
      return;
    }
    const updated = await revokeScanScopeApi(apiClient, revokeTarget.id, reason);
    setScopes((prev) => prev.map((s) => (s.id === revokeTarget.id ? updated : s)));
  };

  const handleTriggerJob = async (payload: ScanJobTriggerPayload) => {
    if (isDemo) {
      const now = new Date().toISOString();
      const exp = new Date(Date.now() + 2 * 3_600_000).toISOString();
      const created: ScanJobRecord = {
        id: `job-${Date.now().toString(36)}`,
        tenant_id: user?.tenant_id ?? 'tenant-default',
        scope_id: payload.scope_id,
        collector_id: payload.collector_id,
        schedule_id: null,
        engine: payload.engine,
        targets: payload.targets,
        options: payload.options ?? {},
        allow_intrusive: payload.allow_intrusive,
        rate_limit_rps: payload.rate_limit_rps,
        concurrency: payload.concurrency,
        status: 'queued',
        job_nonce: `job_${Math.random().toString(36).slice(2, 14)}`,
        issued_at: now,
        expires_at: exp,
        signed_envelope: { algorithm: 'hmac-sha256' },
        dispatched_at: null,
        started_at: null,
        completed_at: null,
        rejection_reason: null,
        error_message: null,
        findings_count: 0,
        scan_id: null,
        requested_by_email: user?.email ?? null,
        created_at: now,
        updated_at: now,
      };
      setJobs((prev) => [created, ...prev]);
      setActiveTab('jobs');
      setStatusNotice(
        `Signed ${payload.engine.toUpperCase()} job ${created.job_nonce} queued for collector.`,
      );
      return;
    }
    const created = await triggerScanJobApi(apiClient, payload);
    setJobs((prev) => [created, ...prev]);
    setActiveTab('jobs');
    setStatusNotice(`Signed ${payload.engine.toUpperCase()} job queued for collector.`);
  };

  const handleCreateSchedule = async (payload: ScanScheduleCreatePayload) => {
    if (isDemo) {
      const now = new Date().toISOString();
      const created: ScanScheduleRecord = {
        id: `sch-${Date.now().toString(36)}`,
        tenant_id: user?.tenant_id ?? 'tenant-default',
        scope_id: payload.scope_id,
        collector_id: payload.collector_id,
        name: payload.name,
        engine: payload.engine,
        targets: payload.targets,
        options: payload.options ?? {},
        allow_intrusive: payload.allow_intrusive,
        interval_minutes: payload.interval_minutes,
        rate_limit_rps: payload.rate_limit_rps,
        concurrency: payload.concurrency,
        enabled: payload.enabled,
        next_run_at: new Date(Date.now() + payload.interval_minutes * 60_000).toISOString(),
        last_run_at: null,
        created_at: now,
        updated_at: now,
      };
      setSchedules((prev) => [created, ...prev]);
      setActiveTab('schedules');
      setStatusNotice(`Created recurring schedule "${created.name}".`);
      return;
    }
    const created = await createScanScheduleApi(apiClient, payload);
    setSchedules((prev) => [created, ...prev]);
    setActiveTab('schedules');
    setStatusNotice(`Created recurring schedule "${created.name}".`);
  };

  const handleToggleSchedule = async (schedule: ScanScheduleRecord) => {
    if (isDemo) {
      setSchedules((prev) =>
        prev.map((s) => (s.id === schedule.id ? { ...s, enabled: !s.enabled } : s)),
      );
      return;
    }
    const updated = await toggleScanScheduleApi(apiClient, schedule.id, !schedule.enabled);
    setSchedules((prev) => prev.map((s) => (s.id === schedule.id ? updated : s)));
  };

  const handleConfirmKillSwitch = async (reason: string) => {
    if (!killSwitchModal) return;
    const { scope, nextActive } = killSwitchModal;
    if (isDemo) {
      const now = new Date().toISOString();
      setControls((prev) => {
        if (!prev) return prev;
        const updated: ScanControlStatus =
          scope === 'tenant'
            ? {
                ...prev,
                tenant_kill_switch: nextActive,
                tenant_kill_switch_reason: nextActive ? reason : null,
                tenant_kill_switch_activated_at: nextActive ? now : null,
                effective_kill_switch: prev.global_kill_switch || nextActive,
              }
            : {
                ...prev,
                global_kill_switch: nextActive,
                global_kill_switch_reason: nextActive ? reason : null,
                global_kill_switch_activated_at: nextActive ? now : null,
                effective_kill_switch: nextActive || prev.tenant_kill_switch,
              };
        return updated;
      });
      if (nextActive) {
        setJobs((prev) =>
          prev.map((j) =>
            j.status === 'queued' || j.status === 'dispatched' || j.status === 'running'
              ? { ...j, status: 'cancelled', rejection_reason: reason }
              : j,
          ),
        );
        setStatusNotice(null);
      } else {
        setStatusNotice(`${scope === 'global' ? 'Global' : 'Tenant'} kill switch cleared.`);
      }
      return;
    }

    const updated =
      scope === 'tenant'
        ? await toggleTenantKillSwitchApi(apiClient, { active: nextActive, reason })
        : await toggleGlobalKillSwitchApi(apiClient, { active: nextActive, reason });
    setControls(updated);
    const refreshedJobs = await listScanJobsApi(apiClient);
    setJobs(refreshedJobs.items);
  };

  const handleSaveDenylist = async () => {
    const cidrs = parseCsvTargetList(denylistCidrsInput);
    const hosts = parseCsvTargetList(denylistHostsInput);
    setSavingDenylist(true);
    setErrorMessage(null);
    try {
      if (isDemo) {
        setControls((prev) =>
          prev
            ? {
                ...prev,
                default_denylist_cidrs: cidrs,
                default_denylist_hostnames: hosts,
              }
            : prev,
        );
        setStatusNotice('Tenant default deny-list updated.');
        return;
      }
      const updated = await updateTenantDenylistApi(apiClient, {
        default_denylist_cidrs: cidrs,
        default_denylist_hostnames: hosts,
      });
      setControls(updated);
      setStatusNotice('Tenant default deny-list updated.');
    } catch (err) {
      setErrorMessage(extractApiErrorMessage(err));
    } finally {
      setSavingDenylist(false);
    }
  };

  return (
    <section aria-labelledby="agentless-heading" className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6">
        <div className="min-w-0">
          <h1 id="agentless-heading" className="text-2xl font-bold tracking-tight text-slate-900">
            Agentless Scanning
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Tenant-authorized Nmap, non-intrusive Nuclei, and Trivy scanning orchestrated by
            private-network Kavach Collectors using HMAC-SHA256 signed scan jobs.
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadAgentlessData()}
            className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap shrink-0 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
          </button>

          {canAuthor && (
            <button
              type="button"
              onClick={() => {
                setShowCreateScope(true);
              }}
              className="inline-flex min-h-10 items-center gap-2 whitespace-nowrap shrink-0 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              <span>Propose Scan Scope</span>
            </button>
          )}
        </div>
      </div>

      {controls?.effective_kill_switch && (
        <div
          role="alert"
          className="flex flex-col gap-3 rounded-lg border border-rose-300 bg-rose-50 p-4 text-rose-950 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-3">
            <OctagonAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-700" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-bold text-rose-900">
                Agentless Scanning Kill Switch Active
              </h2>
              <p className="mt-0.5 text-xs text-rose-800">
                {controls.global_kill_switch
                  ? `Global kill switch active: ${controls.global_kill_switch_reason ?? 'Platform safeguard triggered'}`
                  : `Tenant kill switch active: ${controls.tenant_kill_switch_reason ?? 'Halted by tenant_admin'}`}
              </p>
            </div>
          </div>
          {isAdmin && controls.tenant_kill_switch && !controls.global_kill_switch && (
            <button
              type="button"
              onClick={() => {
                setKillSwitchModal({ scope: 'tenant', nextActive: false });
              }}
              className="inline-flex min-h-9 shrink-0 items-center rounded-md border border-rose-400 bg-white px-3 py-1.5 text-xs font-semibold text-rose-900 hover:bg-rose-100 whitespace-nowrap"
            >
              Clear Tenant Kill Switch
            </button>
          )}
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="rounded-md border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {errorMessage}
        </div>
      )}

      {statusNotice && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
        >
          <span>{statusNotice}</span>
          <button
            type="button"
            onClick={() => {
              setStatusNotice(null);
            }}
            className="font-medium text-emerald-800 underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 4-Card KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Approved Scopes</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-emerald-700">
            {scopeCounts.approved}
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {scopeCounts.total} total scopes defined
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Pending Approval</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-amber-700">
            {scopeCounts.pending}
          </p>
          <p className="mt-1 text-xs text-slate-500">Requires tenant_admin sign-off</p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Active Schedules</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {schedules.filter((s) => s.enabled).length}
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {schedules.length} total configured
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <p className="text-xs font-medium text-slate-500">Signed Scan Jobs</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-slate-900">
            {jobCounts.total}
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {jobCounts.completed} completed · {jobCounts.blocked} refused/stopped
          </p>
        </div>
      </div>

      {/* Tab Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div
          role="tablist"
          aria-label="Agentless scanning sections"
          className="flex flex-wrap gap-1.5"
        >
          {(
            [
              { id: 'scopes', label: 'Scopes & Approvals' },
              { id: 'schedules', label: 'Schedules & Dispatch' },
              { id: 'policies', label: 'Kill Switch & Policies' },
              { id: 'jobs', label: 'Signed Jobs & Results' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              onClick={() => {
                setActiveTab(tab.id);
              }}
              className={`rounded-md px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === tab.id
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {canAuthor && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={Boolean(controls?.effective_kill_switch) || scopeCounts.approved === 0}
              onClick={() => {
                setDispatchMode({ mode: 'schedule' });
              }}
              className="inline-flex min-h-9 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <CalendarClock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>New Schedule</span>
            </button>
            <button
              type="button"
              disabled={Boolean(controls?.effective_kill_switch) || scopeCounts.approved === 0}
              onClick={() => {
                setDispatchMode({ mode: 'job' });
              }}
              className="inline-flex min-h-9 items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border border-slate-900 bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run Signed Scan</span>
            </button>
          </div>
        )}
      </div>

      {/* TAB 1: SCOPES & APPROVALS */}
      {activeTab === 'scopes' && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-slate-900">
              Authorized Scan Scopes & Governance Approvals
            </h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Every target range requires tenant_admin approval and an immutable statement of
              authorization before any collector job can be signed.
            </p>
          </div>

          {scopes.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-600">
              No scan scopes defined yet. Propose a scope to authorize internal subnets or container
              images.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-4 py-3 font-semibold">Scope & Targets</th>
                    <th className="px-4 py-3 font-semibold">Engines & Limits</th>
                    <th className="px-4 py-3 font-semibold">Scan Window</th>
                    <th className="px-4 py-3 font-semibold">Authorization</th>
                    <th className="px-4 py-3 font-semibold">Status</th>
                    <th className="px-4 py-3 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {scopes.map((scope) => {
                    const style = SCOPE_STATUS_STYLE[scope.status];
                    return (
                      <tr key={scope.id} className="hover:bg-slate-50/70 align-top">
                        <td className="px-4 py-3.5 max-w-xs">
                          <p className="font-semibold text-slate-900">{scope.name}</p>
                          {scope.description && (
                            <p className="mt-0.5 text-slate-600">{scope.description}</p>
                          )}
                          <p className="mt-1 font-mono text-[11px] text-slate-700 break-words">
                            {formatTargetsCompact(scope)}
                          </p>
                          {scope.denylist_cidrs.length > 0 && (
                            <p className="mt-1 font-mono text-[11px] text-rose-700">
                              Deny: {scope.denylist_cidrs.join(', ')}
                            </p>
                          )}
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <p className="font-medium text-slate-900">
                            {scope.allowed_engines.map((e) => e.toUpperCase()).join(' · ')}
                          </p>
                          <p className="mt-0.5 font-mono text-slate-600 tabular-nums">
                            {scope.max_rate_limit_rps} RPS max · {scope.max_concurrency} workers
                          </p>
                          <p className="mt-0.5 text-slate-600">
                            Nuclei:{' '}
                            {scope.allow_intrusive_nuclei
                              ? 'Intrusive opt-in enabled'
                              : 'Non-intrusive only'}
                          </p>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap font-mono text-slate-700">
                          {formatScanWindowSummary(scope.scan_window)}
                        </td>
                        <td className="px-4 py-3.5 max-w-xs text-slate-700">
                          {scope.authorization_statement ? (
                            <>
                              <p className="line-clamp-2">{scope.authorization_statement}</p>
                              <p className="mt-1 text-[11px] text-slate-500">
                                Approved by {scope.approved_by_email ?? 'tenant_admin'}
                              </p>
                            </>
                          ) : scope.rejection_reason ? (
                            <p className="text-rose-700">{scope.rejection_reason}</p>
                          ) : (
                            <span className="text-slate-600">Awaiting tenant_admin sign-off</span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <span
                            className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${style.cls}`}
                          >
                            {style.label}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap text-right">
                          <div className="inline-flex items-center gap-1.5">
                            {isAdmin && scope.status === 'pending_approval' && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setApproveTarget(scope);
                                  }}
                                  className="inline-flex min-h-8 items-center rounded border border-emerald-700 bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-800"
                                >
                                  Approve
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setRejectTarget(scope);
                                  }}
                                  className="inline-flex min-h-8 items-center rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                                >
                                  Reject
                                </button>
                              </>
                            )}
                            {canAuthor && scope.status === 'approved' && (
                              <button
                                type="button"
                                disabled={Boolean(controls?.effective_kill_switch)}
                                onClick={() => {
                                  setDispatchMode({ mode: 'job', scopeId: scope.id });
                                }}
                                className="inline-flex min-h-8 items-center rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                              >
                                Scan
                              </button>
                            )}
                            {isAdmin && scope.status === 'approved' && (
                              <button
                                type="button"
                                onClick={() => {
                                  setRevokeTarget(scope);
                                }}
                                className="inline-flex min-h-8 items-center rounded border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SCHEDULES & DISPATCH */}
      {activeTab === 'schedules' && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Recurring Collector Scan Schedules
              </h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Automated jobs execute only inside approved scan windows with bounded RPS and
                concurrency.
              </p>
            </div>
            {canAuthor && (
              <button
                type="button"
                disabled={Boolean(controls?.effective_kill_switch) || scopeCounts.approved === 0}
                onClick={() => {
                  setDispatchMode({ mode: 'schedule' });
                }}
                className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Add Schedule</span>
              </button>
            )}
          </div>

          {schedules.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-600">
              No recurring schedules configured. Create a schedule bound to an approved scope and
              collector.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-4 py-3 font-semibold">Schedule</th>
                    <th className="px-4 py-3 font-semibold">Scope / Collector</th>
                    <th className="px-4 py-3 font-semibold">Engine & Mode</th>
                    <th className="px-4 py-3 font-semibold">Cadence & Rate</th>
                    <th className="px-4 py-3 font-semibold">Status</th>
                    <th className="px-4 py-3 font-semibold text-right">Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {schedules.map((sched) => {
                    const scope = scopeMap.get(sched.scope_id);
                    const collector = collectorMap.get(sched.collector_id);
                    return (
                      <tr key={sched.id} className="hover:bg-slate-50/70">
                        <td className="px-4 py-3.5">
                          <p className="font-semibold text-slate-900">{sched.name}</p>
                          <p className="mt-0.5 font-mono text-[11px] text-slate-600">
                            {formatTargetsCompact(sched.targets)}
                          </p>
                        </td>
                        <td className="px-4 py-3.5 text-slate-700">
                          <p>{scope?.name ?? sched.scope_id}</p>
                          <p className="text-[11px] text-slate-500">
                            Collector: {collector?.name ?? sched.collector_id}
                          </p>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <p className="font-semibold text-slate-900">
                            {sched.engine.toUpperCase()}
                          </p>
                          <p className="text-[11px] text-slate-600">
                            {sched.engine === 'nuclei'
                              ? sched.allow_intrusive
                                ? 'Opt-in intrusive enabled'
                                : 'Non-intrusive default'
                              : 'Standard read-only discovery'}
                          </p>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap font-mono text-slate-700 tabular-nums">
                          Every {sched.interval_minutes}m · {sched.rate_limit_rps} RPS
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap">
                          <span
                            className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${
                              sched.enabled
                                ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                                : 'border-slate-300 bg-slate-100 text-slate-600'
                            }`}
                          >
                            {sched.enabled ? 'Enabled' : 'Paused'}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 whitespace-nowrap text-right">
                          {canAuthor && (
                            <button
                              type="button"
                              onClick={() => void handleToggleSchedule(sched)}
                              className="inline-flex min-h-8 items-center rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                            >
                              {sched.enabled ? 'Pause' : 'Enable'}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: KILL SWITCH, DENY-LIST & LICENSING */}
      {activeTab === 'policies' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            {/* Emergency Kill Switches */}
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Emergency Kill Switches</h2>
                  <p className="mt-0.5 text-xs text-slate-600">
                    Immediately cancels queued/dispatched jobs and instructs all collectors to
                    refuse execution.
                  </p>
                </div>
                <ShieldOff className="h-5 w-5 text-rose-700 shrink-0" aria-hidden="true" />
              </div>

              <div className="space-y-3 border-t border-slate-200 pt-3">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <p className="text-xs font-semibold text-slate-900">Tenant Kill Switch</p>
                    <p className="text-xs text-slate-600">
                      Status:{' '}
                      {controls?.tenant_kill_switch
                        ? `ACTIVE (${controls.tenant_kill_switch_reason ?? 'halted'})`
                        : 'Nominal (scanning permitted)'}
                    </p>
                  </div>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => {
                        setKillSwitchModal({
                          scope: 'tenant',
                          nextActive: !controls?.tenant_kill_switch,
                        });
                      }}
                      className={`inline-flex min-h-9 items-center rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                        controls?.tenant_kill_switch
                          ? 'border border-emerald-700 bg-emerald-700 text-white hover:bg-emerald-800'
                          : 'border border-rose-700 bg-rose-700 text-white hover:bg-rose-800'
                      }`}
                    >
                      {controls?.tenant_kill_switch ? 'Resume Scanning' : 'Activate Kill Switch'}
                    </button>
                  )}
                </div>

                <div className="flex items-center justify-between gap-4 border-t border-slate-100 pt-3">
                  <div>
                    <p className="text-xs font-semibold text-slate-900">
                      Global Platform Kill Switch
                    </p>
                    <p className="text-xs text-slate-600">
                      Status:{' '}
                      {controls?.global_kill_switch
                        ? `ACTIVE (${controls.global_kill_switch_reason ?? 'platform halt'})`
                        : 'Nominal'}
                    </p>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500">
                    platform_admin controlled
                  </span>
                </div>
              </div>
            </div>

            {/* Tenant Deny-List & Always Forbidden */}
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Tenant Deny-List & Unconditionally Blocked Ranges
                </h2>
                <p className="mt-0.5 text-xs text-slate-600">
                  Targets overlapping deny-lists or cloud metadata/loopback networks are blocked on
                  both server signing and collector guardrails.
                </p>
              </div>

              <div className="space-y-3">
                <div>
                  <label
                    htmlFor="tenant-denylist-cidrs"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Tenant Deny-list CIDRs
                  </label>
                  <input
                    id="tenant-denylist-cidrs"
                    type="text"
                    disabled={!isAdmin}
                    value={denylistCidrsInput}
                    onChange={(e) => {
                      setDenylistCidrsInput(e.target.value);
                    }}
                    placeholder="10.20.99.0/24"
                    className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 disabled:bg-slate-50"
                  />
                </div>

                <div>
                  <label
                    htmlFor="tenant-denylist-hosts"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Tenant Deny-list Hostnames
                  </label>
                  <input
                    id="tenant-denylist-hosts"
                    type="text"
                    disabled={!isAdmin}
                    value={denylistHostsInput}
                    onChange={(e) => {
                      setDenylistHostsInput(e.target.value);
                    }}
                    placeholder="vault-core.internal"
                    className="mt-1 block w-full min-h-10 rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 disabled:bg-slate-50"
                  />
                </div>

                <div className="flex items-center justify-between gap-3">
                  <p className="font-mono text-[11px] text-slate-500 truncate">
                    Always blocked:{' '}
                    {(controls?.always_forbidden_cidrs ?? []).slice(0, 4).join(', ')}...
                  </p>
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={savingDenylist}
                      onClick={() => void handleSaveDenylist()}
                      className="inline-flex min-h-9 items-center rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      {savingDenylist ? 'Saving...' : 'Save Deny-list'}
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Open-Source Engine Licensing Compliance Matrix */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="border-b border-slate-200 px-5 py-3.5">
              <h2 className="text-sm font-semibold text-slate-900">
                Open-Source Scanner Licensing & Execution Boundaries
              </h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Kavach orchestrates established open-source engines cleanly without writing custom
                exploit or intrusive probing code. See{' '}
                <code className="font-mono">docs/scanner-licensing.md</code>.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-4 py-3 font-semibold">Engine</th>
                    <th className="px-4 py-3 font-semibold">License</th>
                    <th className="px-4 py-3 font-semibold">Deployment Boundary</th>
                    <th className="px-4 py-3 font-semibold">Default Safety Mode</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 bg-white">
                  {ENGINE_LICENSE_CATALOG.map((entry) => (
                    <tr key={entry.engine} className="align-top">
                      <td className="px-4 py-3">
                        <p className="font-semibold text-slate-900">{entry.engine}</p>
                        <p className="text-slate-600">{entry.role}</p>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap font-mono font-medium text-slate-800">
                        {entry.license}
                      </td>
                      <td className="px-4 py-3 text-slate-700">{entry.deploymentModel}</td>
                      <td className="px-4 py-3 text-slate-700">{entry.defaultSafetyMode}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: SIGNED JOBS & MULTI-SOURCE DEDUPLICATED RESULTS */}
      {activeTab === 'jobs' && (
        <div className="space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="border-b border-slate-200 px-5 py-3.5">
              <h2 className="text-sm font-semibold text-slate-900">
                Cryptographically Signed Scan Jobs (HMAC-SHA256)
              </h2>
              <p className="mt-0.5 text-xs text-slate-600">
                Collectors verify HMAC signature, single-use nonce, expiration, UTC scan window, and
                local scope bounds prior to spawning any scanner subprocess.
              </p>
            </div>
            {jobs.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-600">
                No agentless scan jobs dispatched yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600">
                    <tr>
                      <th className="px-4 py-3 font-semibold">Engine & Targets</th>
                      <th className="px-4 py-3 font-semibold">Nonce & Signing</th>
                      <th className="px-4 py-3 font-semibold">Rate Bounds</th>
                      <th className="px-4 py-3 font-semibold">Findings</th>
                      <th className="px-4 py-3 font-semibold">Status & Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {jobs.map((job) => {
                      const style = JOB_STATUS_STYLE[job.status];
                      return (
                        <tr key={job.id} className="hover:bg-slate-50/70 align-top">
                          <td className="px-4 py-3.5">
                            <p className="font-semibold text-slate-900">
                              {job.engine.toUpperCase()}
                              {job.engine === 'nuclei' && (
                                <span className="ml-2 font-normal text-slate-600">
                                  ({job.allow_intrusive ? 'intrusive opt-in' : 'non-intrusive'})
                                </span>
                              )}
                            </p>
                            <p className="mt-0.5 font-mono text-[11px] text-slate-700">
                              {formatTargetsCompact(job.targets)}
                            </p>
                          </td>
                          <td className="px-4 py-3.5 whitespace-nowrap">
                            <div className="flex items-center gap-1.5 font-mono text-[11px] text-slate-800">
                              <KeyRound
                                className="h-3.5 w-3.5 text-emerald-700"
                                aria-hidden="true"
                              />
                              <span>{job.job_nonce}</span>
                            </div>
                            <p className="mt-0.5 text-[11px] text-slate-500">
                              HMAC-SHA256 · Expires{' '}
                              <span className="tabular-nums">
                                {new Date(job.expires_at).toLocaleTimeString()}
                              </span>
                            </p>
                          </td>
                          <td className="px-4 py-3.5 whitespace-nowrap font-mono text-slate-700 tabular-nums">
                            {job.rate_limit_rps} RPS · {job.concurrency} conc
                          </td>
                          <td className="px-4 py-3.5 whitespace-nowrap font-mono font-semibold text-slate-900 tabular-nums">
                            {job.findings_count}
                          </td>
                          <td className="px-4 py-3.5">
                            <span
                              className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${style.cls}`}
                            >
                              {style.label}
                            </span>
                            {(job.rejection_reason || job.error_message) && (
                              <p className="mt-1 text-[11px] text-rose-700">
                                {job.rejection_reason ?? job.error_message}
                              </p>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Multi-Source Agent + Agentless Deduplicated Findings */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Canonical Agent + Agentless Deduplicated Findings
                </h2>
                <p className="mt-0.5 text-xs text-slate-600">
                  Findings on the same asset and CVE from endpoint agents and agentless Nmap,
                  Nuclei, or Trivy scans merge into one canonical finding with multiple sources.
                </p>
              </div>
              <Layers className="h-4 w-4 text-slate-500 shrink-0" aria-hidden="true" />
            </div>

            {multiSourceRows.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-600">
                No multi-source corroborated findings recorded yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600">
                    <tr>
                      <th className="px-4 py-3 font-semibold">Asset</th>
                      <th className="px-4 py-3 font-semibold">Canonical CVE / Advisory</th>
                      <th className="px-4 py-3 font-semibold">Severity</th>
                      <th className="px-4 py-3 font-semibold">Corroborating Sources</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {multiSourceRows.map((row) => (
                      <tr key={row.findingId} className="hover:bg-slate-50/70">
                        <td className="px-4 py-3 font-mono font-medium text-slate-900">
                          {row.assetName}
                        </td>
                        <td className="px-4 py-3">
                          <p className="font-mono font-semibold text-slate-900">
                            {row.vulnerabilityId}
                          </p>
                          <p className="text-slate-600">{row.title}</p>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap font-medium text-slate-800 uppercase">
                          {row.severity}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {row.sources.map((src) => (
                              <span
                                key={src}
                                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-800"
                              >
                                <CheckCircle2
                                  className="h-3 w-3 text-emerald-700"
                                  aria-hidden="true"
                                />
                                <span>
                                  {src === 'kavach_matcher'
                                    ? 'Endpoint Agent'
                                    : (SOURCE_DISPLAY_NAMES[src] ?? src)}
                                </span>
                              </span>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Modals */}
      {showCreateScope && (
        <CreateScopeModal
          teams={teams}
          onClose={() => {
            setShowCreateScope(false);
          }}
          onSubmit={handleCreateScope}
        />
      )}

      {approveTarget && (
        <ApproveScopeModal
          scope={approveTarget}
          onClose={() => {
            setApproveTarget(null);
          }}
          onApprove={handleApproveScope}
        />
      )}

      {rejectTarget && (
        <ReasonDialogModal
          title="Reject Scan Scope Proposal"
          description={`Rejecting "${rejectTarget.name}" prevents any jobs from targeting this scope.`}
          confirmLabel="Reject Scope"
          onClose={() => {
            setRejectTarget(null);
          }}
          onConfirm={handleRejectScope}
        />
      )}

      {revokeTarget && (
        <ReasonDialogModal
          title="Revoke Approved Scan Scope"
          description={`Revoking "${revokeTarget.name}" immediately invalidates future scan dispatches.`}
          confirmLabel="Revoke Scope"
          onClose={() => {
            setRevokeTarget(null);
          }}
          onConfirm={handleRevokeScope}
        />
      )}

      {killSwitchModal && (
        <ReasonDialogModal
          title={
            killSwitchModal.nextActive
              ? 'Activate Agentless Kill Switch'
              : 'Clear Agentless Kill Switch'
          }
          description={
            killSwitchModal.nextActive
              ? 'All queued and in-flight scan jobs will be cancelled immediately and collectors will refuse execution.'
              : 'Document why scanning operations are being resumed.'
          }
          confirmLabel={killSwitchModal.nextActive ? 'Activate Kill Switch' : 'Clear Kill Switch'}
          danger={killSwitchModal.nextActive}
          initialReason={
            killSwitchModal.nextActive
              ? 'Emergency maintenance stop ordered by security governance'
              : 'Maintenance window completed; resuming authorized scans'
          }
          onClose={() => {
            setKillSwitchModal(null);
          }}
          onConfirm={handleConfirmKillSwitch}
        />
      )}

      {dispatchMode && (
        <DispatchJobOrScheduleModal
          mode={dispatchMode.mode}
          scopes={scopes}
          collectors={collectors}
          controls={controls}
          initialScopeId={dispatchMode.scopeId}
          onClose={() => {
            setDispatchMode(null);
          }}
          onTriggerJob={handleTriggerJob}
          onCreateSchedule={handleCreateSchedule}
        />
      )}

      {/* Explicit warning footer if no approved scope exists */}
      {scopes.length > 0 && scopeCounts.approved === 0 && (
        <div className="flex items-center gap-2 rounded-md border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
          <span>
            No scopes are currently approved. A tenant_admin must approve a scope with a statement
            of authorization before scan jobs can be dispatched.
          </span>
          <ShieldCheck className="ml-auto h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
        </div>
      )}
    </section>
  );
}
