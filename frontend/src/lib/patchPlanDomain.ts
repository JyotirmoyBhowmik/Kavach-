import type {
  AssetPatchPlanResponse,
  FixStatus,
  FleetPatchAction,
  FleetPatchPlanResponse,
  FleetPatchSortKey,
  PatchPlanItem,
  UnfixableFindingAction,
} from '../types/patchPlan';
import type { FindingListItem } from '../types/findings';

export const PATCH_COMMAND_DISCLAIMER =
  'Suggestion only — test in staging and confirm change control before running in production.';

const ACTIONABLE_STATUSES = new Set([
  'open',
  'assigned',
  'in_progress',
  'reopened',
  'possibly_fixed',
]);

const KERNEL_PREFIXES = [
  'linux-image',
  'linux-headers',
  'linux-lts',
  'linux-virt',
  'linux-generic',
  'linux-aws',
  'kernel',
  'kernel-core',
  'kernel-modules',
  'kernel-uek',
];

const CORE_REBOOT_PACKAGES = new Set([
  'libc6',
  'glibc',
  'musl',
  'systemd',
  'dbus',
  'microcode-ctl',
  'intel-microcode',
  'amd64-microcode',
]);

export function classifyFixStatus(matchEvidence: FindingListItem['match_evidence']): FixStatus {
  if (!matchEvidence) return 'no_fix_available';
  const statusRaw = String(matchEvidence.status_from_source ?? '')
    .trim()
    .toLowerCase();
  if (matchEvidence.wont_fix || statusRaw === 'wont_fix') return 'wont_fix';
  if (String(matchEvidence.fixed_version ?? '').trim()) return 'fix_available';
  if (
    (Array.isArray(matchEvidence.missing_kbs) && matchEvidence.missing_kbs.length > 0) ||
    (Array.isArray(matchEvidence.kb_article_ids) && matchEvidence.kb_article_ids.length > 0)
  ) {
    return 'fix_available';
  }
  return 'no_fix_available';
}

export function formatFixStatusLabel(status: FixStatus): string {
  if (status === 'fix_available') return 'Fix available';
  if (status === 'wont_fix') return "Won't fix";
  return 'No fix available';
}

export function buildMitigationGuidance(input: {
  fixStatus: FixStatus;
  packageName?: string | null;
  ecosystem?: string | null;
  cveOrId?: string | null;
  isKev?: boolean;
  internetExposed?: boolean;
}): string {
  if (input.fixStatus === 'fix_available') return '';
  const pkg = input.packageName || 'the affected component';
  const ref = input.cveOrId ? ` for ${input.cveOrId}` : '';
  const parts: string[] = [
    input.fixStatus === 'wont_fix'
      ? `Upstream/distro marked ${pkg}${ref} as won't fix with no security patch planned.`
      : `No fixed package version is currently published for ${pkg}${ref}.`,
  ];
  parts.push(
    input.internetExposed
      ? 'Restrict public ingress with firewall/WAF rules or move the service behind VPN/zero-trust proxy.'
      : 'Restrict network reachability via segmentation and enforce least-privilege service permissions.',
  );
  if (input.isKev) {
    parts.push(
      'Known exploited (KEV): prioritize isolation, enhanced EDR/IDS monitoring, and executive risk review.',
    );
  }
  parts.push(
    (input.ecosystem ?? '').toLowerCase().includes('win')
      ? 'Check Microsoft MSRC advisories for registry/feature workarounds and monitor Patch Tuesday.'
      : 'Disable unused features/modules if possible, track vendor advisories, and document a time-bound exception or VEX statement.',
  );
  return parts.join(' ');
}

export function comparePackageVersions(a: string, b: string): number {
  const splitEpoch = (v: string): [number, string] => {
    const m = /^(\d+):(.*)$/.exec(v.trim());
    return m ? [Number(m[1]), m[2] ?? ''] : [0, v.trim()];
  };
  const [ea, ra] = splitEpoch(a);
  const [eb, rb] = splitEpoch(b);
  if (ea !== eb) return ea < eb ? -1 : 1;

  const tokenize = (s: string): (number | string)[] =>
    s
      .split(/([.\-+~_])/)
      .filter(Boolean)
      .flatMap((part) => part.split(/(\d+)/).filter(Boolean))
      .map((t) => (/^\d+$/.test(t) ? Number(t) : t.toLowerCase()));

  const ta = tokenize(ra);
  const tb = tokenize(rb);
  const len = Math.max(ta.length, tb.length);
  for (let i = 0; i < len; i += 1) {
    const xa = ta[i];
    const xb = tb[i];
    if (xa === undefined && xb === undefined) return 0;
    if (xa === undefined) return xb === '~' ? 1 : -1;
    if (xb === undefined) return xa === '~' ? -1 : 1;
    if (xa === xb) continue;
    if (xa === '~') return -1;
    if (xb === '~') return 1;
    if (typeof xa === 'number' && typeof xb === 'number') return xa < xb ? -1 : 1;
    return String(xa) < String(xb) ? -1 : 1;
  }
  return 0;
}

export function detectRebootRequired(
  packageName: string,
  ecosystem: string,
  kbArticleIds: readonly string[] = [],
): { required: boolean; reason: string | null } {
  const pkg = packageName.trim().toLowerCase();
  const eco = ecosystem.trim().toLowerCase();
  if (eco.startsWith('windows') || kbArticleIds.length > 0) {
    return {
      required: true,
      reason: 'Windows cumulative/security KB updates typically require a host reboot.',
    };
  }
  if (
    KERNEL_PREFIXES.some((p) => pkg === p || pkg.startsWith(`${p}-`) || pkg.startsWith(`${p}_`))
  ) {
    return {
      required: true,
      reason: 'Kernel package update requires a reboot to load the patched kernel.',
    };
  }
  if (CORE_REBOOT_PACKAGES.has(pkg)) {
    return {
      required: true,
      reason: `Core system library/daemon (${packageName}) requires a reboot or full service restart.`,
    };
  }
  return { required: false, reason: null };
}

export function buildOsUpgradeCommand(input: {
  ecosystem: string;
  packageName: string;
  targetVersion: string | null;
  kbArticleIds?: readonly string[];
  missingKbs?: readonly string[];
}): { packageManager: string; command: string } {
  const eco = input.ecosystem.trim().toLowerCase();
  const pkg = input.packageName.trim();
  const ver = (input.targetVersion ?? '').trim();
  const kbs = Array.from(
    new Set([...(input.missingKbs ?? []), ...(input.kbArticleIds ?? [])].filter(Boolean)),
  );

  if (eco.startsWith('deb')) {
    return {
      packageManager: 'apt',
      command: ver
        ? `apt-get update && apt-get install ${pkg}=${ver}`
        : `apt-get update && apt-get install --only-upgrade ${pkg}`,
    };
  }
  if (eco.startsWith('rpm')) {
    return {
      packageManager: 'dnf',
      command: ver ? `dnf upgrade ${pkg}-${ver}` : `dnf upgrade ${pkg}`,
    };
  }
  if (eco.startsWith('apk')) {
    return {
      packageManager: 'apk',
      command: `apk update && apk upgrade ${pkg}`,
    };
  }
  if (eco.startsWith('windows') || kbs.length > 0) {
    const kbText = kbs.length > 0 ? kbs.join(', ') : 'latest cumulative security update';
    return {
      packageManager: 'windows-update',
      command: `Install Windows Update KB (${kbText}) via Windows Update / WSUS / SCCM and verify build`,
    };
  }
  if (eco.startsWith('pypi')) {
    return {
      packageManager: 'pip',
      command: ver ? `pip install --upgrade ${pkg}==${ver}` : `pip install --upgrade ${pkg}`,
    };
  }
  if (eco.startsWith('npm')) {
    return {
      packageManager: 'npm',
      command: ver ? `npm install ${pkg}@${ver}` : `npm update ${pkg}`,
    };
  }
  return {
    packageManager: 'manual',
    command: ver ? `Upgrade ${pkg} to ${ver}` : `Upgrade ${pkg} to latest patched release`,
  };
}

function selectBestTargetVersion(candidates: readonly string[]): string | null {
  const unique = Array.from(new Set(candidates.map((v) => v.trim()).filter(Boolean)));
  if (unique.length === 0) return null;
  if (unique.length === 1) return unique[0] ?? null;

  let best = unique[0] ?? '';
  let bestCovered = -1;
  for (const cand of unique) {
    const covered = unique.filter((other) => comparePackageVersions(cand, other) >= 0).length;
    if (
      covered > bestCovered ||
      (covered === bestCovered && comparePackageVersions(cand, best) > 0)
    ) {
      bestCovered = covered;
      best = cand;
    }
  }
  return best;
}

export function buildAssetPatchPlanClient(
  assetId: string,
  assetName: string,
  findings: readonly FindingListItem[],
  osLabel = 'Linux / Host',
): AssetPatchPlanResponse {
  const actionable = findings.filter(
    (f) => f.asset_id === assetId && ACTIONABLE_STATUSES.has(f.status),
  );
  const grouped = new Map<string, { pkg: string; eco: string; rows: FindingListItem[] }>();
  const unfixable: UnfixableFindingAction[] = [];

  for (const f of actionable) {
    const ev = f.match_evidence ?? null;
    const fixStatus = f.fix_status ?? classifyFixStatus(ev);
    const pkg = String(ev?.package_name ?? '').trim();
    const eco = String(ev?.ecosystem ?? '').trim() || 'unknown';
    const hasKb =
      (Array.isArray(ev?.missing_kbs) && ev.missing_kbs.length > 0) ||
      (Array.isArray(ev?.kb_article_ids) && ev.kb_article_ids.length > 0);
    if (fixStatus !== 'fix_available' || (!pkg && !hasKb)) {
      const effectiveStatus: FixStatus =
        fixStatus === 'fix_available' ? 'no_fix_available' : fixStatus;
      unfixable.push({
        finding_id: f.id,
        asset_id: f.asset_id,
        asset_name: f.asset_name,
        cve_or_id: f.cve_id ?? f.external_id,
        title: f.title,
        fix_status: effectiveStatus,
        package_name: pkg || null,
        ecosystem: eco === 'unknown' ? null : eco,
        installed_version: ev?.installed_version ?? null,
        severity: f.severity,
        cvss_score: f.cvss_score,
        risk_score: Math.round(f.risk_score * 10) / 10,
        is_kev: f.is_kev,
        mitigation_guidance:
          f.mitigation_guidance ||
          buildMitigationGuidance({
            fixStatus: effectiveStatus,
            packageName: pkg || null,
            ecosystem: eco,
            cveOrId: f.cve_id ?? f.external_id,
            isKev: f.is_kev,
            internetExposed: f.internet_exposed,
          }),
      });
      continue;
    }
    const gPkg = pkg || 'windows-os';
    const key = `${gPkg}\0${eco}`;
    const bucket = grouped.get(key) ?? { pkg: gPkg, eco, rows: [] };
    bucket.rows.push(f);
    grouped.set(key, bucket);
  }

  const items: PatchPlanItem[] = [];
  const resolvedAll = new Set<string>();
  let totalRisk = 0;
  let anyReboot = false;

  for (const { pkg, eco, rows } of grouped.values()) {
    const fixedCands = rows
      .map((r) => String(r.match_evidence?.fixed_version ?? '').trim())
      .filter(Boolean);
    const installed = Array.from(
      new Set(
        rows.map((r) => String(r.match_evidence?.installed_version ?? '').trim()).filter(Boolean),
      ),
    );
    const kbs = rows.flatMap((r) => r.match_evidence?.kb_article_ids ?? []);
    const missingKbs = rows.flatMap((r) => r.match_evidence?.missing_kbs ?? []);
    const target = selectBestTargetVersion(fixedCands);

    const cvesResolved: string[] = [];
    const cvesRemaining: string[] = [];
    const cvssVals: number[] = [];
    let pkgRisk = 0;
    let hasKev = false;

    for (const r of rows) {
      const cve = r.cve_id ?? r.external_id;
      const req = String(r.match_evidence?.fixed_version ?? '').trim();
      const covered = !req || (target !== null && comparePackageVersions(target, req) >= 0);
      if (covered) {
        if (!cvesResolved.includes(cve)) cvesResolved.push(cve);
        resolvedAll.add(cve);
        pkgRisk += r.risk_score;
        if (r.cvss_score !== null) cvssVals.push(r.cvss_score);
        if (r.is_kev) hasKev = true;
      } else if (!cvesRemaining.includes(cve)) {
        cvesRemaining.push(cve);
      }
    }

    const cmd = buildOsUpgradeCommand({
      ecosystem: eco,
      packageName: pkg,
      targetVersion: target,
      kbArticleIds: kbs,
      missingKbs,
    });
    const reboot = detectRebootRequired(pkg, eco, [...kbs, ...missingKbs]);
    if (reboot.required) anyReboot = true;
    const roundedRisk = Math.round(pkgRisk * 10) / 10;
    totalRisk += roundedRisk;

    items.push({
      package_name: pkg,
      ecosystem: eco,
      installed_versions: installed,
      target_version: target,
      suggested_command: cmd.command,
      package_manager: cmd.packageManager,
      command_disclaimer: PATCH_COMMAND_DISCLAIMER,
      reboot_required: reboot.required,
      reboot_reason: reboot.reason,
      cves_resolved: cvesResolved,
      cves_remaining_unfixed: cvesRemaining,
      highest_cvss: cvssVals.length > 0 ? Math.round(Math.max(...cvssVals) * 10) / 10 : null,
      total_risk_reduction: roundedRisk,
      has_kev: hasKev,
      finding_ids: rows.map((r) => r.id),
      kb_article_ids: Array.from(new Set([...missingKbs, ...kbs])),
    });
  }

  items.sort(
    (a, b) =>
      b.total_risk_reduction - a.total_risk_reduction ||
      b.cves_resolved.length - a.cves_resolved.length,
  );
  unfixable.sort((a, b) => b.risk_score - a.risk_score);

  return {
    asset_id: assetId,
    asset_name: assetName,
    os_label: osLabel,
    total_fixable_cves: resolvedAll.size,
    total_unfixable_findings: unfixable.length,
    total_risk_reduction: Math.round(totalRisk * 10) / 10,
    reboot_required: anyReboot,
    command_disclaimer: PATCH_COMMAND_DISCLAIMER,
    items,
    unfixable_items: unfixable,
  };
}

export function buildFleetPatchPlanClient(
  findings: readonly FindingListItem[],
  sortBy: FleetPatchSortKey = 'risk_reduction',
): FleetPatchPlanResponse {
  const byAsset = new Map<string, { name: string; rows: FindingListItem[] }>();
  for (const f of findings) {
    if (!ACTIONABLE_STATUSES.has(f.status)) continue;
    const b = byAsset.get(f.asset_id) ?? { name: f.asset_name, rows: [] };
    b.rows.push(f);
    byAsset.set(f.asset_id, b);
  }

  const buckets = new Map<
    string,
    {
      package_name: string;
      ecosystem: string;
      assetIds: string[];
      assetNames: string[];
      targetVersions: Set<string>;
      cves: Set<string>;
      cvssVals: number[];
      risk: number;
      hasKev: boolean;
      reboot: boolean;
      command: string;
    }
  >();
  const allUnfixable: UnfixableFindingAction[] = [];
  const hostsWithActions = new Set<string>();
  const uniqueCves = new Set<string>();
  let totalRisk = 0;

  for (const [assetId, { name, rows }] of byAsset.entries()) {
    const plan = buildAssetPatchPlanClient(assetId, name, rows);
    allUnfixable.push(...plan.unfixable_items);
    if (plan.items.length > 0) hostsWithActions.add(assetId);
    for (const item of plan.items) {
      const key = `${item.package_name}\0${item.ecosystem}`;
      const b = buckets.get(key) ?? {
        package_name: item.package_name,
        ecosystem: item.ecosystem,
        assetIds: [],
        assetNames: [],
        targetVersions: new Set<string>(),
        cves: new Set<string>(),
        cvssVals: [],
        risk: 0,
        hasKev: false,
        reboot: false,
        command: item.suggested_command,
      };
      if (!b.assetIds.includes(assetId)) {
        b.assetIds.push(assetId);
        b.assetNames.push(name);
      }
      if (item.target_version) b.targetVersions.add(item.target_version);
      for (const c of item.cves_resolved) {
        b.cves.add(c);
        uniqueCves.add(c);
      }
      if (item.highest_cvss !== null) b.cvssVals.push(item.highest_cvss);
      b.risk += item.total_risk_reduction;
      totalRisk += item.total_risk_reduction;
      b.hasKev = b.hasKev || item.has_kev;
      b.reboot = b.reboot || item.reboot_required;
      buckets.set(key, b);
    }
  }

  const actions: FleetPatchAction[] = Array.from(buckets.values()).map((b) => {
    const h = b.assetIds.length;
    const cList = Array.from(b.cves).sort();
    const c = cList.length;
    const verb = b.ecosystem.startsWith('windows') ? 'install Windows KB update for' : 'upgrade';
    return {
      package_name: b.package_name,
      ecosystem: b.ecosystem,
      summary: `${verb} ${b.package_name} on ${String(h)} ${h === 1 ? 'host' : 'hosts'} fixes ${String(c)} ${c === 1 ? 'CVE' : 'CVEs'}`,
      hosts_affected: h,
      asset_ids: b.assetIds,
      asset_names: b.assetNames,
      target_versions: Array.from(b.targetVersions).sort(),
      cves_resolved_count: c,
      cves_resolved: cList,
      highest_cvss: b.cvssVals.length > 0 ? Math.round(Math.max(...b.cvssVals) * 10) / 10 : null,
      total_risk_reduction: Math.round(b.risk * 10) / 10,
      has_kev: b.hasKev,
      reboot_required: b.reboot,
      suggested_command: b.command,
      command_disclaimer: PATCH_COMMAND_DISCLAIMER,
    };
  });

  actions.sort((a, b) => {
    if (sortBy === 'cves_resolved')
      return (
        b.cves_resolved_count - a.cves_resolved_count ||
        b.total_risk_reduction - a.total_risk_reduction
      );
    if (sortBy === 'hosts_affected')
      return b.hosts_affected - a.hosts_affected || b.total_risk_reduction - a.total_risk_reduction;
    if (sortBy === 'highest_cvss')
      return (
        (b.highest_cvss ?? 0) - (a.highest_cvss ?? 0) ||
        b.total_risk_reduction - a.total_risk_reduction
      );
    return (
      b.total_risk_reduction - a.total_risk_reduction ||
      b.cves_resolved_count - a.cves_resolved_count
    );
  });

  allUnfixable.sort((a, b) => b.risk_score - a.risk_score);
  return {
    total_hosts_with_actions: hostsWithActions.size,
    total_unique_cves_fixable: uniqueCves.size,
    total_risk_reduction: Math.round(totalRisk * 10) / 10,
    total_no_fix_available: allUnfixable.filter((u) => u.fix_status === 'no_fix_available').length,
    total_wont_fix: allUnfixable.filter((u) => u.fix_status === 'wont_fix').length,
    sort_by: sortBy,
    command_disclaimer: PATCH_COMMAND_DISCLAIMER,
    actions,
    unfixable_items: allUnfixable,
  };
}
