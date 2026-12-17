import type {
  AssetEnvironment,
  AssetRecord,
  FindingStatus,
  IngestedFindingSummary,
  ScannerType,
  ScanRecord,
  ScanStatus,
  ScanType,
} from '../types/api';
import { sanitizeDisplayFilename, type ParsedScanAsset } from './scanValidation';
import { parseScanContent } from './scanParsersExt';

export interface PreviewIngestionInput {
  scanId: string;
  organizationId: string;
  ownerTeamId: string;
  uploadedByUserId: string;
  scanner: ScannerType;
  scanType: ScanType;
  defaultEnvironment: AssetEnvironment;
  filename: string;
  content: string;
  existingAssets: readonly AssetRecord[];
  existingFindings: readonly IngestedFindingSummary[];
  nowIso?: string;
}

export interface PreviewIngestionOutput {
  scan: ScanRecord;
  createdAssets: AssetRecord[];
  nextFindings: IngestedFindingSummary[];
}

function deterministicHex(input: string): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const partA = (h1 >>> 0).toString(16).padStart(8, '0');
  const partB = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${partA}${partB}${partA}${partB}${partA}${partB}${partA}${partB}`;
}

export function ingestParsedScan(input: PreviewIngestionInput): PreviewIngestionOutput {
  const now = input.nowIso ?? new Date().toISOString();
  const safeName = sanitizeDisplayFilename(input.filename);
  const sizeBytes = new TextEncoder().encode(input.content).byteLength;
  const sha256 = deterministicHex(`${safeName}:${input.content}`);
  const parsed = parseScanContent(input.scanner, input.content);

  if (parsed.fatalError) {
    const failedScan: ScanRecord = {
      id: input.scanId,
      organization_id: input.organizationId,
      owner_team_id: input.ownerTeamId,
      uploaded_by_user_id: input.uploadedByUserId,
      scanner: input.scanner,
      scan_type: input.scanType,
      default_environment: input.defaultEnvironment,
      status: 'failed',
      original_filename: safeName,
      file_sha256: sha256,
      file_size_bytes: sizeBytes,
      total_records: 0,
      new_count: 0,
      updated_count: 0,
      reopened_count: 0,
      possibly_fixed_count: 0,
      failed_count: 1,
      assets_created_count: 0,
      error_log: [{ record_index: 0, message: parsed.fatalError, context: input.scanner }],
      celery_task_id: `inline-${input.scanId.slice(0, 8)}`,
      started_at: now,
      completed_at: now,
      created_at: now,
      updated_at: now,
    };
    return { scan: failedScan, createdAssets: [], nextFindings: [...input.existingFindings] };
  }

  const activeAssets = input.existingAssets.filter(
    (a) => a.organization_id === input.organizationId && !a.deleted_at,
  );
  const createdAssets: AssetRecord[] = [];
  const scannedAssetIds = new Set<string>();

  const matchOrCreateAsset = (ref: ParsedScanAsset): AssetRecord => {
    const allPool = [...activeAssets, ...createdAssets];
    const match = allPool.find(
      (a) =>
        a.name.toLowerCase() === ref.name.toLowerCase() ||
        (ref.hostname && a.hostname && a.hostname.toLowerCase() === ref.hostname.toLowerCase()) ||
        (ref.ip && a.ip && a.ip === ref.ip),
    );
    if (match) {
      scannedAssetIds.add(match.id);
      return match;
    }
    const created: AssetRecord = {
      id: `ast-scan-${input.scanId.slice(0, 6)}-${String(createdAssets.length + 1)}`,
      organization_id: input.organizationId,
      owner_team_id: input.ownerTeamId,
      name: ref.name,
      type: ref.assetType,
      hostname: ref.hostname,
      ip: ref.ip,
      environment: ref.environment ?? input.defaultEnvironment,
      criticality: 3,
      internet_exposed: false,
      tags: { ...ref.tags },
      created_at: now,
      updated_at: now,
      deleted_at: null,
    };
    createdAssets.push(created);
    scannedAssetIds.add(created.id);
    return created;
  };

  for (const ref of parsed.scannedAssets) {
    matchOrCreateAsset(ref);
  }

  const nextFindings = input.existingFindings.map((f) => ({ ...f }));
  const seenFindingIds = new Set<string>();
  const seenDedupKeys = new Set<string>();

  let newCount = 0;
  let updatedCount = 0;
  let reopenedCount = 0;

  for (const rec of parsed.findings) {
    const asset = matchOrCreateAsset(rec.asset);
    const dedupKey = `${asset.id}|${rec.vulnerabilityExternalId}|${input.scanner}`;
    if (seenDedupKeys.has(dedupKey)) continue;
    seenDedupKeys.add(dedupKey);

    const existing = nextFindings.find(
      (f) =>
        f.organization_id === input.organizationId &&
        f.asset_id === asset.id &&
        f.vulnerability_external_id === rec.vulnerabilityExternalId &&
        f.scanner === input.scanner,
    );

    if (!existing) {
      const created: IngestedFindingSummary = {
        id: `fnd-${input.scanId.slice(0, 6)}-${String(nextFindings.length + 1)}`,
        organization_id: input.organizationId,
        asset_id: asset.id,
        asset_name: asset.name,
        vulnerability_external_id: rec.vulnerabilityExternalId,
        title: rec.title,
        scanner: input.scanner,
        status: 'open',
        severity: rec.severity,
        port: rec.port,
        protocol: rec.protocol,
        location: rec.location,
        evidence: rec.evidence,
        first_seen_at: now,
        last_seen_at: now,
        last_scan_id: input.scanId,
        reopened_count: 0,
      };
      nextFindings.unshift(created);
      seenFindingIds.add(created.id);
      newCount += 1;
    } else {
      existing.last_seen_at = now;
      existing.last_scan_id = input.scanId;
      existing.severity = rec.severity;
      if (rec.port !== null) existing.port = rec.port;
      if (rec.protocol !== null) existing.protocol = rec.protocol;
      if (rec.location !== null) existing.location = rec.location;
      if (rec.evidence !== null) existing.evidence = rec.evidence;

      if (existing.status === 'fixed') {
        existing.status = 'reopened';
        existing.reopened_count += 1;
        reopenedCount += 1;
      } else {
        if (existing.status === 'possibly_fixed') {
          existing.status = 'open';
        }
        updatedCount += 1;
      }
      seenFindingIds.add(existing.id);
    }
  }

  let possiblyFixedCount = 0;
  if (input.scanType === 'full' && scannedAssetIds.size > 0) {
    const activeStatuses = new Set<FindingStatus>(['open', 'reopened', 'in_progress']);
    for (const finding of nextFindings) {
      if (
        finding.organization_id === input.organizationId &&
        scannedAssetIds.has(finding.asset_id) &&
        finding.scanner === input.scanner &&
        activeStatuses.has(finding.status) &&
        !seenFindingIds.has(finding.id)
      ) {
        finding.status = 'possibly_fixed';
        finding.last_scan_id = input.scanId;
        possiblyFixedCount += 1;
      }
    }
  }

  const failedCount = parsed.errors.length;
  const finalStatus: ScanStatus =
    failedCount === 0
      ? 'completed'
      : newCount + updatedCount + reopenedCount > 0
        ? 'completed_with_errors'
        : 'failed';

  const scan: ScanRecord = {
    id: input.scanId,
    organization_id: input.organizationId,
    owner_team_id: input.ownerTeamId,
    uploaded_by_user_id: input.uploadedByUserId,
    scanner: input.scanner,
    scan_type: input.scanType,
    default_environment: input.defaultEnvironment,
    status: finalStatus,
    original_filename: safeName,
    file_sha256: sha256,
    file_size_bytes: sizeBytes,
    total_records: parsed.findings.length + parsed.errors.length,
    new_count: newCount,
    updated_count: updatedCount,
    reopened_count: reopenedCount,
    possibly_fixed_count: possiblyFixedCount,
    failed_count: failedCount,
    assets_created_count: createdAssets.length,
    error_log: parsed.errors,
    celery_task_id: `inline-${input.scanId.slice(0, 8)}`,
    started_at: now,
    completed_at: now,
    created_at: now,
    updated_at: now,
  };

  return { scan, createdAssets, nextFindings };
}
