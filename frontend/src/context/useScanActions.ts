import { useCallback, useRef, type Dispatch, type SetStateAction } from 'react';
import type { KavachApiClient } from '../api/client';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import {
  canUploadScanForTeam,
  canUploadScans,
  ingestParsedScan,
  validateScanFileInput,
} from '../lib/scanDomain';
import type {
  AssetEnvironment,
  AssetRecord,
  AuditLogEntry,
  IngestedFindingSummary,
  ScannerType,
  ScanRecord,
  ScanType,
  UserSummary,
} from '../types/api';

export interface ScanHookArgs {
  apiClient: KavachApiClient;
  apiBase: string;
  user: UserSummary | null;
  assets: AssetRecord[];
  scans: ScanRecord[];
  findings: IngestedFindingSummary[];
  setAssets: Dispatch<SetStateAction<AssetRecord[]>>;
  setScans: Dispatch<SetStateAction<ScanRecord[]>>;
  setFindings: Dispatch<SetStateAction<IngestedFindingSummary[]>>;
  appendAudit: (entry: Omit<AuditLogEntry, 'id' | 'created_at' | 'request_id'>) => void;
}

export function useScanActions(args: ScanHookArgs) {
  const {
    apiClient,
    apiBase,
    user,
    assets,
    scans,
    findings,
    setAssets,
    setScans,
    setFindings,
    appendAudit,
  } = args;

  const scansRef = useRef(scans);
  scansRef.current = scans;

  const refreshScans = useCallback(async (): Promise<ScanRecord[]> => {
    if (import.meta.env.VITE_DEMO_MODE === 'true' || !apiBase) {
      return scansRef.current;
    }
    const resp = await apiClient.requestJson<{ items: ScanRecord[]; total: number }>(
      '/api/v1/scans?page=1&page_size=100',
    );
    setScans(resp.items);
    return resp.items;
  }, [apiBase, apiClient, setScans]);

  const listScanFindings = useCallback(
    async (scanId: string): Promise<IngestedFindingSummary[]> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true' && apiBase) {
        const resp = await apiClient.requestJson<{
          scan_id: string;
          items: IngestedFindingSummary[];
          total: number;
        }>(`/api/v1/scans/${encodeURIComponent(scanId)}/findings`);
        return resp.items;
      }
      return findings.filter((f) => f.last_scan_id === scanId);
    },
    [apiBase, apiClient, findings],
  );

  const uploadAndIngestScan = useCallback(
    async (
      input: {
        scanner: ScannerType;
        ownerTeamId: string;
        scanType: ScanType;
        defaultEnvironment: AssetEnvironment;
        filename: string;
        content: string;
        file?: File;
      },
      onProgress?: (progress: { percent: number; stage: string }) => void,
    ): Promise<ScanRecord> => {
      if (import.meta.env.VITE_DEMO_MODE !== 'true') {
        onProgress?.({ percent: 25, stage: 'Uploading scan report to Kavach API' });
        const formData = new FormData();
        const upload =
          input.file ??
          new File([input.content], input.filename, { type: 'text/plain;charset=utf-8' });
        formData.append('file', upload);
        formData.append('scanner', input.scanner);
        formData.append('owner_group_id', input.ownerTeamId);
        formData.append('scan_type', input.scanType);
        formData.append('default_environment', input.defaultEnvironment);

        const uploadResp = await apiClient.request('/api/v1/scans/upload', {
          method: 'POST',
          body: formData,
        });
        const uploadData: unknown = await uploadResp.json().catch(() => null);
        if (!uploadResp.ok) {
          throw new Error(
            extractApiErrorMessage(
              uploadData,
              uploadResp.headers.get('X-Request-ID'),
              uploadResp.status,
              '/api/v1/scans/upload',
            ),
          );
        }
        let currentScan = uploadData as ScanRecord;
        let lastEtag: string | null = uploadResp.headers.get('ETag');
        setScans((prev) => [currentScan, ...prev]);

        if (currentScan.status === 'queued' || currentScan.status === 'processing') {
          onProgress?.({ percent: 55, stage: 'Waiting for scan ingestion to finish' });
        }
        for (let attempt = 0; attempt < 20; attempt += 1) {
          if (currentScan.status !== 'queued' && currentScan.status !== 'processing') {
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 600));
          const pollHeaders: Record<string, string> = {};
          if (lastEtag) pollHeaders['If-None-Match'] = lastEtag;
          const pollResp = await apiClient.request(`/api/v1/scans/${currentScan.id}`, {
            method: 'GET',
            headers: pollHeaders,
          });
          if (pollResp.status === 304) continue;
          if (pollResp.ok) {
            lastEtag = pollResp.headers.get('ETag') ?? lastEtag;
            currentScan = (await pollResp.json()) as ScanRecord;
            setScans((prev) => prev.map((s) => (s.id === currentScan.id ? currentScan : s)));
            onProgress?.({
              percent: currentScan.status === 'processing' ? 80 : 100,
              stage:
                currentScan.status === 'processing'
                  ? 'Deduplicating findings and reconciling assets'
                  : 'Ingestion finished',
            });
          }
        }
        onProgress?.({ percent: 100, stage: 'Ingestion finished' });
        return currentScan;
      }

      if (!user) throw new Error('Authentication required.');
      if (!canUploadScans(user.role) || !canUploadScanForTeam(user, input.ownerTeamId)) {
        appendAudit({
          organization_id: user.organization_id,
          actor_user_id: user.id,
          actor_email: user.email,
          action: 'permission.denied',
          target_type: 'scan',
          target_id: null,
          ip_address: '127.0.0.1',
          outcome: 'denied',
          details: { reason: 'scan_upload_forbidden', owner_team_id: input.ownerTeamId },
        });
        throw new Error('You are not authorized to upload scans for this team.');
      }
      const validationError = validateScanFileInput({
        filename: input.filename,
        content: input.content,
        scanner: input.scanner,
        sizeBytes: input.file?.size,
      });
      if (validationError) throw new Error(validationError);

      const waitTick = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
      const scanId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `scan-${Date.now().toString(36)}`;

      onProgress?.({ percent: 25, stage: 'Validating file signature and safe XML/JSON rules' });
      await waitTick(90);
      onProgress?.({ percent: 65, stage: `Parsing ${input.scanner.toUpperCase()} plugin output` });
      await waitTick(90);

      const result = ingestParsedScan({
        scanId,
        organizationId: user.organization_id,
        ownerTeamId: input.ownerTeamId,
        uploadedByUserId: user.id,
        scanner: input.scanner,
        scanType: input.scanType,
        defaultEnvironment: input.defaultEnvironment,
        filename: input.filename,
        content: input.content,
        existingAssets: assets,
        existingFindings: findings,
      });

      if (result.createdAssets.length > 0) {
        setAssets((prev) => [...result.createdAssets, ...prev]);
      }
      setFindings(result.nextFindings);
      setScans((prev) => [result.scan, ...prev]);
      appendAudit({
        organization_id: user.organization_id,
        actor_user_id: user.id,
        actor_email: user.email,
        action: 'scan.processed',
        target_type: 'scan',
        target_id: result.scan.id,
        ip_address: '127.0.0.1',
        outcome: result.scan.status === 'failed' ? 'failure' : 'success',
        details: { scanner: result.scan.scanner, status: result.scan.status },
      });
      onProgress?.({ percent: 100, stage: 'Scan ingestion complete' });
      return result.scan;
    },
    [apiClient, appendAudit, assets, findings, setAssets, setFindings, setScans, user],
  );

  return {
    refreshScans,
    listScanFindings,
    uploadAndIngestScan,
  };
}
