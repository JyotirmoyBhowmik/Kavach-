import type { KavachApiClient } from './client';
import type {
  AssetPatchPlanResponse,
  FleetPatchPlanResponse,
  FleetPatchSortKey,
} from '../types/patchPlan';

export async function getAssetPatchPlanApi(
  client: KavachApiClient,
  assetId: string,
): Promise<AssetPatchPlanResponse> {
  return client.requestJson<AssetPatchPlanResponse>(
    `/api/v1/assets/${encodeURIComponent(assetId)}/patch-plan`,
  );
}

export async function getFleetPatchPlanApi(
  client: KavachApiClient,
  sortBy: FleetPatchSortKey = 'risk_reduction',
): Promise<FleetPatchPlanResponse> {
  return client.requestJson<FleetPatchPlanResponse>(
    `/api/v1/findings/patch-plan?sort_by=${encodeURIComponent(sortBy)}`,
  );
}
