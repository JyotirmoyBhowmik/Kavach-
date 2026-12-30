import type { KavachApiClient } from './client';

export interface OnboardingStepStatus {
  step: string;
  label: string;
  completed: boolean;
  blocked: boolean;
  detail: string;
}

export interface KbReadinessStatus {
  ready: boolean;
  seed_bundle_loaded: boolean;
  advisory_count: number;
  feeds_loaded: string[];
  block_reason: string | null;
}

export interface OnboardingStatusResponse {
  tenant_id: string;
  tenant_name: string;
  is_demo: boolean;
  kb_readiness: KbReadinessStatus;
  agent_online: boolean;
  inventory_received: boolean;
  matching_complete: boolean;
  findings_count: number;
  steps: OnboardingStepStatus[];
  install_commands: Record<string, string>;
}

export interface DemoTenantResponse {
  tenant_id: string;
  name: string;
  slug: string;
  is_demo: boolean;
  warning: string;
}

export interface TenantTtfvMetricItem {
  tenant_id: string;
  tenant_name: string;
  is_demo: boolean;
  tenant_created_at: string;
  minutes_to_first_agent: number | null;
  minutes_to_first_finding: number | null;
  minutes_to_first_closed_finding: number | null;
  onboarding_step: string;
}

export interface PlatformOnboardingMetricsResponse {
  items: TenantTtfvMetricItem[];
  total: number;
}

export async function getOnboardingStatusApi(
  client: KavachApiClient,
): Promise<OnboardingStatusResponse> {
  return client.requestJson<OnboardingStatusResponse>('/api/v1/onboarding/status');
}

export async function createDemoTenantApi(client: KavachApiClient): Promise<DemoTenantResponse> {
  return client.requestJson<DemoTenantResponse>('/api/v1/onboarding/demo-tenant', {
    method: 'POST',
  });
}

export async function deleteDemoTenantApi(
  client: KavachApiClient,
  tenantId: string,
): Promise<void> {
  await client.requestJson<unknown>(
    `/api/v1/onboarding/demo-tenant/${encodeURIComponent(tenantId)}`,
    { method: 'DELETE' },
  );
}

export async function getPlatformOnboardingMetricsApi(
  client: KavachApiClient,
): Promise<PlatformOnboardingMetricsResponse> {
  return client.requestJson<PlatformOnboardingMetricsResponse>(
    '/api/v1/platform/onboarding-metrics',
  );
}
