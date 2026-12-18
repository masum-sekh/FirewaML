import { appConfig } from '@/src/lib/config';
import type {
  AnalyticsRange,
  AnalyticsSnapshot,
  AnalyzeRequest,
  AnalyzeResponse,
  AuditEventsResponse,
  AuthorizationGrant,
  GatewayStatus,
  InspectionPreset,
  InspectionRequest,
  InspectionResult,
  ModelProvider,
  OverviewMetrics,
  PolicySnapshot,
  RiskThresholds,
  ThreatIntelligenceSummary,
} from '@/src/types/security';

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), appConfig.gatewayTimeoutMs);

  try {
    const response = await fetch(`${appConfig.apiBaseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new Error(`FirewaML gateway responded with HTTP ${response.status}`);
    }

    return (await response.json()) as T;
  } finally {
    window.clearTimeout(timeoutId);
  }
}

/**
 * Live FastAPI gateway adapter.
 */
export const fastApiGatewayService = {
  getGatewayStatus: () => requestJson<GatewayStatus>('/health'),
  getOverviewMetrics: () => requestJson<OverviewMetrics>('/metrics/overview'),
  getAuditEvents: () =>
    requestJson<AuditEventsResponse>('/v1/audit/events'),

  getInspectionPresets: () => requestJson<InspectionPreset[]>('/inspector/presets'),

  inspectPrompt: (payload: InspectionRequest) =>
    requestJson<InspectionResult>('/inspector/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

    analyzePrompt: (payload: AnalyzeRequest) =>
  requestJson<AnalyzeResponse>('/v1/analyze', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),

  getThreatIntelligence: () => requestJson<ThreatIntelligenceSummary>('/threats/summary'),
  getPolicySnapshot: () => requestJson<PolicySnapshot>('/policies'),
  updateMockPolicyThresholds: (_thresholds: RiskThresholds) => {
    throw new Error('Policy mutations must be approved through the authenticated backend change-control pipeline.');
  },
  toggleMockPolicyRule: () => {
    throw new Error('Policy rule toggles are read-only when connected to a live gateway.');
  },
  resetMockPolicies: () => requestJson<PolicySnapshot>('/policies'),
  getAuthorizationGrants: () => requestJson<AuthorizationGrant[]>('/authorization/grants'),
  revokeMockGrant: (grantId: string, reason: string) =>
    requestJson<AuthorizationGrant[]>(`/authorization/grants/${encodeURIComponent(grantId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  issueMockGrant: (input: unknown) =>
    requestJson<AuthorizationGrant[]>('/authorization/grants', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  resetMockGrants: () => requestJson<AuthorizationGrant[]>('/authorization/grants'),
  getProviders: () => requestJson<ModelProvider[]>('/providers'),
  getAnalytics: (range: AnalyticsRange) =>
    requestJson<AnalyticsSnapshot>(`/analytics?range=${encodeURIComponent(range)}`),
};
