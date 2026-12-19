import { appConfig } from '@/src/lib/config';
import type {
  AnalyticsRange,
  AnalyticsSnapshot,
  AnalyzeRequest,
  AnalyzeResponse,
  AuthorizationIssueRequest,
  AuthorizationRevokeResponse,
  AuthorizationVerifyRequest,
  AuthorizationVerifyResponse,
  AuditEventsResponse,
  GatewayMetrics,
  GatewayStatus,
  IssuedAuthorizationGrant,
  InspectionPreset,
  InspectionRequest,
  InspectionResult,
  PolicyEvaluationRequest,
  PolicyEvaluationResponse,
  ProviderCatalogResponse,
} from '@/src/types/security';

function unavailable<T>(feature: string): Promise<T> {
  return Promise.reject(new Error(`${feature} is not available in the connected gateway.`));
}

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
  getOverviewMetrics: () => requestJson<GatewayMetrics>('/v1/metrics'),
  getAuditEvents: (limit = 50) =>
    requestJson<AuditEventsResponse>(`/v1/audit/events?limit=${limit}`),

  getInspectionPresets: () =>
    unavailable<InspectionPreset[]>('Inspection presets'),

  inspectPrompt: (_payload: InspectionRequest) =>
    unavailable<InspectionResult>('The legacy inspection endpoint'),

  analyzePrompt: (payload: AnalyzeRequest) =>
    requestJson<AnalyzeResponse>('/v1/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  evaluatePolicy: (payload: PolicyEvaluationRequest) =>
    requestJson<PolicyEvaluationResponse>('/v1/policy', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  issueAuthorizationGrant: (payload: AuthorizationIssueRequest) =>
    requestJson<IssuedAuthorizationGrant>('/v1/authorization/issue', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyAuthorizationGrant: (payload: AuthorizationVerifyRequest) =>
    requestJson<AuthorizationVerifyResponse>('/v1/authorization/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeAuthorizationGrant: (grantId: string) =>
    requestJson<AuthorizationRevokeResponse>('/v1/authorization/revoke', {
      method: 'POST',
      body: JSON.stringify({ grant_id: grantId }),
    }),
  getProviders: () =>
    requestJson<ProviderCatalogResponse>('/v1/providers'),
  getAnalytics: (range: AnalyticsRange) =>
    requestJson<AnalyticsSnapshot>(
      `/v1/analytics?range=${encodeURIComponent(range)}`
    ),
};
