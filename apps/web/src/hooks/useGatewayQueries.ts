import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { gatewayService } from '@/src/services/gatewayService';
import type {
  AnalyticsRange,
  AnalyzeRequest,
  AnalyzeResponse,
  AuthorizationIssueRequest,
  AuthorizationVerifyRequest,
  GatewayAuditEvent,
  InspectionRequest,
  PolicyEvaluationRequest,
} from '@/src/types/security';

export const queryKeys = {
  gatewayStatus: ['gateway-status'] as const,
  overview: ['overview-metrics'] as const,
  auditEvents: ['audit-events'] as const,
  inspectionPresets: ['inspection-presets'] as const,
  providers: ['model-providers'] as const,
  analytics: (range: AnalyticsRange) => ['analytics', range] as const,
};

export function useGatewayStatus() {
  return useQuery({
    queryKey: queryKeys.gatewayStatus,
    queryFn: () => gatewayService.getGatewayStatus(),
    staleTime: 30_000,
  });
}

export function useOverviewMetrics() {
  return useQuery({
    queryKey: queryKeys.overview,
    queryFn: () => gatewayService.getOverviewMetrics(),
    staleTime: 30_000,
  });
}

export function useAuditEvents(limit = 50) {
  return useQuery({
    queryKey: [...queryKeys.auditEvents, limit],
    queryFn: async (): Promise<GatewayAuditEvent[]> => {
      const response = await gatewayService.getAuditEvents(limit);
      return response.events;
    },
    staleTime: 30_000,
  });
}

export function useAnalyzePromptMutation() {
  const queryClient = useQueryClient();

  return useMutation({
    mutationFn: (payload: AnalyzeRequest): Promise<AnalyzeResponse> =>
      gatewayService.analyzePrompt(payload),

    onSuccess: () => {
      queryClient.invalidateQueries({
        queryKey: queryKeys.auditEvents,
      });
    },
  });
}

export function useInspectionPresets() {
  return useQuery({
    queryKey: queryKeys.inspectionPresets,
    queryFn: () => gatewayService.getInspectionPresets(),
    staleTime: Infinity,
  });
}

export function useInspectPromptMutation() {
  return useMutation({
    mutationFn: (payload: InspectionRequest) => gatewayService.inspectPrompt(payload),
  });
}

export function useEvaluatePolicyMutation() {
  return useMutation({
    mutationFn: (payload: PolicyEvaluationRequest) =>
      gatewayService.evaluatePolicy(payload),
  });
}

export function useIssueAuthorizationGrantMutation() {
  return useMutation({
    mutationFn: (payload: AuthorizationIssueRequest) =>
      gatewayService.issueAuthorizationGrant(payload),
  });
}

export function useVerifyAuthorizationGrantMutation() {
  return useMutation({
    mutationFn: (payload: AuthorizationVerifyRequest) =>
      gatewayService.verifyAuthorizationGrant(payload),
  });
}

export function useRevokeAuthorizationGrantMutation() {
  return useMutation({
    mutationFn: (grantId: string) =>
      gatewayService.revokeAuthorizationGrant(grantId),
  });
}

export function useProviders() {
  return useQuery({
    queryKey: queryKeys.providers,
    queryFn: () => gatewayService.getProviders(),
    staleTime: 60_000,
  });
}

export function useAnalytics(range: AnalyticsRange) {
  return useQuery({
    queryKey: queryKeys.analytics(range),
    queryFn: () => gatewayService.getAnalytics(range),
    staleTime: 30_000,
  });
}
