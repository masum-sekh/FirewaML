import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { gatewayService } from '@/src/services/gatewayService';
import type {
  AnalyticsRange,
  AnalyzeRequest,
  AnalyzeResponse,
  GatewayAuditEvent,
  InspectionRequest,
  RequestedEffect,
  RiskThresholds,
} from '@/src/types/security';

export const queryKeys = {
  gatewayStatus: ['gateway-status'] as const,
  overview: ['overview-metrics'] as const,
  auditEvents: ['audit-events'] as const,
  inspectionPresets: ['inspection-presets'] as const,
  threats: ['threat-intelligence'] as const,
  policies: ['policy-snapshot'] as const,
  grants: ['authorization-grants'] as const,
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

export function useAuditEvents() {
  return useQuery({
    queryKey: queryKeys.auditEvents,
    queryFn: async (): Promise<GatewayAuditEvent[]> => {
      const response = await gatewayService.getAuditEvents();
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

export function useThreatIntelligence() {
  return useQuery({
    queryKey: queryKeys.threats,
    queryFn: () => gatewayService.getThreatIntelligence(),
    staleTime: 30_000,
  });
}

export function usePolicySnapshot() {
  return useQuery({
    queryKey: queryKeys.policies,
    queryFn: () => gatewayService.getPolicySnapshot(),
    staleTime: 30_000,
  });
}

export function useUpdateMockThresholdsMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (thresholds: RiskThresholds) => gatewayService.updateMockPolicyThresholds(thresholds),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.policies, updated);
    },
  });
}

export function useToggleMockPolicyRuleMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => gatewayService.toggleMockPolicyRule(),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.policies, updated);
    },
  });
}

export function useResetMockPoliciesMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => gatewayService.resetMockPolicies(),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.policies, updated);
    },
  });
}

export function useAuthorizationGrants() {
  return useQuery({
    queryKey: queryKeys.grants,
    queryFn: () => gatewayService.getAuthorizationGrants(),
    staleTime: 30_000,
  });
}

export function useRevokeMockGrantMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ grantId, reason }: { grantId: string; reason: string }) =>
      gatewayService.revokeMockGrant(grantId, reason),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.grants, updated);
      queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useIssueMockGrantMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      subject: string;
      scopeEffect: RequestedEffect;
      resourcePattern: string;
      oneTimeUse: boolean;
      ttlMinutes: number;
      notes: string;
    }) => gatewayService.issueMockGrant(input),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.grants, updated);
      queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    },
  });
}

export function useResetMockGrantsMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => gatewayService.resetMockGrants(),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.grants, updated);
      queryClient.invalidateQueries({ queryKey: queryKeys.overview });
    },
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
