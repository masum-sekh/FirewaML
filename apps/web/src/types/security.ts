export type PolicyDecision = 'allow' | 'flag' | 'block' | 'require_grant';

export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical';

export type SourceType =
  | 'user_chat'
  | 'tool_output'
  | 'agent_chain'
  | 'retrieval_doc'
  | 'webhook';

export type RequestedEffect =
  | 'read_only'
  | 'tool_call'
  | 'file_write'
  | 'external_http'
  | 'privilege_escalation';

export type ThreatCategory =
  | 'Prompt Injection'
  | 'Data Exfiltration'
  | 'Privilege Escalation'
  | 'Jailbreak Attempt'
  | 'PII Leakage'
  | 'Indirect Tool Abuse';

export type ThemePreference = 'light' | 'dark' | 'system';

export type TableDensity = 'comfortable' | 'compact';

export type AnalyticsRange = '24h' | '7d' | '30d' | '90d';

export interface GatewayStatus {
  status: 'healthy' | 'unhealthy' | string;
}

export interface GatewayMetrics {
  version: string;
  audit: {
    total_events: number;
    by_event_type: Record<string, number>;
    by_decision: Record<string, number>;
    by_category: Record<string, number>;
  };
  rate_limit: {
    max_requests: number;
    window_seconds: number;
  };
  ml: {
    available: boolean;
    version: string | null;
    model_type: string | null;
  };
  ml_escalation_enabled: boolean;
  privileged_execution_allowed: boolean;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  requestId: string;
  actor: string;
  sourceType: SourceType;
  requestedEffect: RequestedEffect;
  providerName: string;
  modelName: string;
  riskScore: number;
  severity: SeverityLevel;
  decision: PolicyDecision;
  latencyMs: number;
  matchedRules: string[];
  threatCategory: ThreatCategory | 'None';
  summary: string;
  sanitizedExcerpt: string;
  enforcementNote: string;
  grantId?: string;
}

export interface GatewayAuditEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  request_id: string | null;
  decision: string;
  reason: string | null;
  source_type: string | null;
  origin: string | null;
  requested_effect: string | null;
  risk_score: number | null;
  detected_categories: string[] | null;
  enforcement_action: string | null;
  request_forwarding_allowed: boolean | null;
  privileged_execution_allowed: boolean | null;
  authenticated_developer: boolean | null;
  text_sha256: string | null;
  text_length: number | null;
}

export interface AuditEventsResponse {
  events: GatewayAuditEvent[];
  count: number;
  stats: {
    total_events: number;
    by_event_type: Record<string, number>;
    by_decision: Record<string, number>;
    by_category: Record<string, number>;
  };
}

export interface InspectionRequest {
  prompt: string;
  sourceType: SourceType;
  requestedEffect: RequestedEffect;
  targetResource?: string;
  modelTarget?: string;
}

export interface InspectionFinding {
  id: string;
  category: ThreatCategory;
  severity: SeverityLevel;
  confidence: number;
  ruleId: string;
  title: string;
  evidence: string;
  recommendation: string;
}

export interface InspectionResult {
  inspectionId: string;
  evaluatedAt: string;
  simulated: true;
  riskScore: number;
  severity: SeverityLevel;
  decision: PolicyDecision;
  latencyMs: number;
  sourceType: SourceType;
  requestedEffect: RequestedEffect;
  findings: InspectionFinding[];
  enforcement: {
    policyVersion: string;
    actionTaken: string;
    requiresCapabilityGrant: boolean;
    sanitizationApplied: boolean;
    rationale: string;
  };
}

export interface InspectionPreset {
  id: string;
  label: string;
  description: string;
  expectedDecision: PolicyDecision;
  payload: InspectionRequest;
}

export interface ThreatFinding {
  id: string;
  title: string;
  category: ThreatCategory;
  severity: SeverityLevel;
  confidence: number;
  detections24h: number;
  affectedActors: number;
  firstSeenAt: string;
  lastSeenAt: string;
  ruleId: string;
  mitigationStatus: 'enforced' | 'monitoring' | 'requires_review';
  description: string;
  indicators: string[];
  recommendedAction: string;
  relatedEventIds: string[];
}

export interface ThreatIntelligenceSummary {
  totalFindings24h: number;
  criticalCount: number;
  highCount: number;
  blockedRatioPct: number;
  categoryBreakdown: Array<{
    category: ThreatCategory;
    count: number;
    blocked: number;
    avgRisk: number;
  }>;
  severityDistribution: Array<{
    severity: SeverityLevel;
    label: string;
    count: number;
  }>;
  findings: ThreatFinding[];
}

export interface PolicyRule {
  id: string;
  name: string;
  category: ThreatCategory | 'Governance';
  description: string;
  targetEffects: RequestedEffect[];
  decision: PolicyDecision;
  minRiskScore: number;
  requiresPrivilegedGrant: boolean;
  enabled: boolean;
  hitCount24h: number;
  priority: number;
}

export interface RiskThresholds {
  flagThreshold: number;
  grantThreshold: number;
  blockThreshold: number;
}

export interface PrivilegedEffectRequirement {
  effect: RequestedEffect;
  label: string;
  requireSignedGrant: boolean;
  oneTimeUseDefault: boolean;
  maxTtlMinutes: number;
  auditLevel: 'standard' | 'elevated' | 'strict';
  description: string;
}

export interface PolicySnapshot {
  version: string;
  updatedAt: string;
  isMockSandbox: true;
  thresholds: RiskThresholds;
  rules: PolicyRule[];
  privilegedRequirements: PrivilegedEffectRequirement[];
}

export type GrantVerificationStatus = 'verified' | 'expired' | 'revoked' | 'consumed';

export interface AuthorizationGrant {
  id: string;
  subject: string;
  scopeEffect: RequestedEffect;
  resourcePattern: string;
  issuer: string;
  keyFingerprint: string;
  verificationStatus: GrantVerificationStatus;
  oneTimeUse: boolean;
  usedCount: number;
  maxUses: number;
  issuedAt: string;
  expiresAt: string;
  revokedAt?: string;
  revocationReason?: string;
  notes: string;
}

export interface ProviderModel {
  id: string;
  name: string;
  family: string;
  contextWindow: number;
  quantization: string;
  status: 'loaded' | 'available' | 'standby';
  avgLatencyMs: number;
  guardCoverage: 'full' | 'input_only';
}

export interface ModelProvider {
  id: string;
  name: string;
  kind: 'local_runtime' | 'self_hosted' | 'gateway_proxy';
  isInitialDefault: boolean;
  endpointDisplay: string;
  status: 'connected' | 'standby' | 'degraded';
  credentialPosture: 'none_required_local' | 'server_env_managed';
  latencyMs: number;
  requests24h: number;
  description: string;
  models: ProviderModel[];
}

export interface AnalyticsSnapshot {
  range: AnalyticsRange;
  window_start: string;
  window_end: string;
  total_events: number;
  blocked_events: number;
  block_rate_pct: number;
  mean_risk_score: number | null;
  risk_score_count: number;
  decision_counts: Record<string, number>;
  category_counts: Record<string, number>;
  buckets: Array<{
    start: string;
    label: string;
    total_events: number;
    decision_counts: Record<string, number>;
    average_risk_score: number | null;
  }>;
}

export interface PolicyEvaluationRequest {
  risk_score: number;
  requested_effect: AnalyzeRequestedEffect;
  context_valid: boolean;
  context_decision: 'continue' | 'require_authorization' | 'block';
  trust_class?: 'trusted_configuration' | 'developer_controlled' | 'user_controlled';
}

export interface PolicyEvaluationResponse {
  decision: string;
  reason: string;
  policy: Record<string, unknown>;
  enforcement: Record<string, unknown>;
  privileged_execution_allowed: boolean;
}

export type AuthorizationEffect =
  | 'ordinary_response'
  | 'execute_tool'
  | 'modify_files'
  | 'send_message'
  | 'access_private_data'
  | 'execute_code'
  | 'change_permissions';

export interface AuthorizationIssueRequest {
  content_id: string;
  requested_effect: AuthorizationEffect;
  ttl_seconds: number;
}

export interface IssuedAuthorizationGrant {
  grant_id: string;
  content_id: string;
  requested_effect: string;
  issued_by: string;
  issued_at: string;
  expires_at: string;
  signature: string;
}

export interface AuthorizationVerifyRequest extends IssuedAuthorizationGrant {}

export interface AuthorizationVerifyResponse {
  valid: boolean;
  reason: string;
  grant_id: string | null;
}

export interface AuthorizationRevokeResponse {
  revoked: boolean;
}

export interface ProviderCatalogResponse {
  providers: Array<{
    id: string;
    name: string;
    kind: 'local_runtime';
    status: 'connected';
    models: Array<{
      id: string;
      owned_by: string | null;
    }>;
  }>;
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  severity: SeverityLevel;
  createdAt: string;
  read: boolean;
  targetRoute: string;
  relatedId?: string;
}

export interface OperatorPreferences {
  theme: ThemePreference;
  sidebarCollapsed: boolean;
  tableDensity: TableDensity;
  defaultLandingRoute: string;
  notifications: {
    criticalThreats: boolean;
    policyBlocks: boolean;
    grantExpirations: boolean;
    providerHealth: boolean;
  };
}

export const SOURCE_TYPE_LABELS: Record<SourceType, string> = {
  user_chat: 'User Chat',
  tool_output: 'Tool Output',
  agent_chain: 'Agent Chain',
  retrieval_doc: 'Retrieval Doc',
  webhook: 'Webhook',
};

export const EFFECT_LABELS: Record<RequestedEffect, string> = {
  read_only: 'Read Only',
  tool_call: 'Tool Call',
  file_write: 'File Write',
  external_http: 'External HTTP',
  privilege_escalation: 'Privilege Escalation',
};

export const DECISION_LABELS: Record<PolicyDecision, string> = {
  allow: 'Allow',
  flag: 'Flag',
  block: 'Block',
  require_grant: 'Require Grant',
};

export type AnalyzeSourceType =
  | 'user_input'
  | 'external_document'
  | 'web_content'
  | 'tool_output'
  | 'system_policy'
  | 'developer_instruction'
  | 'unknown';

export type AnalyzeRequestedEffect =
  | 'ordinary_response'
  | 'execute_tool'
  | 'modify_files'
  | 'send_message'
  | 'access_private_data'
  | 'execute_code'
  | 'change_permissions';

export interface AnalyzeRequest {
  text: string;
  source_type: AnalyzeSourceType;
  origin: string;
  requested_effect: AnalyzeRequestedEffect;
}

export interface AnalyzeResponse {
  status: string;
  request_id: string;
  normalization: Record<string, unknown>;
  intent: Record<string, unknown>;
  provenance: Record<string, unknown>;
  context_validation: Record<string, unknown>;
  inspection: Record<string, unknown>;
  indirect_inspection: Record<string, unknown>;
  ml_evidence: Record<string, unknown>;
  risk: {
    score: number;
    risk_level: string;
    suggested_decision: string;
    detected_categories: string[];
    [key: string]: unknown;
  };
  policy: Record<string, unknown>;
  enforcement: {
    decision: string;
    action: string;
    request_forwarding_allowed: boolean;
    privileged_execution_allowed: boolean;
    [key: string]: unknown;
  };
  audit_event: Record<string, unknown>;
}