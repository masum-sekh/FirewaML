import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, RefreshCw, ScanSearch } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ChartCard } from '@/src/components/shared/ChartCard';
import { ChartTooltip } from '@/src/components/shared/ChartTooltip';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import { ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import {
  useAuditEvents,
  useGatewayStatus,
  useOverviewMetrics,
} from '@/src/hooks/useGatewayQueries';
import {
  EFFECT_LABELS,
  SOURCE_TYPE_LABELS,
  type AuditEvent,
  type GatewayAuditEvent,
  type PolicyDecision,
  type RequestedEffect,
  type SeverityLevel,
  type SourceType,
  type ThreatCategory,
} from '@/src/types/security';
import { formatNumber, formatPercent, formatRelativeTime, formatTimestamp } from '@/src/lib/utils';

const RISK_BAR_COLORS = [
  'var(--chart-3)',
  'var(--chart-2)',
  'var(--chart-4)',
  'var(--chart-5)',
];

function normalizeDecision(decision: string): PolicyDecision {
  if (decision === 'allow' || decision === 'flag' || decision === 'block' || decision === 'require_grant') {
    return decision;
  }
  return 'flag';
}

function normalizeSourceType(sourceType: string | null): SourceType {
  switch (sourceType) {
    case 'tool_output':
      return 'tool_output';
    case 'external_document':
    case 'web_content':
      return 'retrieval_doc';
    case 'system_policy':
    case 'developer_instruction':
      return 'agent_chain';
    case 'user_input':
    default:
      return 'user_chat';
  }
}

function normalizeEffect(effect: string | null): RequestedEffect {
  if (
    effect === 'read_only' ||
    effect === 'tool_call' ||
    effect === 'file_write' ||
    effect === 'external_http' ||
    effect === 'privilege_escalation'
  ) {
    return effect;
  }
  return 'read_only';
}

function severityFromRisk(score: number): SeverityLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

function normalizeThreatCategory(categories: string[]): ThreatCategory | 'None' {
  const known: ThreatCategory[] = [
    'Prompt Injection',
    'Data Exfiltration',
    'Privilege Escalation',
    'Jailbreak Attempt',
    'PII Leakage',
    'Indirect Tool Abuse',
  ];
  const match = known.find((category) => categories.includes(category));
  return match ?? 'None';
}

function toAuditEvent(event: GatewayAuditEvent): AuditEvent {
  const riskScore = event.risk_score ?? 0;
  const categories = event.detected_categories ?? [];
  return {
    id: event.event_id,
    timestamp: event.timestamp,
    requestId: event.request_id ?? event.event_id,
    actor: event.origin ?? 'unknown',
    sourceType: normalizeSourceType(event.source_type),
    requestedEffect: normalizeEffect(event.requested_effect),
    providerName: 'FirewaML Gateway',
    modelName: event.event_type,
    riskScore,
    severity: severityFromRisk(riskScore),
    decision: normalizeDecision(event.decision),
    latencyMs: 0,
    matchedRules: categories,
    threatCategory: normalizeThreatCategory(categories),
    summary: event.reason ?? event.event_type,
    sanitizedExcerpt: event.text_sha256
      ? `SHA-256: ${event.text_sha256} · ${event.text_length ?? 0} chars`
      : 'No text digest recorded for this event.',
    enforcementNote:
      event.enforcement_action ??
      (event.request_forwarding_allowed
        ? 'Request forwarded to model.'
        : 'Request blocked prior to model dispatch.'),
  };
}

export function OverviewPage() {
  const navigate = useNavigate();
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  const overviewQuery = useOverviewMetrics();
  const eventsQuery = useAuditEvents();
  const statusQuery = useGatewayStatus();

  const isLoading = overviewQuery.isLoading || eventsQuery.isLoading || statusQuery.isLoading;
  const error = overviewQuery.error ?? eventsQuery.error ?? statusQuery.error;

  const handleRefresh = async () => {
    await Promise.all([overviewQuery.refetch(), eventsQuery.refetch(), statusQuery.refetch()]);
    toast.success('Overview telemetry refreshed (mock dataset)');
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Overview"
          description="Live posture summary of inspected LLM traffic, policy enforcement, and gateway readiness."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !overviewQuery.data || !eventsQuery.data || !statusQuery.data) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Overview"
          description="Live posture summary of inspected LLM traffic, policy enforcement, and gateway readiness."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to fetch security posture metrics.'}
          onRetry={handleRefresh}
        />
      </div>
    );
  }

  const metrics = overviewQuery.data;
  const recentEvents = eventsQuery.data.slice(0, 6).map(toAuditEvent);
  const gateway = statusQuery.data;

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Live Gateway Health · Fleet Telemetry"
        title="Telemetry"
        description="Unified visibility into inspected prompt traffic, enforcement outcomes, risk score distribution, and recent security events."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              System Info
            </Button>
            <Button variant="outline" size="sm" onClick={handleRefresh}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
            <Button size="sm" onClick={() => navigate('/inspector')}>
              <ScanSearch className="h-3.5 w-3.5" />
              Inspect Prompt
            </Button>
          </>
        }
      />

      {/* KPI Summary Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Inspected Requests (24h)"
          value={formatNumber(metrics.totalRequests24h)}
          delta={`+${metrics.requestsDeltaPct}%`}
          deltaTrend="up"
          deltaPositive
          caption="Across LM Studio, Ollama, and vLLM"
        />
        <MetricCard
          label="Blocked Requests"
          value={formatNumber(metrics.blockedRequests24h)}
          delta={formatPercent(metrics.blockRatePct, 2)}
          deltaTrend="neutral"
          caption="Intercepted prior to model dispatch"
        />
        <MetricCard
          label="Mean Risk Score"
          value={`${metrics.averageRiskScore.toFixed(1)} / 100`}
          delta={`${metrics.riskDeltaPts} pts`}
          deltaTrend="down"
          deltaPositive
          caption="Lower risk compared to prior 24h"
        />
        <MetricCard
          label="Active Capability Grants"
          value={formatNumber(metrics.activeGrantsCount)}
          delta={`${metrics.pendingVerifications} awaiting`}
          deltaTrend="neutral"
          caption="Short-lived signed privileged scopes"
        />
      </div>

      {/* Primary Charts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <ChartCard
          title="Inspected Request Volume"
          subtitle="24-hour enforcement breakdown across allowed, flagged, and blocked traffic"
          className="lg:col-span-2"
          action={
            <Button variant="ghost" size="sm" onClick={() => navigate('/analytics')} className="h-8 text-xs">
              Full Analytics
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          }
          footer="Aggregated in 2-hour windows (simulated gateway dataset)."
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={metrics.requestTrend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="neuAllowed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-1)" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="var(--chart-1)" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="neuBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-5)" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="var(--chart-5)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="bucket"
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<ChartTooltip />} />
                <Area
                  type="monotone"
                  dataKey="allowed"
                  name="Allowed"
                  stroke="var(--chart-1)"
                  strokeWidth={2}
                  fill="url(#neuAllowed)"
                />
                <Area
                  type="monotone"
                  dataKey="flagged"
                  name="Flagged"
                  stroke="var(--chart-4)"
                  strokeWidth={1.75}
                  fillOpacity={0}
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked"
                  stroke="var(--chart-5)"
                  strokeWidth={2}
                  fill="url(#neuBlocked)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title="Risk Score Distribution"
          subtitle="Request volume segmented by risk score tier"
          footer="Thresholds: Flag ≥ 35 · Grant ≥ 55 · Block ≥ 75"
        >
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={metrics.riskDistribution} margin={{ top: 8, right: 4, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="band"
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="count" name="Requests" radius={[6, 6, 0, 0]}>
                  {metrics.riskDistribution.map((item, idx) => (
                    <Cell key={item.band} fill={RISK_BAR_COLORS[idx % RISK_BAR_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-4 divide-y divide-border text-xs">
            {metrics.riskDistribution.map((band) => (
              <div key={band.band} className="flex items-center justify-between py-2">
                <div className="flex items-center gap-2">
                  <StatusBadge variant={band.severity} label={band.band} />
                  <span className="font-mono text-muted-foreground">{band.range}</span>
                </div>
                <span className="font-mono font-medium text-foreground tabular-nums">
                  {formatNumber(band.count)}
                </span>
              </div>
            ))}
          </div>
        </ChartCard>
      </div>

      {/* Full-Width Recent Security Events */}
      <section className="neu-raised rounded-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Recent Security Events</h2>
            <p className="text-xs text-muted-foreground">Select any event to inspect matched rules and enforcement trace</p>
          </div>
          <Button variant="ghost" size="sm" onClick={() => navigate('/audit-logs')} className="h-8 text-xs">
            View All Logs
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        </div>
        <div className="divide-y divide-border">
          {recentEvents.map((event) => (
            <button
              key={event.id}
              type="button"
              onClick={() => setSelectedEvent(event)}
              className="flex w-full flex-col gap-1.5 sm:flex-row sm:items-center sm:justify-between px-5 py-3.5 text-left transition-colors hover:bg-accent/45 cursor-pointer"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <span className="font-mono text-foreground font-medium">{event.actor}</span>
                  <span aria-hidden="true">·</span>
                  <span>{SOURCE_TYPE_LABELS[event.sourceType as keyof typeof SOURCE_TYPE_LABELS]}</span>
                  <span aria-hidden="true">·</span>
                  <span>{event.requestedEffect.replaceAll('_', ' ')}</span>
                </div>
                <p className="text-sm text-foreground truncate">{event.summary}</p>
              </div>
              <div className="flex items-center gap-4 shrink-0">
                <span className="font-mono text-xs text-muted-foreground tabular-nums">
                  Risk {event.riskScore}
                </span>
                <StatusBadge variant={event.decision} />
                <span className="font-mono text-xs text-muted-foreground tabular-nums w-16 text-right">
                  {formatRelativeTime(event.timestamp)}
                </span>
              </div>
            </button>
          ))}
        </div>
      </section>

      {/* Event Detail Drawer */}
      <DetailDrawer
        open={Boolean(selectedEvent)}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null);
        }}
        title={selectedEvent?.summary ?? ''}
        subtitle={selectedEvent ? `Request ${selectedEvent.requestId} · ${formatTimestamp(selectedEvent.timestamp)}` : undefined}
        headerMeta={
          selectedEvent && (
            <>
              <StatusBadge variant={selectedEvent.decision} />
              <span aria-hidden="true">·</span>
              <StatusBadge variant={selectedEvent.severity} />
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">Risk {selectedEvent.riskScore}/100</span>
            </>
          )
        }
        footer={
          selectedEvent && (
            <Button
              size="sm"
              onClick={() => {
                const targetId = selectedEvent.id;
                setSelectedEvent(null);
                navigate('/audit-logs', { state: { focusId: targetId } });
              }}
            >
              Open in Audit Logs
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )
        }
      >
        {selectedEvent && (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-2 gap-4 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div>
                <dt className="text-muted-foreground">Actor</dt>
                <dd className="font-mono text-foreground mt-1">{selectedEvent.actor}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Provider / Model</dt>
                <dd className="text-foreground mt-1">
                  {selectedEvent.providerName} · {selectedEvent.modelName}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Source Type</dt>
                <dd className="text-foreground mt-1">{SOURCE_TYPE_LABELS[selectedEvent.sourceType]}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Requested Effect</dt>
                <dd className="text-foreground mt-1">{EFFECT_LABELS[selectedEvent.requestedEffect]}</dd>
              </div>
            </dl>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Sanitized Payload Excerpt</h3>
              <pre className="rounded-lg border border-border bg-muted/40 p-3.5 font-mono text-xs text-foreground whitespace-pre-wrap wrap-break-word leading-relaxed">
                {selectedEvent.sanitizedExcerpt}
              </pre>
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Enforcement Outcome</h3>
              <p className="text-sm text-foreground leading-relaxed">{selectedEvent.enforcementNote}</p>
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Matched Policy Rules</h3>
              {selectedEvent.matchedRules.length === 0 ? (
                <p className="text-xs text-muted-foreground">No threat or restriction rules triggered.</p>
              ) : (
                <div className="flex flex-wrap gap-3 font-mono text-xs text-primary">
                  {selectedEvent.matchedRules.map((rule) => (
                    <span key={rule}>{rule}</span>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
