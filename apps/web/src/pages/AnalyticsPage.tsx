import React, { useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ChartCard } from '@/src/components/shared/ChartCard';
import { ChartTooltip } from '@/src/components/shared/ChartTooltip';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useAnalytics } from '@/src/hooks/useGatewayQueries';
import type { AnalyticsRange } from '@/src/types/security';
import { formatNumber, formatPercent } from '@/src/lib/utils';

const RANGES: Array<{ value: AnalyticsRange; label: string }> = [
  { value: '24h', label: '24 Hours' },
  { value: '7d', label: '7 Days' },
  { value: '30d', label: '30 Days' },
  { value: '90d', label: '90 Days' },
];

export function AnalyticsPage() {
  const [range, setRange] = useState<AnalyticsRange>('7d');
  const [seriesMode, setSeriesMode] = useState<'all' | 'interventions'>('all');
  const { data, isLoading, error, refetch } = useAnalytics(range);

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Analytics"
          description="Longitudinal request trends, threat vector evolution, risk trajectories, and gateway latency."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Analytics"
          description="Longitudinal request trends, threat vector evolution, risk trajectories, and gateway latency."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load analytics series.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  const totalMix = data.decisionMix.reduce((acc, item) => acc + item.count, 0) || 1;

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Window: ${RANGES.find((r) => r.value === range)?.label} · Simulated Telemetry`}
        title="Security Analytics"
        description="Analyze multi-horizon enforcement volumes, emerging threat vector rates, mean risk scores, and inspection latency."
        actions={
          <div className="inline-flex items-center gap-1 rounded-xl neu-inset-sm p-1">
            {RANGES.map((item) => (
              <button
                key={item.value}
                type="button"
                onClick={() => setRange(item.value)}
                className={`rounded-lg px-3 py-1 text-xs font-medium transition-all cursor-pointer whitespace-nowrap ${
                  range === item.value
                    ? 'neu-raised-sm text-[var(--accent-text)] font-semibold'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Total Inspected Volume"
          value={formatNumber(data.totalVolume)}
          caption={`Aggregated across ${range}`}
        />
        <MetricCard
          label="Blocked Requests"
          value={formatNumber(data.blockedVolume)}
          delta={formatPercent(data.blockRatePct, 2)}
          caption="Share of traffic terminated at ingress"
        />
        <MetricCard
          label="Mean Risk Score"
          value={`${data.meanRiskScore.toFixed(1)} / 100`}
          caption="Weighted across all inspected sources"
        />
        <MetricCard
          label="P95 Inspection Latency"
          value={`${data.p95LatencyMs} ms`}
          caption="End-to-end gateway evaluation overhead"
        />
      </div>

      {/* Volume & Decision Trend */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard
          title="Traffic & Intervention Volume"
          subtitle="Toggle between total traffic and flagged/blocked interventions"
          className="lg:col-span-2"
          action={
            <div className="inline-flex items-center gap-1 rounded-xl neu-inset-sm p-1 text-xs">
              <button
                type="button"
                onClick={() => setSeriesMode('all')}
                className={`rounded-lg px-2.5 py-1 font-medium cursor-pointer transition-all ${
                  seriesMode === 'all'
                    ? 'neu-raised-sm text-[var(--accent-text)] font-semibold'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                All Traffic
              </button>
              <button
                type="button"
                onClick={() => setSeriesMode('interventions')}
                className={`rounded-lg px-2.5 py-1 font-medium cursor-pointer transition-all ${
                  seriesMode === 'interventions'
                    ? 'neu-raised-sm text-[var(--accent-text)] font-semibold'
                    : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                Interventions Only
              </button>
            </div>
          }
        >
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.volumeSeries} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="analyticsAllowed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-1)" stopOpacity={0.26} />
                    <stop offset="95%" stopColor="var(--chart-1)" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="analyticsFlagged" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--chart-4)" stopOpacity={0.24} />
                    <stop offset="95%" stopColor="var(--chart-4)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                {seriesMode === 'all' && (
                  <Area
                    type="monotone"
                    dataKey="allowed"
                    name="Allowed"
                    stroke="var(--chart-1)"
                    strokeWidth={2}
                    fill="url(#analyticsAllowed)"
                  />
                )}
                <Area
                  type="monotone"
                  dataKey="flagged"
                  name="Flagged"
                  stroke="var(--chart-4)"
                  strokeWidth={2}
                  fill="url(#analyticsFlagged)"
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked"
                  stroke="var(--chart-5)"
                  strokeWidth={2}
                  fillOpacity={0}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title="Decision Distribution"
          subtitle={`Enforcement mix across ${range}`}
          footer="All decisions reflect simulated gateway telemetry."
        >
          <div className="space-y-4 pt-1">
            {data.decisionMix.map((entry) => {
              const pct = (entry.count / totalMix) * 100;
              const barColor =
                entry.decision === 'allow'
                  ? 'bg-[var(--status-allow)]'
                  : entry.decision === 'flag'
                    ? 'bg-[var(--status-warn)]'
                    : entry.decision === 'block'
                      ? 'bg-[var(--status-block)]'
                      : 'bg-[var(--status-grant)]';

              return (
                <div key={entry.decision} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <StatusBadge variant={entry.decision} label={entry.label} />
                    <span className="font-mono text-foreground tabular-nums">
                      {formatNumber(entry.count)} ({pct.toFixed(1)}%)
                    </span>
                  </div>
                  <div className="h-2.5 w-full overflow-hidden rounded-full neu-inset-sm p-0.5">
                    <div className={`h-full rounded-full ${barColor}`} style={{ width: `${Math.max(pct, 1.5)}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </ChartCard>
      </div>

      {/* Category Evolution & Latency */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartCard
          title="Threat Category Evolution"
          subtitle="Recurring attack classes detected across the selected timeframe"
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.categoryTrend} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                <Line type="monotone" dataKey="promptInjection" name="Prompt Injection" stroke="var(--chart-1)" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="piiLeakage" name="PII Leakage" stroke="var(--chart-2)" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="dataExfiltration" name="Data Exfiltration" stroke="var(--chart-4)" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="privilegeEscalation" name="Privilege Escalation" stroke="var(--chart-5)" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title="P95 Gateway Latency & Mean Risk"
          subtitle="Inspection overhead (ms) paired with average risk score per interval"
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.volumeSeries} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="p95LatencyMs" name="P95 Latency (ms)" fill="var(--chart-2)" radius={[4, 4, 0, 0]} />
                <Bar dataKey="avgRisk" name="Mean Risk Score" fill="var(--chart-1)" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>
    </div>
  );
}
