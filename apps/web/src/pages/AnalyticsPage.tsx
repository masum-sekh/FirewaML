import React, { useMemo, useState } from 'react';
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
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ChartCard } from '@/src/components/shared/ChartCard';
import { ChartTooltip } from '@/src/components/shared/ChartTooltip';
import { EmptyState, ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useAnalytics } from '@/src/hooks/useGatewayQueries';
import type { AnalyticsRange } from '@/src/types/security';
import { formatNumber, formatPercent } from '@/src/lib/utils';

const RANGES: Array<{ value: AnalyticsRange; label: string }> = [
  { value: '24h', label: '24 Hours' },
  { value: '7d', label: '7 Days' },
  { value: '30d', label: '30 Days' },
  { value: '90d', label: '90 Days' },
];

const CHART_COLORS = [
  'var(--chart-1)',
  'var(--chart-2)',
  'var(--chart-3)',
  'var(--chart-4)',
  'var(--chart-5)',
];

function decisionColor(decision: string, index: number): string {
  if (decision === 'allow') return 'var(--status-allow)';
  if (decision === 'block') return 'var(--status-block)';
  if (['review', 'flag', 'require_grant', 'require_authorization'].includes(decision)) {
    return 'var(--status-warn)';
  }
  return CHART_COLORS[index % CHART_COLORS.length];
}

export function AnalyticsPage() {
  const [range, setRange] = useState<AnalyticsRange>('7d');
  const { data, isLoading, error, refetch } = useAnalytics(range);

  const volumeSeries = useMemo(
    () =>
      (data?.buckets ?? []).map((bucket) => {
        const allowed = bucket.decision_counts.allow ?? 0;
        const blocked = bucket.decision_counts.block ?? 0;
        return {
          ...bucket,
          allowed_events: allowed,
          blocked_events: blocked,
          other_events: Math.max(0, bucket.total_events - allowed - blocked),
        };
      }),
    [data]
  );

  const decisionRows = useMemo(
    () =>
      Object.entries(data?.decision_counts ?? {})
        .map(([decision, count]) => ({ decision, count }))
        .sort((left, right) => right.count - left.count),
    [data]
  );

  const categoryRows = useMemo(
    () =>
      Object.entries(data?.category_counts ?? {})
        .map(([category, count]) => ({
          category: category.replaceAll('_', ' '),
          count,
        }))
        .sort((left, right) => right.count - left.count),
    [data]
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Analytics"
          description="Aggregated audit-event volume, enforcement decisions, risk scores, and detected categories."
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
          description="Aggregated audit-event volume, enforcement decisions, risk scores, and detected categories."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load audit analytics.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Window: ${RANGES.find((item) => item.value === range)?.label} · Live audit aggregation`}
        title="Security Analytics"
        description="Explore actual retained gateway audit events over a selected time range."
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
          label="Audited Events"
          value={formatNumber(data.total_events)}
          caption={`Retained records in the ${range} window`}
        />
        <MetricCard
          label="Block Decisions"
          value={formatNumber(data.blocked_events)}
          caption="Audit events with a block decision"
        />
        <MetricCard
          label="Block Decision Rate"
          value={formatPercent(data.block_rate_pct, 2)}
          caption="Blocked events as a share of audited events"
        />
        <MetricCard
          label="Mean Recorded Risk"
          value={data.mean_risk_score == null ? 'N/A' : `${data.mean_risk_score.toFixed(1)} / 100`}
          caption={
            data.risk_score_count
              ? `Calculated from ${formatNumber(data.risk_score_count)} scored events`
              : 'No risk scores recorded in this window'
          }
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard
          title="Audit Event Volume"
          subtitle="Events grouped by decision across the selected range"
          className="lg:col-span-2"
        >
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={volumeSeries} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="analyticsAllowed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--status-allow)" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="var(--status-allow)" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="analyticsBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--status-block)" stopOpacity={0.24} />
                    <stop offset="95%" stopColor="var(--status-block)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<ChartTooltip />} />
                <Area
                  type="monotone"
                  dataKey="allowed_events"
                  name="Allow"
                  stackId="events"
                  stroke="var(--status-allow)"
                  fill="url(#analyticsAllowed)"
                />
                <Area
                  type="monotone"
                  dataKey="blocked_events"
                  name="Block"
                  stackId="events"
                  stroke="var(--status-block)"
                  fill="url(#analyticsBlocked)"
                />
                <Area
                  type="monotone"
                  dataKey="other_events"
                  name="Other decisions"
                  stackId="events"
                  stroke="var(--chart-4)"
                  fill="var(--chart-4)"
                  fillOpacity={0.16}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title="Decision Distribution"
          subtitle="Exact decision values recorded in the audit store"
        >
          {decisionRows.length === 0 ? (
            <EmptyState
              title="No audit decisions"
              description="No audit events were recorded in this time range."
              className="border-0 bg-transparent"
            />
          ) : (
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={decisionRows} layout="vertical" margin={{ top: 4, right: 12, left: 12, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="decision"
                    width={110}
                    tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="count" name="Events" radius={[0, 5, 5, 0]}>
                    {decisionRows.map((entry, index) => (
                      <Cell
                        key={entry.decision}
                        fill={decisionColor(entry.decision, index)}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </ChartCard>
      </div>

      <ChartCard
        title="Detected Category Counts"
        subtitle="Category occurrences across retained events in this range"
      >
        {categoryRows.length === 0 ? (
          <EmptyState
            title="No detected categories"
            description="No threat categories were recorded in this time range."
            className="border-0 bg-transparent"
          />
        ) : (
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryRows} margin={{ top: 8, right: 12, left: -12, bottom: 36 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="category"
                  angle={-25}
                  textAnchor="end"
                  interval={0}
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="count" name="Category occurrences" fill="var(--chart-2)" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <section className="rounded-xl border border-border bg-muted/45 px-4 py-3 text-xs">
        <h2 className="font-medium text-foreground">Analytics coverage</h2>
        <p className="mt-1 leading-relaxed text-muted-foreground">
          These charts aggregate retained audit events, which may be limited by
          configured audit retention and storage caps. Risk averages include
          only events with a recorded score. Latency and provider/model
          breakdowns are not available because those values are not currently
          stored.
        </p>
      </section>
    </div>
  );
}
