import React, { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, RotateCcw } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ChartCard } from '@/src/components/shared/ChartCard';
import { ChartTooltip } from '@/src/components/shared/ChartTooltip';
import { DataTable, type DataTableColumn } from '@/src/components/shared/DataTable';
import { FilterBar, SearchInput } from '@/src/components/shared/FilterBar';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import { EmptyState, ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useThreatIntelligence } from '@/src/hooks/useGatewayQueries';
import type { SeverityLevel, ThreatCategory, ThreatFinding } from '@/src/types/security';
import { formatNumber, formatPercent, formatRelativeTime, formatTimestamp } from '@/src/lib/utils';

export function ThreatIntelligencePage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { data, isLoading, error, refetch } = useThreatIntelligence();

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [selectedThreat, setSelectedThreat] = useState<ThreatFinding | null>(null);

  useEffect(() => {
    const state = location.state as { focusId?: string } | null;
    if (state?.focusId && data?.findings) {
      const match = data.findings.find((item) => item.id === state.focusId);
      if (match) setSelectedThreat(match);
    }
  }, [location.state, data]);

  const filteredFindings = useMemo(() => {
    const findings = data?.findings ?? [];
    const q = search.trim().toLowerCase();
    return findings.filter((item) => {
      if (severityFilter !== 'all' && item.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (!q) return true;
      return `${item.title} ${item.category} ${item.ruleId} ${item.description}`.toLowerCase().includes(q);
    });
  }, [data, search, severityFilter, categoryFilter]);

  const columns = useMemo<DataTableColumn<ThreatFinding>[]>(
    () => [
      {
        id: 'title',
        header: 'Detection Pattern',
        sortable: true,
        sortValue: (row) => row.title,
        cell: (row) => (
          <div className="min-w-60">
            <p className="font-medium text-foreground">{row.title}</p>
            <p className="text-xs text-muted-foreground">
              {row.category} · <span className="font-mono">{row.ruleId}</span>
            </p>
          </div>
        ),
      },
      {
        id: 'severity',
        header: 'Severity',
        sortable: true,
        sortValue: (row) => ({ critical: 4, high: 3, medium: 2, low: 1 })[row.severity],
        cell: (row) => <StatusBadge variant={row.severity} />,
      },
      {
        id: 'detections',
        header: 'Hits (24h)',
        align: 'right',
        sortable: true,
        sortValue: (row) => row.detections24h,
        cell: (row) => <span className="font-mono">{formatNumber(row.detections24h)}</span>,
      },
      {
        id: 'confidence',
        header: 'Confidence',
        align: 'right',
        sortable: true,
        sortValue: (row) => row.confidence,
        cell: (row) => <span className="font-mono">{Math.round(row.confidence * 100)}%</span>,
      },
      {
        id: 'status',
        header: 'Mitigation',
        cell: (row) => <StatusBadge variant={row.mitigationStatus} />,
      },
      {
        id: 'lastSeen',
        header: 'Last Seen',
        align: 'right',
        sortable: true,
        sortValue: (row) => new Date(row.lastSeenAt).getTime(),
        cell: (row) => <span className="font-mono text-xs text-muted-foreground">{formatRelativeTime(row.lastSeenAt)}</span>,
      },
    ],
    []
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Intelligence"
          description="Categorized adversarial signals, severity breakdowns, and active firewall detections."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Intelligence"
          description="Categorized adversarial signals, severity breakdowns, and active firewall detections."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load threat intelligence.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  const totalSeverity = data.severityDistribution.reduce((sum, item) => sum + item.count, 0) || 1;
  const hasFilters = search.length > 0 || severityFilter !== 'all' || categoryFilter !== 'all';

  return (
    <div className="space-y-6">
      <PageHeader
        meta="OWASP LLM Threat Taxonomy · Mock Intelligence Feed"
        title="Threat Intelligence"
        description="Inspect prompt injection clusters, covert exfiltration attempts, and privilege escalation patterns intercepted by FirewaML."
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Total Findings (24h)"
          value={formatNumber(data.totalFindings24h)}
          caption="Across 6 tracked threat categories"
        />
        <MetricCard
          label="Critical Detections"
          value={formatNumber(data.criticalCount)}
          caption="High-confidence exploit signatures"
        />
        <MetricCard
          label="High Severity Findings"
          value={formatNumber(data.highCount)}
          caption="PII leakage & indirect tool abuse"
        />
        <MetricCard
          label="Automated Block Ratio"
          value={formatPercent(data.blockedRatioPct)}
          caption="Neutralized prior to provider dispatch"
        />
      </div>

      {/* Visualizations */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard
          title="Threat Categories"
          subtitle="Total detections versus blocked requests by attack vector"
          className="lg:col-span-2"
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.categoryBreakdown} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" vertical={false} />
                <XAxis
                  dataKey="category"
                  tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  interval={0}
                  angle={-12}
                  textAnchor="end"
                  height={48}
                />
                <YAxis tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="count" name="Detected" fill="var(--chart-1)" radius={[4, 4, 0, 0]} />
                <Bar dataKey="blocked" name="Blocked" fill="var(--chart-2)" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title="Severity Distribution"
          subtitle="Click a severity band to filter findings below"
          footer="Based on 24-hour simulated threat detections."
        >
          <div className="space-y-3.5 pt-1">
            {data.severityDistribution.map((item) => {
              const pct = Math.round((item.count / totalSeverity) * 100);
              const isActive = severityFilter === item.severity;
              const barColor =
                item.severity === 'critical'
                  ? 'bg-[var(--status-block)]'
                  : item.severity === 'high'
                    ? 'bg-[var(--status-warn)]'
                    : item.severity === 'medium'
                      ? 'bg-[var(--illumination)]'
                      : 'bg-[var(--status-allow)]';

              return (
                <button
                  key={item.severity}
                  type="button"
                  onClick={() =>
                    setSeverityFilter((prev) => (prev === item.severity ? 'all' : item.severity))
                  }
                  className={`w-full rounded-xl p-3 text-left transition-all cursor-pointer ${
                    isActive
                      ? 'neu-inset ring-1 ring-primary/65'
                      : 'neu-raised-sm hover:-translate-y-px'
                  }`}
                >
                  <div className="flex items-center justify-between text-xs mb-2">
                    <StatusBadge variant={item.severity} label={item.label} />
                    <span className="font-mono text-foreground tabular-nums">
                      {formatNumber(item.count)} ({pct}%)
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full neu-inset-sm p-0.5">
                    <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                </button>
              );
            })}
          </div>
        </ChartCard>
      </div>

      {/* Filters + Findings Table */}
      <div className="space-y-4">
        <FilterBar>
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Filter findings by title, rule ID, or indicator..."
          />
          <Select
            value={categoryFilter}
            onValueChange={(value) => setCategoryFilter(value as 'all' | ThreatCategory)}
          >
            <SelectTrigger className="w-50" aria-label="Filter by category">
              <SelectValue placeholder="All Categories" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Categories</SelectItem>
              {data.categoryBreakdown.map((item) => (
                <SelectItem key={item.category} value={item.category}>
                  {item.category}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            value={severityFilter}
            onValueChange={(value) => setSeverityFilter(value as 'all' | SeverityLevel)}
          >
            <SelectTrigger className="w-40" aria-label="Filter by severity">
              <SelectValue placeholder="All Severities" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Severities</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>

          {hasFilters && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setSearch('');
                setSeverityFilter('all');
                setCategoryFilter('all');
              }}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Clear filters
            </Button>
          )}
        </FilterBar>

        <DataTable
          data={filteredFindings}
          columns={columns}
          getRowId={(row) => row.id}
          onRowClick={(row) => setSelectedThreat(row)}
          selectedRowId={selectedThreat?.id}
          initialSort={{ columnId: 'detections', direction: 'desc' }}
          emptyState={
            <EmptyState
              title="No threat findings match your filters"
              description="Adjust your severity, category, or search term to inspect active detection clusters."
              actionLabel="Reset filters"
              onAction={() => {
                setSearch('');
                setSeverityFilter('all');
                setCategoryFilter('all');
              }}
            />
          }
        />
      </div>

      {/* Detailed Threat Panel Drawer */}
      <DetailDrawer
        open={Boolean(selectedThreat)}
        onOpenChange={(open) => {
          if (!open) setSelectedThreat(null);
        }}
        title={selectedThreat?.title ?? ''}
        subtitle={
          selectedThreat
            ? `${selectedThreat.category} · Rule ${selectedThreat.ruleId} · First seen ${formatTimestamp(
                selectedThreat.firstSeenAt
              )}`
            : undefined
        }
        headerMeta={
          selectedThreat && (
            <>
              <StatusBadge variant={selectedThreat.severity} />
              <span aria-hidden="true">·</span>
              <StatusBadge variant={selectedThreat.mitigationStatus} />
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {Math.round(selectedThreat.confidence * 100)}% confidence
              </span>
            </>
          )
        }
        footer={
          selectedThreat && (
            <Button
              size="sm"
              onClick={() => {
                const ruleId = selectedThreat.ruleId;
                setSelectedThreat(null);
                navigate('/policies', { state: { focusId: ruleId } });
              }}
            >
              Inspect Policy {selectedThreat.ruleId}
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )
        }
      >
        {selectedThreat && (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-3 gap-3 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div>
                <dt className="text-muted-foreground">Hits (24h)</dt>
                <dd className="font-mono text-base font-semibold text-foreground tabular-nums mt-1">
                  {formatNumber(selectedThreat.detections24h)}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Affected Actors</dt>
                <dd className="font-mono text-base font-semibold text-foreground tabular-nums mt-1">
                  {selectedThreat.affectedActors}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Last Seen</dt>
                <dd className="font-mono text-foreground mt-1.5">
                  {formatRelativeTime(selectedThreat.lastSeenAt)}
                </dd>
              </div>
            </dl>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Summary</h3>
              <p className="text-sm text-foreground leading-relaxed">{selectedThreat.description}</p>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-medium text-muted-foreground">Matched Indicators</h3>
              <ul className="space-y-1.5 rounded-lg border border-border bg-muted/30 p-3.5 font-mono text-xs text-foreground">
                {selectedThreat.indicators.map((ind) => (
                  <li key={ind} className="leading-relaxed">
                    • {ind}
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">Recommended Mitigation</h3>
              <p className="text-sm text-foreground leading-relaxed">{selectedThreat.recommendedAction}</p>
            </div>

            {selectedThreat.relatedEventIds.length > 0 && (
              <div className="space-y-2">
                <h3 className="text-xs font-medium text-muted-foreground">Correlated Audit Events</h3>
                <div className="flex flex-wrap gap-2">
                  {selectedThreat.relatedEventIds.map((eventId) => (
                    <Button
                      key={eventId}
                      variant="outline"
                      size="sm"
                      className="font-mono text-xs"
                      onClick={() => {
                        setSelectedThreat(null);
                        navigate('/audit-logs', { state: { focusId: eventId } });
                      }}
                    >
                      {eventId}
                    </Button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
