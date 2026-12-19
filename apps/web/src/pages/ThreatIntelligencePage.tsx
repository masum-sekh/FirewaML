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
import { ArrowRight } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ChartCard } from '@/src/components/shared/ChartCard';
import { ChartTooltip } from '@/src/components/shared/ChartTooltip';
import { DataTable, type DataTableColumn } from '@/src/components/shared/DataTable';
import { FilterBar, SearchInput } from '@/src/components/shared/FilterBar';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import { EmptyState, ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useAuditEvents } from '@/src/hooks/useGatewayQueries';
import type { GatewayAuditEvent } from '@/src/types/security';
import { formatNumber, formatTimestamp } from '@/src/lib/utils';

function decisionClass(decision: string): string {
  if (decision === 'block') return 'text-[var(--status-block)]';
  if (decision === 'allow') return 'text-[var(--status-allow)]';
  return 'text-[var(--status-warn)]';
}

export function ThreatIntelligencePage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { data: events = [], isLoading, error, refetch } = useAuditEvents(500);
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [selectedEvent, setSelectedEvent] = useState<GatewayAuditEvent | null>(null);

  const threatEvents = useMemo(
    () => events.filter((event) => (event.detected_categories ?? []).length > 0),
    [events]
  );

  const categoryBreakdown = useMemo(() => {
    const counts = new Map<string, { count: number; blocked: number }>();
    for (const event of threatEvents) {
      for (const category of new Set(event.detected_categories ?? [])) {
        const current = counts.get(category) ?? { count: 0, blocked: 0 };
        current.count += 1;
        if (event.decision === 'block') current.blocked += 1;
        counts.set(category, current);
      }
    }
    return [...counts.entries()]
      .map(([category, values]) => ({ category, ...values }))
      .sort((left, right) => right.count - left.count);
  }, [threatEvents]);

  useEffect(() => {
    const state = location.state as { focusId?: string } | null;
    if (!state?.focusId) return;
    const match = threatEvents.find(
      (event) => event.event_id === state.focusId || event.request_id === state.focusId
    );
    if (match) setSelectedEvent(match);
  }, [location.state, threatEvents]);

  const filteredEvents = useMemo(() => {
    const query = search.trim().toLowerCase();
    return threatEvents.filter((event) => {
      const categories = event.detected_categories ?? [];
      if (categoryFilter !== 'all' && !categories.includes(categoryFilter)) return false;
      if (!query) return true;
      return [
        event.event_id,
        event.request_id,
        event.event_type,
        event.decision,
        event.reason,
        event.origin,
        categories.join(' '),
      ]
        .join(' ')
        .toLowerCase()
        .includes(query);
    });
  }, [threatEvents, search, categoryFilter]);

  const columns = useMemo<DataTableColumn<GatewayAuditEvent>[]>(
    () => [
      {
        id: 'timestamp',
        header: 'Timestamp',
        sortable: true,
        sortValue: (event) => new Date(event.timestamp).getTime(),
        cell: (event) => (
          <span className="whitespace-nowrap font-mono text-xs text-muted-foreground">
            {formatTimestamp(event.timestamp)}
          </span>
        ),
      },
      {
        id: 'categories',
        header: 'Detected Categories',
        cell: (event) => (
          <div className="flex max-w-64 flex-wrap gap-1">
            {(event.detected_categories ?? []).map((category) => (
              <span
                key={category}
                className="rounded-full border border-border bg-muted/40 px-2 py-0.5 text-[11px]"
              >
                {category.replaceAll('_', ' ')}
              </span>
            ))}
          </div>
        ),
      },
      {
        id: 'decision',
        header: 'Decision',
        sortable: true,
        sortValue: (event) => event.decision,
        cell: (event) => (
          <span className={`text-xs font-medium capitalize ${decisionClass(event.decision)}`}>
            {event.decision.replaceAll('_', ' ')}
          </span>
        ),
      },
      {
        id: 'risk',
        header: 'Risk',
        align: 'right',
        sortable: true,
        sortValue: (event) => event.risk_score ?? -1,
        cell: (event) => (
          <span className="font-mono text-xs">{event.risk_score ?? 'Not recorded'}</span>
        ),
      },
      {
        id: 'origin',
        header: 'Origin',
        sortable: true,
        sortValue: (event) => event.origin ?? '',
        cell: (event) => (
          <span className="font-mono text-xs text-muted-foreground">
            {event.origin || 'Unknown'}
          </span>
        ),
      },
    ],
    []
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Intelligence"
          description="Threat activity derived from recent gateway audit events."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Intelligence"
          description="Threat activity derived from recent gateway audit events."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load recent audit events.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  const blockedThreatEvents = threatEvents.filter((event) => event.decision === 'block').length;
  const categoryOccurrences = categoryBreakdown.reduce((sum, item) => sum + item.count, 0);
  const filteredCategories =
    categoryFilter === 'all'
      ? categoryBreakdown
      : categoryBreakdown.filter((item) => item.category === categoryFilter);

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Recent audit data · ${formatNumber(events.length)} of up to 500 records`}
        title="Threat Intelligence"
        description="Inspect actual audit events with detected categories. This is local gateway activity, not an external threat-intelligence feed."
        actions={
          <Button variant="outline" size="sm" onClick={() => refetch()}>
            Refresh activity
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <MetricCard
          label="Threat-Tagged Events"
          value={formatNumber(threatEvents.length)}
          caption="Within the latest audit records returned"
        />
        <MetricCard
          label="Blocked Threat-Tagged Events"
          value={formatNumber(blockedThreatEvents)}
          caption="Events whose recorded decision is block"
        />
        <MetricCard
          label="Category Occurrences"
          value={formatNumber(categoryOccurrences)}
          caption="An event may contain more than one category"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartCard
          title="Detected Categories"
          subtitle="Occurrences and block decisions in the latest returned audit records"
          className="lg:col-span-2"
        >
          {categoryBreakdown.length === 0 ? (
            <EmptyState
              title="No threat categories recorded"
              description="The retrieved audit events do not contain detected categories."
              className="border-0 bg-transparent"
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={filteredCategories} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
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
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: 'var(--muted-foreground)', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="count" name="Events" fill="var(--chart-1)" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="blocked" name="Blocked events" fill="var(--chart-2)" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </ChartCard>

        <ChartCard title="Category Filter" subtitle="Select a category to filter audit records">
          <div className="space-y-2">
            <button
              type="button"
              onClick={() => setCategoryFilter('all')}
              className={`w-full rounded-lg px-3 py-2 text-left text-xs ${categoryFilter === 'all' ? 'bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted/50'}`}
            >
              All categories ({threatEvents.length} events)
            </button>
            {categoryBreakdown.map((item) => (
              <button
                key={item.category}
                type="button"
                onClick={() => setCategoryFilter(item.category)}
                className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-xs ${categoryFilter === item.category ? 'bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted/50'}`}
              >
                <span>{item.category.replaceAll('_', ' ')}</span>
                <span className="font-mono">{item.count}</span>
              </button>
            ))}
          </div>
        </ChartCard>
      </div>

      <section className="space-y-4">
        <FilterBar>
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search category, origin, event, or request ID..."
          />
        </FilterBar>
        <DataTable
          data={filteredEvents}
          columns={columns}
          getRowId={(event) => event.event_id}
          onRowClick={setSelectedEvent}
          selectedRowId={selectedEvent?.event_id}
          initialSort={{ columnId: 'timestamp', direction: 'desc' }}
          emptyState={
            <EmptyState
              title="No threat-tagged audit events match"
              description="Try another search or category. Only the latest 500 audit records are searched."
              actionLabel="Clear filters"
              onAction={() => {
                setSearch('');
                setCategoryFilter('all');
              }}
            />
          }
        />
      </section>

      <DetailDrawer
        open={Boolean(selectedEvent)}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null);
        }}
        title={
          selectedEvent
            ? (selectedEvent.detected_categories ?? []).map((category) => category.replaceAll('_', ' ')).join(', ')
            : ''
        }
        subtitle={selectedEvent ? `Event ${selectedEvent.event_id} · ${formatTimestamp(selectedEvent.timestamp)}` : undefined}
        headerMeta={
          selectedEvent && (
            <>
              <span className={`font-medium capitalize ${decisionClass(selectedEvent.decision)}`}>
                {selectedEvent.decision.replaceAll('_', ' ')}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">
                Risk {selectedEvent.risk_score ?? 'not recorded'}
              </span>
            </>
          )
        }
        footer={
          selectedEvent && (
            <Button
              size="sm"
              onClick={() => {
                const eventId = selectedEvent.event_id;
                setSelectedEvent(null);
                navigate('/audit-logs', { state: { focusId: eventId } });
              }}
            >
              Open Audit Event
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )
        }
      >
        {selectedEvent && (
          <div className="space-y-4 text-sm">
            <dl className="grid grid-cols-2 gap-4 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div>
                <dt className="text-muted-foreground">Event Type</dt>
                <dd className="mt-1 text-foreground">{selectedEvent.event_type}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Origin</dt>
                <dd className="mt-1 font-mono text-foreground">{selectedEvent.origin || 'Unknown'}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Source</dt>
                <dd className="mt-1 text-foreground">{selectedEvent.source_type || 'Not recorded'}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Requested Effect</dt>
                <dd className="mt-1 text-foreground">{selectedEvent.requested_effect || 'Not recorded'}</dd>
              </div>
            </dl>
            <div>
              <h3 className="text-xs font-medium text-muted-foreground">Recorded enforcement reason</h3>
              <p className="mt-1 leading-relaxed text-foreground">
                {selectedEvent.reason || 'No reason recorded'}
              </p>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
