
import React, { useEffect, useMemo, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { Copy, Download, RotateCcw } from 'lucide-react';
import { toast } from 'sonner';

import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { DataTable, type DataTableColumn } from '@/src/components/shared/DataTable';
import { FilterBar, SearchInput } from '@/src/components/shared/FilterBar';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import { EmptyState, ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useAuditEvents } from '@/src/hooks/useGatewayQueries';
import type { GatewayAuditEvent } from '@/src/types/security';
import { downloadTextFile, formatTimestamp } from '@/src/lib/utils';

function csvCell(value: unknown): string {
  const text = String(value ?? '');
  return `"${text.replaceAll('"', '""')}"`;
}

function decisionClass(decision: string): string {
  switch (decision.toLowerCase()) {
    case 'allow':
      return 'bg-emerald-500/10 text-emerald-600 border-emerald-500/20';
    case 'block':
      return 'bg-red-500/10 text-red-600 border-red-500/20';
    case 'review':
    case 'require_authorization':
      return 'bg-amber-500/10 text-amber-600 border-amber-500/20';
    default:
      return 'bg-muted text-muted-foreground border-border';
  }
}

export function AuditLogsPage() {
  const location = useLocation();
  const { data: events = [], isLoading, error, refetch } = useAuditEvents();

  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [selectedEvent, setSelectedEvent] = useState<GatewayAuditEvent | null>(null);

  useEffect(() => {
    const state = location.state as { focusId?: string } | null;

    if (state?.focusId && events.length > 0) {
      const match = events.find(
        (event) =>
          event.event_id === state.focusId ||
          event.request_id === state.focusId
      );

      if (match) setSelectedEvent(match);
    }
  }, [location.state, events]);

  const decisions = useMemo(
    () => [...new Set(events.map((event) => event.decision))].sort(),
    [events]
  );

  const sources = useMemo(
    () =>
      [
        ...new Set(
          events
            .map((event) => event.source_type)
            .filter((source): source is string => source !== null)
        ),
      ].sort(),
    [events]
  );

  const filteredEvents = useMemo(() => {
    const query = search.trim().toLowerCase();

    return events.filter((event) => {
      if (decisionFilter !== 'all' && event.decision !== decisionFilter) {
        return false;
      }

      if (sourceFilter !== 'all' && event.source_type !== sourceFilter) {
        return false;
      }

      if (!query) return true;

      const searchable = [
        event.event_id,
        event.request_id,
        event.event_type,
        event.decision,
        event.reason,
        event.source_type,
        event.origin,
        event.requested_effect,
        (event.detected_categories ?? []).join(' '),
        event.enforcement_action,
        event.text_sha256,
      ].join(' ').toLowerCase();

      return searchable.includes(query);
    });
  }, [events, search, decisionFilter, sourceFilter]);

  const handleExportCsv = () => {
    const headers = [
      'event_id',
      'timestamp',
      'event_type',
      'request_id',
      'decision',
      'reason',
      'source_type',
      'origin',
      'requested_effect',
      'risk_score',
      'detected_categories',
      'enforcement_action',
      'request_forwarding_allowed',
      'privileged_execution_allowed',
      'authenticated_developer',
      'text_sha256',
      'text_length',
    ];

    const rows = filteredEvents.map((event) =>
      [
        event.event_id,
        event.timestamp,
        event.event_type,
        event.request_id,
        event.decision,
        event.reason,
        event.source_type,
        event.origin,
        event.requested_effect,
        event.risk_score,
        (event.detected_categories ?? []).join('; '),
        event.enforcement_action,
        event.request_forwarding_allowed,
        event.privileged_execution_allowed,
        event.authenticated_developer,
        event.text_sha256,
        event.text_length,
      ].map(csvCell).join(',')
    );

    downloadTextFile(
      'firewaml-audit-logs.csv',
      [headers.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8'
    );

    toast.success(`Exported ${filteredEvents.length} audit events to CSV`);
  };

  const handleExportJson = () => {
    downloadTextFile(
      'firewaml-audit-logs.json',
      JSON.stringify(filteredEvents, null, 2),
      'application/json;charset=utf-8'
    );

    toast.success(`Exported ${filteredEvents.length} audit events to JSON`);
  };

  const columns = useMemo<DataTableColumn<GatewayAuditEvent>[]>(
    () => [
      {
        id: 'timestamp',
        header: 'Timestamp',
        sortable: true,
        sortValue: (row) => new Date(row.timestamp).getTime(),
        cell: (row) => (
          <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
            {formatTimestamp(row.timestamp)}
          </span>
        ),
      },
      {
        id: 'origin',
        header: 'Origin & Request',
        sortable: true,
        sortValue: (row) => row.origin ?? '',
        cell: (row) => (
          <div className="min-w-45">
            <p className="font-mono text-xs font-medium text-foreground">
              {row.origin || 'Unknown'}
            </p>
            <p className="font-mono text-[11px] text-muted-foreground">
              {row.request_id || 'No request ID'}
            </p>
          </div>
        ),
      },
      {
        id: 'context',
        header: 'Source / Effect',
        cell: (row) => (
          <div className="min-w-37.5 text-xs">
            <p className="text-foreground">
              {(row.source_type || 'unknown').replaceAll('_', ' ')}
            </p>
            <p className="text-muted-foreground">
              {(row.requested_effect || 'unknown').replaceAll('_', ' ')}
            </p>
          </div>
        ),
      },
      {
        id: 'eventType',
        header: 'Event Type',
        sortable: true,
        sortValue: (row) => row.event_type,
        cell: (row) => (
          <span className="text-xs text-foreground">
            {row.event_type.replaceAll('_', ' ')}
          </span>
        ),
      },
      {
        id: 'riskScore',
        header: 'Risk',
        align: 'right',
        sortable: true,
        sortValue: (row) => row.risk_score ?? -1,
        cell: (row) => (
          <span className="font-mono text-xs font-semibold text-foreground">
            {row.risk_score ?? '—'}
          </span>
        ),
      },
      {
        id: 'decision',
        header: 'Decision',
        sortable: true,
        sortValue: (row) => row.decision,
        cell: (row) => (
          <span
            className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[11px] font-medium capitalize ${decisionClass(row.decision)}`}
          >
            {row.decision.replaceAll('_', ' ')}
          </span>
        ),
      },
    ],
    []
  );

  const hasFilters =
    search.length > 0 ||
    decisionFilter !== 'all' ||
    sourceFilter !== 'all';

  const resetFilters = () => {
    setSearch('');
    setDecisionFilter('all');
    setSourceFilter('all');
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Audit Logs"
          description="Chronological record of gateway analysis and enforcement decisions."
        />
        <LoadingSkeleton variant="table" rows={8} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Audit Logs"
          description="Chronological record of gateway analysis and enforcement decisions."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to fetch audit events.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Showing ${filteredEvents.length} of ${events.length} most recent audit events`}
        title="Audit Logs"
        description="Search, filter, sort, and inspect recorded gateway security decisions."
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportCsv}
              disabled={filteredEvents.length === 0}
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportJson}
              disabled={filteredEvents.length === 0}
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </Button>
          </>
        }
      />

      <FilterBar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search origin, request ID, event, category, or hash..."
        />

        <Select value={decisionFilter} onValueChange={setDecisionFilter}>
          <SelectTrigger className="w-41.25" aria-label="Filter by decision">
            <SelectValue placeholder="All Decisions" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Decisions</SelectItem>
            {decisions.map((decision) => (
              <SelectItem key={decision} value={decision}>
                {decision.replaceAll('_', ' ')}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={sourceFilter} onValueChange={setSourceFilter}>
          <SelectTrigger className="w-41.25" aria-label="Filter by source type">
            <SelectValue placeholder="All Sources" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Sources</SelectItem>
            {sources.map((source) => (
              <SelectItem key={source} value={source}>
                {source.replaceAll('_', ' ')}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {hasFilters && (
          <Button variant="ghost" size="sm" onClick={resetFilters}>
            <RotateCcw className="h-3.5 w-3.5" />
            Reset
          </Button>
        )}
      </FilterBar>

      <DataTable
        data={filteredEvents}
        columns={columns}
        getRowId={(row) => row.event_id}
        onRowClick={(row) => setSelectedEvent(row)}
        selectedRowId={selectedEvent?.event_id}
        pageSize={8}
        initialSort={{ columnId: 'timestamp', direction: 'desc' }}
        emptyState={
          <EmptyState
            title="No audit events match your filters"
            description="Try changing your search or decision and source filters."
            actionLabel="Reset filters"
            onAction={resetFilters}
          />
        }
      />

      <DetailDrawer
        open={Boolean(selectedEvent)}
        onOpenChange={(open) => {
          if (!open) setSelectedEvent(null);
        }}
        title={selectedEvent?.reason || selectedEvent?.event_type || 'Audit Event'}
        subtitle={
          selectedEvent
            ? `Event ${selectedEvent.event_id} · ${selectedEvent.request_id || 'No request ID'} · ${formatTimestamp(selectedEvent.timestamp)}`
            : undefined
        }
        headerMeta={
          selectedEvent && (
            <>
              <span
                className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[11px] font-medium capitalize ${decisionClass(selectedEvent.decision)}`}
              >
                {selectedEvent.decision.replaceAll('_', ' ')}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Risk {selectedEvent.risk_score ?? '—'}/100
              </span>
            </>
          )
        }
        footer={
          selectedEvent && (
            <Button
              variant="outline"
              size="sm"
              onClick={async () => {
                try {
                  const requestId = selectedEvent.request_id || selectedEvent.event_id;
                  await navigator.clipboard.writeText(requestId);
                  toast.success(`Copied ${requestId}`);
                } catch {
                  toast.error('Clipboard access unavailable');
                }
              }}
            >
              <Copy className="h-3.5 w-3.5" />
              Copy Request ID
            </Button>
          )
        }
      >
        {selectedEvent && (
          <div className="space-y-5 text-sm">
            <dl className="grid grid-cols-2 gap-4 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div>
                <dt className="text-muted-foreground">Event Type</dt>
                <dd className="text-foreground mt-1">
                  {selectedEvent.event_type.replaceAll('_', ' ')}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Origin</dt>
                <dd className="font-mono text-foreground mt-1">
                  {selectedEvent.origin || 'Unknown'}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Source Type</dt>
                <dd className="text-foreground mt-1">
                  {(selectedEvent.source_type || 'unknown').replaceAll('_', ' ')}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Requested Effect</dt>
                <dd className="text-foreground mt-1">
                  {(selectedEvent.requested_effect || 'unknown').replaceAll('_', ' ')}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Enforcement Action</dt>
                <dd className="text-foreground mt-1">
                  {(selectedEvent.enforcement_action || 'unknown').replaceAll('_', ' ')}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Risk Score</dt>
                <dd className="font-mono text-foreground mt-1">
                  {selectedEvent.risk_score ?? '—'}/100
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Text Length</dt>
                <dd className="font-mono text-foreground mt-1">
                  {selectedEvent.text_length ?? '—'} characters
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Developer Authenticated</dt>
                <dd className="text-foreground mt-1">
                  {selectedEvent.authenticated_developer == null
                    ? 'Not recorded'
                    : selectedEvent.authenticated_developer ? 'Yes' : 'No'}
                </dd>
              </div>
            </dl>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">
                Detected Categories
              </h3>
              {(selectedEvent.detected_categories ?? []).length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  No threat categories recorded.
                </p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {                  (selectedEvent.detected_categories ?? []).map((category) => (
                    <span
                      key={category}
                      className="rounded-full border border-border bg-muted/40 px-2.5 py-1 text-xs"
                    >
                      {category.replaceAll('_', ' ')}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">
                Enforcement Detail
              </h3>
              <p className="text-sm text-foreground leading-relaxed">
                {selectedEvent.reason || 'No additional reason was recorded.'}
              </p>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-medium text-muted-foreground">
                Enforcement Permissions
              </h3>
              <div className="rounded-lg border border-border divide-y divide-border text-xs">
                <div className="flex justify-between gap-3 p-3">
                  <span className="text-muted-foreground">Request forwarding allowed</span>
                  <span className="font-medium">
                    {selectedEvent.request_forwarding_allowed == null
                      ? 'Not recorded'
                      : selectedEvent.request_forwarding_allowed ? 'Yes' : 'No'}
                  </span>
                </div>
                <div className="flex justify-between gap-3 p-3">
                  <span className="text-muted-foreground">Privileged execution allowed</span>
                  <span className="font-medium">
                    {selectedEvent.privileged_execution_allowed == null
                      ? 'Not recorded'
                      : selectedEvent.privileged_execution_allowed ? 'Yes' : 'No'}
                  </span>
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <h3 className="text-xs font-medium text-muted-foreground">
                Input Integrity Reference
              </h3>
              <p className="rounded-lg border border-border bg-muted/40 p-3 font-mono text-xs break-all">
                SHA-256: {selectedEvent.text_sha256 || 'Not recorded'}
              </p>
              <p className="text-[11px] text-muted-foreground">
                The audit record stores a hash and input length, not the original prompt text.
              </p>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
