import { useNavigate } from 'react-router-dom';
import { ArrowRight, RefreshCw, ScanSearch } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { MetricCard } from '@/src/components/shared/MetricCard';
import { ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import {
  useAuditEvents,
  useGatewayStatus,
  useOverviewMetrics,
} from '@/src/hooks/useGatewayQueries';
import { formatNumber, formatTimestamp } from '@/src/lib/utils';

export function OverviewPage() {
  const navigate = useNavigate();
  const metricsQuery = useOverviewMetrics();
  const eventsQuery = useAuditEvents();
  const statusQuery = useGatewayStatus();

  const isLoading =
    metricsQuery.isLoading || eventsQuery.isLoading || statusQuery.isLoading;
  const error =
    metricsQuery.error ?? eventsQuery.error ?? statusQuery.error;

  const handleRefresh = async () => {
    await Promise.all([
      metricsQuery.refetch(),
      eventsQuery.refetch(),
      statusQuery.refetch(),
    ]);
    toast.success('Gateway operational data refreshed');
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Overview"
          description="Operational metrics and recent audit records reported by the connected gateway."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (
    error ||
    !metricsQuery.data ||
    !eventsQuery.data ||
    !statusQuery.data
  ) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Overview"
          description="Operational metrics and recent audit records reported by the connected gateway."
        />
        <ErrorState
          message={
            error instanceof Error
              ? error.message
              : 'Unable to fetch gateway operational data.'
          }
          onRetry={handleRefresh}
        />
      </div>
    );
  }

  const metrics = metricsQuery.data;
  const recentEvents = eventsQuery.data.slice(0, 6);
  const decisionCount = (decision: string) =>
    metrics.audit.by_decision[decision] ?? 0;
  const modelStatus = metrics.ml.available
    ? `${metrics.ml.model_type ?? 'Available'}${metrics.ml.version ? ` · ${metrics.ml.version}` : ''}`
    : 'Unavailable';

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Gateway ${metrics.version} · Operational metrics`}
        title="Security Overview"
        description="Live gateway health, retained audit totals, and recent analysis outcomes. Audit totals cover retained records, not a time-windowed telemetry estimate."
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate('/information')}
            >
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

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Gateway"
          value={statusQuery.data.status}
          caption="Live health endpoint"
        />
        <MetricCard
          label="Retained Audit Events"
          value={formatNumber(metrics.audit.total_events)}
          caption="Current audit store; not limited to 24 hours"
        />
        <MetricCard
          label="Allow Decisions"
          value={formatNumber(decisionCount('allow'))}
          caption="Across retained audit records"
        />
        <MetricCard
          label="Block Decisions"
          value={formatNumber(decisionCount('block'))}
          caption="Across retained audit records"
        />
      </div>

      <section className="neu-raised rounded-2xl p-5">
        <h2 className="text-sm font-semibold text-foreground">
          Gateway Configuration
        </h2>
        <dl className="mt-4 grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 xl:grid-cols-4">
          <div>
            <dt className="text-muted-foreground">Rate limit</dt>
            <dd className="mt-1 font-mono text-foreground">
              {formatNumber(metrics.rate_limit.max_requests)} requests /{' '}
              {formatNumber(metrics.rate_limit.window_seconds)} seconds
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">ML model</dt>
            <dd className="mt-1 text-foreground">{modelStatus}</dd>
          </div>
          <div>
            <dt className="text-muted-foreground">ML escalation</dt>
            <dd className="mt-1 text-foreground">
              {metrics.ml_escalation_enabled ? 'Enabled' : 'Disabled'}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Privileged execution</dt>
            <dd className="mt-1 text-foreground">
              {metrics.privileged_execution_allowed ? 'Enabled' : 'Disabled'}
            </dd>
          </div>
        </dl>
      </section>

      <section className="neu-raised rounded-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-foreground">
              Recent Audit Events
            </h2>
            <p className="text-xs text-muted-foreground">
              Latest events returned by the gateway audit endpoint
            </p>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate('/audit-logs')}
            className="h-8 text-xs"
          >
            View Audit Logs
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        </div>
        {recentEvents.length === 0 ? (
          <p className="px-5 py-8 text-center text-xs text-muted-foreground">
            No audit events have been recorded.
          </p>
        ) : (
          <div className="divide-y divide-border">
            {recentEvents.map((event) => (
              <button
                key={event.event_id}
                type="button"
                onClick={() =>
                  navigate('/audit-logs', {
                    state: { focusId: event.event_id },
                  })
                }
                className="flex w-full flex-col gap-2 px-5 py-3.5 text-left transition-colors hover:bg-accent/45 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium capitalize text-foreground">
                      {event.decision.replaceAll('_', ' ')}
                    </span>
                    <span className="text-xs font-medium text-foreground">
                      {event.event_type.replaceAll('_', ' ')}
                    </span>
                  </div>
                  <p className="truncate text-xs text-muted-foreground">
                    {event.reason || 'No reason recorded'}
                  </p>
                </div>
                <span className="shrink-0 font-mono text-xs text-muted-foreground">
                  {formatTimestamp(event.timestamp)}
                </span>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
