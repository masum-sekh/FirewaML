import { useNavigate } from 'react-router-dom';
import { Cpu, Info, RefreshCw } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { EmptyState, ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useProviders } from '@/src/hooks/useGatewayQueries';
import { formatNumber } from '@/src/lib/utils';

export function ProvidersPage() {
  const navigate = useNavigate();
  const { data, isLoading, error, refetch, isFetching } = useProviders();

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Model Providers"
          description="Live provider connection and model catalog reported by the configured gateway provider."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Model Providers"
          description="Live provider connection and model catalog reported by the configured gateway provider."
        />
        <ErrorState
          title="Unable to query configured provider"
          message={error instanceof Error ? error.message : 'The gateway returned no provider catalog.'}
          onRetry={() => void refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Live model catalog · No credentials exposed"
        title="Model Providers"
        description="Provider status is checked against the gateway’s configured provider registry; model names come from its live catalog."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              <Info className="h-3.5 w-3.5" />
              Security Info
            </Button>
            <Button variant="outline" size="sm" onClick={() => void refetch()} disabled={isFetching}>
              <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              Refresh catalog
            </Button>
          </>
        }
      />

      {data.providers.length === 0 ? (
        <EmptyState
          title="No providers configured"
          description="The gateway returned an empty provider catalog."
        />
      ) : (
        <div className="space-y-4">
          {data.providers.map((provider) => (
            <section key={provider.id} className="neu-raised rounded-2xl overflow-hidden">
              <div className="flex flex-col gap-4 border-b border-border p-5 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-3">
                  <span className="flex h-10 w-10 items-center justify-center rounded-xl neu-inset-sm text-primary">
                    <Cpu className="h-5 w-5" aria-hidden="true" />
                  </span>
                  <div>
                    <h2 className="text-base font-semibold text-foreground">{provider.name}</h2>
                    <p className="text-xs text-muted-foreground">
                      {provider.kind.replaceAll('_', ' ')} · {provider.id}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs text-muted-foreground">
                    {formatNumber(provider.models.length)} models reported
                  </span>
                  <StatusBadge variant="connected" label="Reachable" />
                </div>
              </div>

              {provider.models.length === 0 ? (
                <EmptyState
                  title="Provider connected; no models reported"
                  description="The provider's live catalog returned no model entries."
                  className="m-4"
                />
              ) : (
                <div className="divide-y divide-border">
                  {provider.models.map((model) => (
                    <div
                      key={model.id}
                      className="flex flex-col gap-1 px-5 py-3 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <span className="break-all font-mono text-sm text-foreground">{model.id}</span>
                      <span className="text-xs text-muted-foreground">
                        {model.owned_by ? `Reported owner: ${model.owned_by}` : 'Owner not reported'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}
