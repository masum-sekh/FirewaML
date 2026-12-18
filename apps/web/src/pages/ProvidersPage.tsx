import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Cpu, Info, Lock, RefreshCw, Server } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useProviders } from '@/src/hooks/useGatewayQueries';
import type { ModelProvider } from '@/src/types/security';
import { formatNumber } from '@/src/lib/utils';

export function ProvidersPage() {
  const navigate = useNavigate();
  const { data: providers = [], isLoading, error, refetch } = useProviders();
  const [kindFilter, setKindFilter] = useState<'all' | ModelProvider['kind']>('all');
  const [testingId, setTestingId] = useState<string | null>(null);

  const filteredProviders = useMemo(() => {
    if (kindFilter === 'all') return providers;
    return providers.filter((p) => p.kind === kindFilter);
  }, [providers, kindFilter]);

  const handleProbeProvider = async (provider: ModelProvider) => {
    setTestingId(provider.id);
    await new Promise((r) => setTimeout(r, 380));
    setTestingId(null);
    toast.success(`Simulated probe succeeded for ${provider.name} (${provider.latencyMs} ms mock RTT)`);
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Model Providers"
          description="Configured LLM runtimes, active local models, and gateway guard coverage."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Model Providers"
          description="Configured LLM runtimes, active local models, and gateway guard coverage."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to fetch provider catalog.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta="Initial Default: LM Studio Local Runtime · Credentials Isolated Server-Side"
        title="Model Providers"
        description="Inspect model runtimes routed behind the FirewaML security gateway, context capacities, and guard coverage."
        actions={
          <>
            <div className="inline-flex items-center gap-1 rounded-xl neu-inset-sm p-1">
              {(
                [
                  { id: 'all', label: 'All Providers' },
                  { id: 'local_runtime', label: 'Local Runtimes' },
                  { id: 'self_hosted', label: 'Self-Hosted' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setKindFilter(tab.id)}
                  className={`rounded-lg px-3 py-1 text-xs font-medium transition-all cursor-pointer whitespace-nowrap ${
                    kindFilter === tab.id
                      ? 'neu-raised-sm text-[var(--accent-text)] font-semibold'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              <Info className="h-3.5 w-3.5" />
              Posture Info
            </Button>
          </>
        }
      />

      <div className="space-y-5">
        {filteredProviders.map((provider) => (
          <section key={provider.id} className="neu-raised rounded-2xl overflow-hidden">
            {/* Provider Card Header */}
            <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between border-b border-border p-5">
              <div className="space-y-2 max-w-2xl">
                <div className="flex flex-wrap items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary shrink-0">
                    {provider.kind === 'local_runtime' ? (
                      <Cpu className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Server className="h-4 w-4" aria-hidden="true" />
                    )}
                  </div>
                  <h2 className="text-base font-semibold text-foreground">{provider.name}</h2>
                  {provider.isInitialDefault && (
                    <span className="text-xs font-medium text-[var(--accent-text)]">· Initial Default Provider</span>
                  )}
                  <span className="text-muted-foreground" aria-hidden="true">
                    ·
                  </span>
                  <StatusBadge variant={provider.status} />
                </div>

                <p className="text-xs text-muted-foreground leading-relaxed">{provider.description}</p>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground pt-1">
                  <span>
                    Endpoint: <span className="font-mono text-foreground">{provider.endpointDisplay}</span>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1">
                    <Lock className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                    {provider.credentialPosture === 'none_required_local'
                      ? 'Local loopback (no secret required)'
                      : 'Backend server-managed credentials'}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-5 shrink-0">
                <div className="text-right">
                  <p className="text-[11px] text-muted-foreground">Requests (24h)</p>
                  <p className="font-mono text-sm font-semibold text-foreground tabular-nums">
                    {formatNumber(provider.requests24h)}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-[11px] text-muted-foreground">Median RTT</p>
                  <p className="font-mono text-sm font-semibold text-foreground tabular-nums">
                    {provider.latencyMs} ms
                  </p>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => handleProbeProvider(provider)}
                  disabled={testingId === provider.id}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${testingId === provider.id ? 'animate-spin' : ''}`} />
                  {testingId === provider.id ? 'Probing...' : 'Probe (Mock)'}
                </Button>
              </div>
            </div>

            {/* Model Catalog Table */}
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border bg-background/50 text-muted-foreground">
                    <th className="px-5 py-2.5 font-medium">Model</th>
                    <th className="px-4 py-2.5 font-medium">Family</th>
                    <th className="px-4 py-2.5 font-medium text-right">Context</th>
                    <th className="px-4 py-2.5 font-medium">Quantization</th>
                    <th className="px-4 py-2.5 font-medium">Guard Coverage</th>
                    <th className="px-4 py-2.5 font-medium text-right">Avg Latency</th>
                    <th className="px-5 py-2.5 font-medium text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {provider.models.map((model) => (
                    <tr key={model.id} className="hover:bg-accent/40 transition-colors">
                      <td className="px-5 py-3">
                        <p className="font-medium text-foreground text-sm">{model.name}</p>
                        <p className="font-mono text-[11px] text-muted-foreground">{model.id}</p>
                      </td>
                      <td className="px-4 py-3 text-foreground">{model.family}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-foreground">
                        {formatNumber(model.contextWindow)}
                      </td>
                      <td className="px-4 py-3 font-mono text-muted-foreground">{model.quantization}</td>
                      <td className="px-4 py-3 text-foreground">
                        {model.guardCoverage === 'full' ? 'Ingress + Egress Guards' : 'Ingress Only'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-muted-foreground">
                        {model.avgLatencyMs} ms
                      </td>
                      <td className="px-5 py-3 text-right">
                        <StatusBadge
                          variant={model.status === 'loaded' ? 'connected' : 'standby'}
                          label={model.status === 'loaded' ? 'Loaded' : model.status === 'available' ? 'Available' : 'Standby'}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
