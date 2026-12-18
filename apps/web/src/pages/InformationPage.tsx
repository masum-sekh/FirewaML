import React from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Cpu,
  Info,
  Lock,
  Radio,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { ErrorState, LoadingSkeleton } from '@/src/components/shared/StateViews';
import { useGatewayStatus } from '@/src/hooks/useGatewayQueries';
import { useTheme } from '@/src/contexts/ThemeContext';
import { appConfig } from '@/src/lib/config';
import { formatRelativeTime } from '@/src/lib/utils';

export function InformationPage() {
  const navigate = useNavigate();
  const { resolvedTheme } = useTheme();
  const { data: gateway, isLoading, error, refetch } = useGatewayStatus();

  const handleRefresh = async () => {
    await refetch();
    toast.success('Gateway status refreshed');
  };

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="System Information"
          description="Gateway connectivity, environment configuration, credential posture, and simulation disclosures."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !gateway) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="System Information"
          description="Gateway connectivity, environment configuration, credential posture, and simulation disclosures."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load gateway status information.'}
          onRetry={handleRefresh}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`${appConfig.appName} ${appConfig.appVersion} · Centralized Reference`}
        title="System Information"
        description="Relocated operational metadata covering gateway connectivity, environment variables, mock sandbox boundaries, provider security posture, and application details."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={handleRefresh}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh Status
            </Button>
            <Button size="sm" onClick={() => navigate('/inspector')}>
              Return to Inspector
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </>
        }
      />

      {/* Row 1: Gateway Status + Environment Readout */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">

        <section className="neu-raised rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary">
                <Radio className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="text-sm font-semibold text-foreground">
                  Gateway Status
                </h2>
                <p className="text-xs text-muted-foreground">
                  Live FastAPI health check
                </p>
              </div>
            </div>

            <StatusBadge
              variant={gateway.status === 'healthy' ? 'connected' : 'degraded'}
              label={gateway.status === 'healthy' ? 'Healthy' : 'Unavailable'}
            />
          </div>

          <dl className="divide-y divide-border text-xs">
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Data Source</dt>
              <dd className="font-medium text-foreground">
                Live FastAPI Gateway
              </dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Configured Endpoint</dt>
              <dd className="font-mono text-foreground">/health</dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Health Status</dt>
              <dd className="font-mono text-foreground">
                {gateway.status}
              </dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Active Policy Set</dt>
              <dd className="text-muted-foreground">Not reported</dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Inspection Median Latency</dt>
              <dd className="text-muted-foreground">Not reported</dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Availability</dt>
              <dd className="text-muted-foreground">Not reported</dd>
            </div>

            <div className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">Last Heartbeat</dt>
              <dd className="font-mono text-foreground">
                Current health check
              </dd>
            </div>
          </dl>
        </section>


        <section className="neu-raised rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary">
              <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <h2 className="text-sm font-semibold text-foreground">Gateway Environment Configuration</h2>
              <p className="text-xs text-muted-foreground">Read-only frontend bindings loaded from .env</p>
            </div>
          </div>

          <dl className="divide-y divide-border text-xs">
            <div className="flex items-center justify-between gap-2 py-2.5">
              <dt className="font-mono text-muted-foreground">VITE_API_BASE_URL</dt>
              <dd className="font-mono text-foreground truncate max-w-57.5" title={appConfig.apiBaseUrl}>
                {appConfig.apiBaseUrl}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 py-2.5">
              <dt className="font-mono text-muted-foreground">VITE_GATEWAY_TIMEOUT_MS</dt>
              <dd className="font-mono text-foreground tabular-nums">{appConfig.gatewayTimeoutMs} ms</dd>
            </div>
            <div className="flex items-center justify-between gap-2 py-2.5">
              <dt className="font-mono text-muted-foreground">Active Service Adapter</dt>
              <dd className="font-mono text-accent-text">
                {'fastApiGatewayService'}
              </dd>
            </div>
          </dl>
          <p className="rounded-xl neu-inset-sm px-3.5 py-2.5 text-xs text-muted-foreground leading-relaxed">
            FirewaML uses the live FastAPI gateway. Backend authentication
            credentials are handled by the development proxy and are not
            exposed to browser application code.
          </p>
        </section>
      </div>

      {/* Row 2: Mock Simulation Disclosures + Security Posture */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="neu-raised rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary">
              <Info className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <h2 className="text-sm font-semibold text-foreground">Mock Simulation & Sandbox Boundaries</h2>
              <p className="text-xs text-muted-foreground">Clear separation between local simulation and backend policy</p>
            </div>
          </div>

          <ul className="space-y-3 text-xs text-muted-foreground leading-relaxed">
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Prompt Inspector (Simulated Heuristic Engine)</p>
              Evaluations run locally against deterministic risk heuristics using your current sandbox thresholds. No
              external model inference or live policy enforcement occurs.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Policy Engine (Local Sandbox Preview)</p>
              Threshold sliders and rule switches only adjust local browser simulation state and never mutate backend
              Python security gateway policies.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Authorization Grants (Local Lifecycle Simulation)</p>
              Simulated grant issuance and revocation preview capability workflows locally without invoking a private
              signing authority.
            </li>
          </ul>
        </section>

        <section className="neu-raised rounded-2xl p-6 flex flex-col justify-between gap-5">
          <div className="space-y-4">
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary">
                <Lock className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <h2 className="text-sm font-semibold text-foreground">Credential & Provider Posture</h2>
                <p className="text-xs text-muted-foreground">Zero secrets or signing keys stored in the client</p>
              </div>
            </div>

            <dl className="divide-y divide-border text-xs">
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-muted-foreground">Initial Default Provider</dt>
                <dd className="font-medium text-foreground inline-flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
                  LM Studio (Local Loopback)
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-muted-foreground">Frontend API Credentials</dt>
                <dd className="font-medium text-foreground">None stored in client</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-muted-foreground">Signing Secrets</dt>
                <dd className="font-medium text-foreground">Isolated server-side (public fingerprints only)</dd>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <dt className="text-muted-foreground">Connected Runtimes</dt>
                <dd className="text-muted-foreground">Not reported</dd>
              </div>
            </dl>
          </div>

          {/* Application Metadata */}
          <div className="rounded-xl neu-inset-sm p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-foreground">
              <ShieldCheck className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>Application Information</span>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <p className="text-muted-foreground">Release</p>
                <p className="font-mono text-foreground mt-0.5">{appConfig.appVersion}</p>
              </div>
              <div>
                <p className="text-muted-foreground">Environment</p>
                <p className="font-mono text-foreground mt-0.5">{appConfig.environment}</p>
              </div>
              <div>
                <p className="text-muted-foreground">Visual System</p>
                <p className="text-foreground mt-0.5">Soft Neumorphism ({resolvedTheme})</p>
              </div>
              <div>
                <p className="text-muted-foreground">Accent Token</p>
                <p className="font-mono text-accent-text mt-0.5">#18C971</p>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
