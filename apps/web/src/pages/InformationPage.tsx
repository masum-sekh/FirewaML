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
        description="Gateway connectivity, environment configuration, credential posture, feature availability, and application details."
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

      {/* Row 2: Feature availability + Security Posture */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="neu-raised rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl neu-inset-sm text-primary">
              <Info className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <h2 className="text-sm font-semibold text-foreground">Dashboard Capability Availability</h2>
              <p className="text-xs text-muted-foreground">Only capabilities exposed by the connected gateway are shown as live</p>
            </div>
          </div>

          <ul className="space-y-3 text-xs text-muted-foreground leading-relaxed">
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Prompt Inspector (Live gateway analysis)</p>
              Prompt evaluations are submitted to the connected FirewaML gateway through <code>/v1/analyze</code>.
              The response reports analysis and enforcement decisions; it does not dispatch prompts to a model provider.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Policy Engine (Live evaluation)</p>
              The dashboard evaluates supplied risk, context, and requested-effect values through <code>/v1/policy</code>.
              The gateway does not expose a policy snapshot or rule-management API, so rules cannot be changed here.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Authorization (Live grant operations)</p>
              The gateway issues, verifies, and revokes signed grants. Verification consumes one-use grants; no grant-list
              endpoint exists, and the dashboard keeps issued grant details in page memory only.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Analytics (Live audit aggregation)</p>
              Analytics summarize retained audit events by time range, decision, risk score, and detected category.
              Latency and provider/model breakdowns are not recorded and are not displayed.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Threat Intelligence (Local audit activity)</p>
              Recent audit events provide detected categories, risk values, and decisions. No external threat-intelligence
              feed or recommendations are available.
            </li>
            <li className="rounded-xl neu-inset-sm p-3.5">
              <p className="font-medium text-foreground mb-1">Model Providers (Live catalog)</p>
              <code>/v1/providers</code> reports the configured LM Studio provider and its live model catalog. The gateway
              does not currently report latency, usage totals, or model configuration details.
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
