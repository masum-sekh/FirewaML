import React, { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Info, RotateCcw, Save } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Slider,
  Switch,
} from '@/src/components/ui/primitives';
import { PageHeader } from '@/src/components/shared/PageHeader';
import { DataTable, type DataTableColumn } from '@/src/components/shared/DataTable';
import { FilterBar, SearchInput } from '@/src/components/shared/FilterBar';
import { StatusBadge } from '@/src/components/shared/StatusBadge';
import { DetailDrawer } from '@/src/components/shared/DetailDrawer';
import {
  EmptyState,
  ErrorState,
  LoadingSkeleton,
} from '@/src/components/shared/StateViews';
import {
  usePolicySnapshot,
  useResetMockPoliciesMutation,
  useToggleMockPolicyRuleMutation,
  useUpdateMockThresholdsMutation,
} from '@/src/hooks/useGatewayQueries';
import {
  DECISION_LABELS,
  EFFECT_LABELS,
  type PolicyDecision,
  type PolicyRule,
  type RiskThresholds,
} from '@/src/types/security';
import { formatNumber, formatTimestamp } from '@/src/lib/utils';

export function PoliciesPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const { data: policy, isLoading, error, refetch } = usePolicySnapshot();
  const updateThresholds = useUpdateMockThresholdsMutation();
  const toggleRule = useToggleMockPolicyRuleMutation();
  const resetPolicies = useResetMockPoliciesMutation();

  const [draftThresholds, setDraftThresholds] = useState<RiskThresholds | null>(null);
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'all' | PolicyDecision>('all');
  const [selectedRule, setSelectedRule] = useState<PolicyRule | null>(null);

  useEffect(() => {
    if (policy) {
      setDraftThresholds(policy.thresholds);
    }
  }, [policy]);

  useEffect(() => {
    const state = location.state as { focusId?: string } | null;
    if (state?.focusId && policy?.rules) {
      const match = policy.rules.find((r) => r.id === state.focusId);
      if (match) setSelectedRule(match);
    }
  }, [location.state, policy]);

  const filteredRules = useMemo(() => {
    const rules = policy?.rules ?? [];
    const q = search.trim().toLowerCase();
    return rules.filter((rule) => {
      if (decisionFilter !== 'all' && rule.decision !== decisionFilter) return false;
      if (!q) return true;
      return `${rule.id} ${rule.name} ${rule.category} ${rule.description}`.toLowerCase().includes(q);
    });
  }, [policy, search, decisionFilter]);

  const thresholds = draftThresholds ?? policy?.thresholds ?? { flagThreshold: 35, grantThreshold: 55, blockThreshold: 75 };

  const thresholdsDirty =
    policy &&
    (thresholds.flagThreshold !== policy.thresholds.flagThreshold ||
      thresholds.grantThreshold !== policy.thresholds.grantThreshold ||
      thresholds.blockThreshold !== policy.thresholds.blockThreshold);

  const handleSaveThresholds = async () => {
    try {
      await updateThresholds.mutateAsync(thresholds);
      toast.success('Updated local Mock Sandbox thresholds (backend policies unchanged)');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to update sandbox thresholds.');
    }
  };

  const handleResetSandbox = async () => {
    try {
      await resetPolicies.mutateAsync();
      toast.info('Policy sandbox restored to baseline mock snapshot');
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to reset sandbox.');
    }
  };

  const handleToggleRule = (rule: PolicyRule, enabled: boolean) => {
    toast.info(
      'Policy rules are read-only. The live backend does not currently expose a rule-toggle endpoint.'
    );
  };

  const columns = useMemo<DataTableColumn<PolicyRule>[]>(
    () => [
      {
        id: 'priority',
        header: 'Order',
        sortable: true,
        sortValue: (row) => row.priority,
        cell: (row) => <span className="font-mono text-xs text-muted-foreground">#{row.priority}</span>,
      },
      {
        id: 'rule',
        header: 'Policy Rule',
        sortable: true,
        sortValue: (row) => row.name,
        cell: (row) => (
          <div className="min-w-57.5">
            <p className="font-medium text-foreground">{row.name}</p>
            <p className="text-xs text-muted-foreground">
              <span className="font-mono">{row.id}</span> · {row.category}
            </p>
          </div>
        ),
      },
      {
        id: 'decision',
        header: 'Action',
        sortable: true,
        sortValue: (row) => row.decision,
        cell: (row) => <StatusBadge variant={row.decision} />,
      },
      {
        id: 'minRisk',
        header: 'Min Risk',
        align: 'right',
        sortable: true,
        sortValue: (row) => row.minRiskScore,
        cell: (row) => <span className="font-mono text-xs">{row.minRiskScore}</span>,
      },
      {
        id: 'hits',
        header: 'Hits (24h)',
        align: 'right',
        sortable: true,
        sortValue: (row) => row.hitCount24h,
        cell: (row) => <span className="font-mono text-xs">{formatNumber(row.hitCount24h)}</span>,
      },
      {
        id: 'enabled',
        header: 'Sandbox State',
        align: 'right',
        cell: (row) => (
          <div
            className="inline-flex items-center justify-end gap-2"
            onClick={(e) => e.stopPropagation()}
          >
            <span className="text-xs text-muted-foreground">{row.enabled ? 'Active' : 'Muted'}</span>
            <Switch
              checked={row.enabled}
              onCheckedChange={(checked) => handleToggleRule(row, checked)}
              aria-label={`Toggle ${row.name} in local mock sandbox`}
            />
          </div>
        ),
      },
    ],
    []
  );

  if (isLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Policy Engine"
          description="Enforcement rules, risk score cutoffs, and privileged-effect capability gates."
        />
        <LoadingSkeleton variant="page" />
      </div>
    );
  }

  if (error || !policy) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Policy Engine"
          description="Enforcement rules, risk score cutoffs, and privileged-effect capability gates."
        />
        <ErrorState
          message={error instanceof Error ? error.message : 'Unable to load policy configuration.'}
          onRetry={() => refetch()}
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        meta={`Version ${policy.version} · Mock Sandbox Preview (Backend Policies Unchanged) · Updated ${formatTimestamp(policy.updatedAt)}`}
        title="Policy Engine"
        description="Inspect active FirewaML decision rules, local sandbox risk score thresholds, and privileged-effect authorization gates."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => navigate('/information')}>
              <Info className="h-3.5 w-3.5" />
              Sandbox Info
            </Button>
            <Button variant="outline" size="sm" onClick={handleResetSandbox} disabled={resetPolicies.isPending}>
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Mock Sandbox
            </Button>
          </>
        }
      />

      {/* Risk Thresholds Sandbox */}
      <section className="neu-raised rounded-2xl p-6 space-y-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-foreground">Risk Score Decision Thresholds (Mock Sandbox)</h2>
            <p className="text-xs text-muted-foreground">
              Preview how risk bands map to Allow, Flag, Require Grant, and Block actions in local simulation
            </p>
          </div>
          <Button
            size="sm"
            onClick={handleSaveThresholds}
            disabled={!thresholdsDirty || updateThresholds.isPending}
          >
            <Save className="h-3.5 w-3.5" />
            Apply Sandbox Preview
          </Button>
        </div>

        {/* Visual Band Strip */}
        <div className="space-y-2">
          <div className="flex h-3.5 w-full overflow-hidden rounded-full neu-inset-sm p-0.5">
            <div
              className="bg-primary/85 rounded-l-full transition-all"
              style={{ width: `${thresholds.flagThreshold}%` }}
              title={`Allow: 0–${thresholds.flagThreshold - 1}`}
            />
            <div
              className="bg-(--status-warn)/85 transition-all"
              style={{ width: `${Math.max(0, thresholds.grantThreshold - thresholds.flagThreshold)}%` }}
              title={`Flag: ${thresholds.flagThreshold}–${thresholds.grantThreshold - 1}`}
            />
            <div
              className="bg-(--status-grant)/85 transition-all"
              style={{ width: `${Math.max(0, thresholds.blockThreshold - thresholds.grantThreshold)}%` }}
              title={`Require Grant: ${thresholds.grantThreshold}–${thresholds.blockThreshold - 1}`}
            />
            <div
              className="bg-(--status-block)/85 rounded-r-full transition-all flex-1"
              title={`Block: ${thresholds.blockThreshold}–100`}
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground font-mono tabular-nums">
            <span>Allow: 0–{thresholds.flagThreshold - 1}</span>
            <span>Flag: {thresholds.flagThreshold}–{thresholds.grantThreshold - 1}</span>
            <span>Require Grant: {thresholds.grantThreshold}–{thresholds.blockThreshold - 1}</span>
            <span>Block: {thresholds.blockThreshold}–100</span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 md:grid-cols-3 pt-2">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-foreground">Flag Cutoff</span>
              <span className="font-mono text-foreground tabular-nums">{thresholds.flagThreshold}</span>
            </div>
            <Slider
              value={[thresholds.flagThreshold]}
              min={15}
              max={Math.min(60, thresholds.grantThreshold - 5)}
              step={1}
              onValueChange={([v]) =>
                setDraftThresholds((prev) => ({
                  ...(prev ?? thresholds),
                  flagThreshold: v,
                }))
              }
              aria-label="Flag risk score threshold"
            />
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-foreground">Require Grant Cutoff</span>
              <span className="font-mono text-foreground tabular-nums">{thresholds.grantThreshold}</span>
            </div>
            <Slider
              value={[thresholds.grantThreshold]}
              min={thresholds.flagThreshold + 5}
              max={Math.min(85, thresholds.blockThreshold - 5)}
              step={1}
              onValueChange={([v]) =>
                setDraftThresholds((prev) => ({
                  ...(prev ?? thresholds),
                  grantThreshold: v,
                }))
              }
              aria-label="Require grant risk score threshold"
            />
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-foreground">Hard Block Cutoff</span>
              <span className="font-mono text-foreground tabular-nums">{thresholds.blockThreshold}</span>
            </div>
            <Slider
              value={[thresholds.blockThreshold]}
              min={thresholds.grantThreshold + 5}
              max={95}
              step={1}
              onValueChange={([v]) =>
                setDraftThresholds((prev) => ({
                  ...(prev ?? thresholds),
                  blockThreshold: v,
                }))
              }
              aria-label="Block risk score threshold"
            />
          </div>
        </div>
      </section>

      {/* Enforcement Rules Table */}
      <div className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <h2 className="text-sm font-semibold text-foreground">Enforcement Rules</h2>
          <FilterBar className="sm:w-auto">
            <SearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search rule ID, name, or category..."
              className="sm:w-64"
            />
            <Select
              value={decisionFilter}
              onValueChange={(v) => setDecisionFilter(v as 'all' | PolicyDecision)}
            >
              <SelectTrigger className="w-40" aria-label="Filter rules by decision">
                <SelectValue placeholder="All Actions" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Actions</SelectItem>
                {(Object.keys(DECISION_LABELS) as PolicyDecision[]).map((d) => (
                  <SelectItem key={d} value={d}>
                    {DECISION_LABELS[d]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </FilterBar>
        </div>

        <DataTable
          data={filteredRules}
          columns={columns}
          getRowId={(row) => row.id}
          onRowClick={(row) => setSelectedRule(row)}
          selectedRowId={selectedRule?.id}
          initialSort={{ columnId: 'priority', direction: 'asc' }}
          emptyState={
            <EmptyState
              title="No policy rules match your search"
              description="Clear your search query or action filter to view all configured enforcement rules."
              actionLabel="Clear filters"
              onAction={() => {
                setSearch('');
                setDecisionFilter('all');
              }}
            />
          }
        />
      </div>

      {/* Privileged-Effect Requirements */}
      <section className="ethereal-surface rounded-xl overflow-hidden">
        <div className="border-b border-border px-5 py-4">
          <h2 className="text-sm font-semibold text-foreground">Privileged-Effect Requirements</h2>
          <p className="text-xs text-muted-foreground">
            Mandatory capability grant posture, single-use defaults, and maximum TTL per execution effect
          </p>
        </div>
        <div className="divide-y divide-border">
          {policy.privilegedRequirements.map((req) => (
            <div
              key={req.effect}
              className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between px-5 py-4"
            >
              <div className="space-y-1 max-w-xl">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-sm font-medium text-foreground">{req.label}</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="font-mono text-muted-foreground">{req.effect}</span>
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">{req.description}</p>
              </div>
              <div className="flex flex-wrap items-center gap-4 text-xs shrink-0">
                <div className="text-right">
                  <p className="text-muted-foreground">Signed Grant</p>
                  <p className="font-medium text-foreground mt-0.5">
                    {req.requireSignedGrant ? 'Required' : 'Conditional'}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-muted-foreground">One-Time Use</p>
                  <p className="font-medium text-foreground mt-0.5">
                    {req.oneTimeUseDefault ? 'Default On' : 'Optional'}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-muted-foreground">Max TTL</p>
                  <p className="font-mono text-foreground tabular-nums mt-0.5">{req.maxTtlMinutes} min</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>

      <DetailDrawer
        open={Boolean(selectedRule)}
        onOpenChange={(open) => {
          if (!open) setSelectedRule(null);
        }}
        title={selectedRule?.name ?? ''}
        subtitle={selectedRule ? `${selectedRule.id} · ${selectedRule.category}` : undefined}
        headerMeta={
          selectedRule && (
            <>
              <StatusBadge variant={selectedRule.decision} />
              <span aria-hidden="true">·</span>
              <span className="font-mono">Priority #{selectedRule.priority}</span>
              <span aria-hidden="true">·</span>
              <span>{selectedRule.enabled ? 'Enabled (Sandbox)' : 'Muted (Sandbox)'}</span>
            </>
          )
        }
      >
        {selectedRule && (
          <div className="space-y-5 text-sm">
            <p className="text-foreground leading-relaxed">{selectedRule.description}</p>
            <dl className="grid grid-cols-2 gap-4 rounded-lg border border-border bg-muted/35 p-4 text-xs">
              <div>
                <dt className="text-muted-foreground">Minimum Risk Score</dt>
                <dd className="font-mono text-foreground tabular-nums mt-1">{selectedRule.minRiskScore} / 100</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">24h Trigger Count</dt>
                <dd className="font-mono text-foreground tabular-nums mt-1">
                  {formatNumber(selectedRule.hitCount24h)}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Privileged Grant Gate</dt>
                <dd className="text-foreground mt-1">
                  {selectedRule.requiresPrivilegedGrant ? 'Required' : 'Not required'}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Target Effects</dt>
                <dd className="text-foreground mt-1">
                  {selectedRule.targetEffects.map((e) => EFFECT_LABELS[e]).join(', ')}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
